//! SIGHUP: a new configuration without a restart (`src/reload.rs`), with the real binary.
//! Windows has no such signal.
#![cfg(unix)]

use netwatch::auth::{AuthUser, Role};
use netwatch::config::Config;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Long enough for a busy machine; the tests go on as soon as they can.
const PATIENCE: Duration = Duration::from_secs(20);

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One that is not a child of the test.
struct Orphan(u32);

impl Orphan {
    /// A process that has ended and nobody has asked about yet is not alive.
    fn alive(&self) -> bool {
        let state = Command::new("ps")
            .args(["-o", "stat=", "-p", &self.0.to_string()])
            .output()
            .unwrap()
            .stdout;
        !state.is_empty() && !state.starts_with(b"Z")
    }
}

impl Drop for Orphan {
    fn drop(&mut self) {
        if self.alive() {
            signal("-KILL", self.0);
        }
    }
}

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/tls/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// A folder with what one netwatch needs. Tokens are variables, as `scripts/api_token.py`
/// leaves them: `tokens` are their names, and the values go to `.env`.
struct Setup {
    dir: TempDir,
    config: Config,
    port: u16,
}

impl Setup {
    fn new(tokens: &[&str]) -> Self {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let mut config = Config::default();
        config.agent.listen = format!("127.0.0.1:{port}");
        config.discovery.monitor_gateways = false;
        let mut setup = Self {
            dir: tempfile::tempdir().unwrap(),
            config,
            port,
        };
        setup.tokens(tokens);
        setup
    }

    fn tokens(&mut self, names: &[&str]) {
        let user = |name: &str| AuthUser::new(name.to_lowercase(), Role::Viewer);
        let tokens = names.iter().map(|n| (format!("${{{n}}}"), user(n)));
        self.config.auth.tokens = tokens.collect();
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.path().join(name), text).unwrap();
    }

    fn save(&self) {
        self.write("config.yaml", &yaml_serde::to_string(&self.config).unwrap());
    }

    fn command(&self, program: &str) -> Command {
        let log = std::fs::File::create(self.dir.path().join("log.txt")).unwrap();
        let mut command = Command::new(program);
        command
            .current_dir(self.dir.path())
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        for name in ["STORAGE_PATH", "LISTEN", "LOG_LEVEL"] {
            command.env_remove(format!("NETWATCH_{name}"));
        }
        command
    }

    fn spawn(&self, variables: &[(&str, &str)]) -> Process {
        self.save();
        let mut command = self.command(env!("CARGO_BIN_EXE_netwatch"));
        command.args(["--config", "config.yaml"]);
        Process(command.envs(variables.iter().copied()).spawn().unwrap())
    }

    async fn start(&self, variables: &[(&str, &str)]) -> Process {
        let process = self.spawn(variables);
        until("it starts", || self.log().contains("Running netwatch on")).await;
        process
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log.txt")).unwrap()
    }

    /// What the API answers to a token.
    async fn status(&self, token: &str) -> u16 {
        let url = format!("http://127.0.0.1:{}/api/v1/devices", self.port);
        let client = reqwest::Client::new();
        let answer = client.get(url).bearer_auth(token).send().await.unwrap();
        answer.status().as_u16()
    }

    /// Sends SIGHUP and waits for the log to say `outcome`.
    async fn reload(&self, process: &Process, outcome: &str) {
        let before = self.log().len();
        signal("-HUP", process.0.id());
        until(outcome, || self.log()[before..].contains(outcome)).await;
    }
}

fn signal(name: &str, pid: u32) {
    let sent = Command::new("kill").args([name, &pid.to_string()]).status();
    assert!(sent.unwrap().success());
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < PATIENCE, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn what_can_change_is_applied_and_the_rest_is_named() {
    let mut setup = Setup::new(&["WEB", "FIXED"]);
    setup.write(".env", "WEB=first\nFIXED=from-the-file\n");
    let process = setup.start(&[("FIXED", "from-outside")]).await;
    assert_eq!(setup.status("first").await, 200);
    assert_eq!(setup.status("from-outside").await, 200);

    // A token rotated in .env, another one that is new, and two more sections
    setup.write(".env", "WEB=second\nFIXED=from-the-file\nNEW=third\n");
    setup.tokens(&["WEB", "FIXED", "NEW"]);
    setup.config.logging.level = "debug".into();
    setup.config.snmp.interval += 1;
    setup.save();
    let waiting = "has to restart to take it: snmp";
    setup.reload(&process, waiting).await;
    assert!(
        setup.log().contains("in force: logging, auth"),
        "{}",
        setup.log()
    );
    assert_eq!(setup.status("first").await, 401, "the old value is out");
    assert_eq!(setup.status("second").await, 200);
    assert_eq!(setup.status("third").await, 200);
    // The environment still wins over the file, as at the start
    assert_eq!(setup.status("from-outside").await, 200);
    assert_eq!(setup.status("from-the-file").await, 401);
    assert!(setup.log().contains("DEBUG"), "{}", setup.log());

    // What waits for a restart is named until it happens. The third request is over the limit
    setup.config.rate_limit.max_requests = 2;
    setup.save();
    setup.reload(&process, waiting).await;
    assert!(
        setup.log().contains("in force: rate_limit"),
        "{}",
        setup.log()
    );
    assert_eq!(setup.status("second").await, 429);

    setup.config.snmp.interval -= 1;
    setup.save();
    setup.reload(&process, "nothing has changed").await;
    let metrics = reqwest::get(format!("http://127.0.0.1:{}/metrics", setup.port));
    let metrics = metrics.await.unwrap().text().await.unwrap();
    let reloads = |result| format!("netwatch_config_reloads_total{{result=\"{result}\"}}");
    assert!(metrics.contains(&format!("{} 3", reloads("ok"))));
    assert!(metrics.contains(&format!("{} 0", reloads("error"))));
}

#[tokio::test]
async fn a_configuration_that_is_not_valid_changes_nothing() {
    let mut setup = Setup::new(&["WEB"]);
    setup.write(".env", "WEB=first\n");
    setup.config.capture.enabled = true;
    setup.config.capture.interfaces = vec!["lo".into()];
    let process = setup.start(&[]).await;

    // The tokens are right, but netwatch would not start with it
    setup.write(".env", "WEB=second\n");
    setup.config.slo.interval = 0;
    setup.save();
    setup.reload(&process, "slo.interval").await;
    assert!(setup.log().contains("The configuration stays as it was"));
    assert_eq!(setup.status("first").await, 200);
    assert_eq!(setup.status("second").await, 401);
    setup.write("config.yaml", "auth: [");
    setup.reload(&process, "Failed to parse YAML").await;
    assert_eq!(setup.status("first").await, 200);

    // It would start with this one, but the captures that are running need the tokens
    setup.config.slo.interval = 60;
    setup.config.capture.enabled = false;
    setup.config.auth.enabled = false;
    setup.save();
    setup
        .reload(&process, "capture.enabled requires auth")
        .await;
    assert_eq!(setup.status("nobody").await, 401);

    setup.config.auth.enabled = true;
    setup.save();
    setup
        .reload(&process, "has to restart to take it: capture")
        .await;
    assert_eq!(setup.status("second").await, 200);
}

/// With the level that comes, not with the one there was, which could hide it.
#[tokio::test]
async fn what_is_odd_in_a_new_configuration_is_told() {
    let mut setup = Setup::new(&[]);
    setup.config.logging.level = "error".into();
    let process = setup.start(&[]).await;
    setup.config.logging.level = "warnn".into();
    setup.save();
    setup
        .reload(&process, "Configuration: logging.level: \"warnn\" is not")
        .await;
}

#[tokio::test]
async fn a_renewed_certificate_is_served_without_a_restart() {
    let mut setup = Setup::new(&[]);
    let install = |setup: &Setup, name: &str| {
        for kind in ["pem", "key"] {
            let to = setup.dir.path().join(format!("cert.{kind}"));
            std::fs::copy(fixture(&format!("{name}.{kind}")), to).unwrap();
        }
    };
    install(&setup, "server");
    setup.config.tls.enabled = true;
    setup.config.tls.cert_file = Some("cert.pem".into());
    setup.config.tls.key_file = Some("cert.key".into());
    let process = setup.start(&[]).await;

    // Each certificate is only good for one of these names
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let ca = reqwest::Certificate::from_pem(&ca).unwrap();
    let address = ([127, 0, 0, 1], setup.port).into();
    let port = setup.port;
    let answers = |host: &'static str| {
        let builder = reqwest::Client::builder().tls_certs_only([ca.clone()]);
        let client = builder.resolve(host, address).build().unwrap();
        async move {
            let answer = client.get(format!("https://{host}:{port}/health"));
            answer.send().await.is_ok()
        }
    };
    let (old, new) = ("localhost", "a.netwatch.test");
    assert!(answers(old).await && !answers(new).await);

    // Half renewed: the key is not that of the certificate
    std::fs::copy(fixture("wildcard.pem"), setup.dir.path().join("cert.pem")).unwrap();
    setup.reload(&process, "The configuration stays").await;
    assert!(answers(old).await && !answers(new).await);

    install(&setup, "wildcard");
    setup.reload(&process, "in force: tls").await;
    assert!(answers(new).await && !answers(old).await);
}

/// As from whoever renews the certificate when the machine starts. Listening for it is among
/// the first things netwatch does: before that, the signal ends it.
#[tokio::test]
async fn a_signal_during_the_start_waits_for_its_end() {
    let setup = Setup::new(&[]);
    let process = setup.spawn(&[]);
    let database = setup.dir.path().join(&setup.config.storage.path);
    until("it opens the database", || database.exists()).await;
    setup.reload(&process, "nothing has changed").await;
    assert_eq!(setup.status("nobody").await, 401);
}

/// Until there was a reload, SIGHUP ended netwatch, and a terminal sends it when it closes.
#[tokio::test]
async fn closing_the_terminal_still_ends_it_unless_nohup() {
    for (nohup, outcome) in [
        ("", "The terminal has closed"),
        // As nohup does; that of macOS also wants a session with windows
        ("trap '' HUP; ", "nothing has changed"),
    ] {
        let setup = Setup::new(&[]);
        setup.save();
        // `script` gives the command a terminal; its output goes to the log all the same
        let binary = env!("CARGO_BIN_EXE_netwatch");
        let line =
            format!("echo $$ > pid; {nohup}exec {binary} --config config.yaml > log.txt 2>&1");
        let mut terminal = setup.command("script");
        // That of macOS may not start with `/dev/null` as its own input
        terminal.stdin(Stdio::piped());
        if cfg!(target_os = "linux") {
            terminal.args(["-q", "-e", "-c", &line, "/dev/null"]);
        } else {
            terminal.args(["-q", "/dev/null", "/bin/sh", "-c", &line]);
        }
        let mut terminal = Process(terminal.spawn().unwrap());
        until("it starts", || setup.log().contains("Running netwatch on")).await;
        let pid = std::fs::read_to_string(setup.dir.path().join("pid")).unwrap();
        let netwatch = Orphan(pid.trim().parse().unwrap());

        assert!(netwatch.alive());
        terminal.0.kill().unwrap();
        terminal.0.wait().unwrap();
        until(outcome, || setup.log().contains(outcome)).await;
        if !nohup.is_empty() {
            assert!(netwatch.alive());
            signal("-TERM", netwatch.0);
        }
        until("it ends", || !netwatch.alive()).await;
    }
}
