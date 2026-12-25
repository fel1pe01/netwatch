//! The commands of the system that netwatch asks: `ping` everywhere and, on macOS and Windows,
//! those that show the tables of the network, which there are only read otherwise with unsafe code.

use std::process::Stdio;
use tokio::process::Command;

/// A command that reads nothing, opens no window and does not outlive who asked for it.
pub(crate) fn command(program: &str) -> Command {
    let mut command = Command::from(quiet(program));
    command.kill_on_drop(true);
    command
}

fn quiet(program: &str) -> std::process::Command {
    #[cfg(windows)]
    let program = of_the_system(program);
    let mut command = std::process::Command::new(program);
    command.stdin(Stdio::null());
    // Its words are read: in English, and with a point in the decimals
    #[cfg(unix)]
    command.env("LC_ALL", "C");
    // Without this, each one opens a window when netwatch has none
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    command
}

/// With its whole path: otherwise a program with that name beside netwatch.exe, such as one in the
/// folder of the downloads, would be the one that runs.
#[cfg(windows)]
fn of_the_system(program: &str) -> std::path::PathBuf {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let mut path = std::path::PathBuf::from(windows);
    path.extend(["System32", program]);
    path.set_extension("exe");
    path
}

/// What a command writes until it ends. If it says that it failed, what it wrote is not the
/// answer: an empty table and one that could not be read look the same. Windows writes in the
/// language and with the characters of the system: what is not ASCII cannot be relied on.
#[cfg(any(not(target_os = "linux"), test))]
pub(crate) async fn output(program: &str, arguments: &[&str]) -> anyhow::Result<String> {
    use anyhow::Context;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    /// They read what the system already knows: this only keeps a surprise from blocking
    const TIMEOUT: Duration = Duration::from_secs(15);
    /// Much more than any table that is of use
    const MAX_OUTPUT: u64 = 8 * 1024 * 1024;

    let run = async {
        let mut child = command(program)
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut said = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let mut stdout = stdout.take(MAX_OUTPUT + 1);
            stdout.read_to_end(&mut said).await?;
        }
        anyhow::ensure!(said.len() as u64 <= MAX_OUTPUT, "it does not finish");
        let status = child.wait().await?;
        anyhow::ensure!(status.success(), "it failed with {status}");
        Ok(String::from_utf8_lossy(&said).into_owned())
    };
    let said = tokio::time::timeout(TIMEOUT, run).await;
    said.unwrap_or_else(|_| Err(anyhow::anyhow!("no answer in {TIMEOUT:?}")))
        .with_context(|| format!("{program} {}", arguments.join(" ")))
}

/// The signals that this process was told to ignore, a bit for each one.
#[cfg(unix)]
pub(crate) fn ignored_signals() -> Option<u64> {
    #[cfg(target_os = "linux")]
    let signals = {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find_map(|l| l.strip_prefix("SigIgn:"))?;
        line.to_string()
    };
    #[cfg(not(target_os = "linux"))]
    let signals = {
        let pid = std::process::id().to_string();
        let mut ps = quiet("/bin/ps");
        let output = ps.args(["-o", "sigignore=", "-p", &pid]).output().ok()?;
        String::from_utf8(output.stdout).ok()?
    };
    u64::from_str_radix(signals.trim(), 16).ok()
}

/// The name of this host.
pub(crate) fn hostname() -> Option<String> {
    #[cfg(target_os = "linux")]
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    #[cfg(not(target_os = "linux"))]
    let name = {
        let program = if cfg!(windows) {
            "hostname"
        } else {
            "/bin/hostname"
        };
        String::from_utf8(quiet(program).output().ok()?.stdout).ok()?
    };
    let name = name.trim();
    let plain = name.len() <= 253 && !name.chars().any(char::is_control);
    (plain && !name.is_empty()).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_host_has_a_name() {
        assert!(hostname().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn the_signals_that_are_ignored_are_known() {
        // Rust ignores SIGPIPE, the signal 13, in every program
        assert_eq!(ignored_signals().unwrap() >> 12 & 1, 1);
    }

    #[tokio::test]
    async fn what_a_command_says_is_read_until_it_ends() {
        let said = output("hostname", &[]).await.unwrap();
        assert!(!said.trim().is_empty());
        let error = output("netwatch-does-not-exist", &["-a"])
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").starts_with("netwatch-does-not-exist -a: "),
            "{error:#}"
        );
    }

    /// Whatever it wrote before: half a table would be taken for a whole one.
    #[tokio::test]
    async fn what_a_command_that_fails_wrote_is_not_an_answer() {
        let (program, arguments) = if cfg!(windows) {
            (
                "netsh",
                ["interface", "ipv4", "show", "nonsense"].as_slice(),
            )
        } else {
            ("sh", ["-c", "echo half; kill -9 $$"].as_slice())
        };
        let error = output(program, arguments).await.unwrap_err();
        assert!(format!("{error:#}").contains("it failed with"), "{error:#}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_that_does_not_stop_is_stopped() {
        let error = output("yes", &[]).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("does not finish"),
            "{error:#}"
        );
        // And it speaks English
        let said = output("sh", &["-c", "echo $LC_ALL"]).await.unwrap();
        assert_eq!(said, "C\n");
    }

    #[cfg(windows)]
    #[test]
    fn the_commands_are_those_of_the_system() {
        for program in ["ping", "netsh", "route", "hostname"] {
            let path = of_the_system(program);
            assert!(path.is_absolute() && path.exists(), "{path:?}");
        }
    }
}
