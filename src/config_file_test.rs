use crate::config::{expand_env_vars, Config, ConfigFile, Variables};
use std::fs;
use tempfile::tempdir;
use yaml_serde::{Mapping, Value};

#[test]
fn test_config_from_valid_file() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("netwatch.yaml");

    let yaml_content = r#"
agent:
  name: "test-agent"
  listen: "127.0.0.1:9090"
storage:
  path: "test.sqlite"
metrics:
  enabled: true
api:
  enabled: true
logging:
  level: "debug"
discovery:
  enabled: true
  interval: 600
health:
  interval: 30
snmp:
  enabled: false
  interval: 120
scheduler:
  concurrency: 5
capacity:
  enabled: true
  interval: 3600
anomaly:
  enabled: true
  interval: 300
  min_samples: 10
  lookback_window_seconds: 3600
  sensitivity: 1.0
  min_z_score: 3.0
  enable_spike_detection: true
  enable_drift_detection: true
  enable_pattern_break_detection: false
alert:
  enabled: true
  interval: 60
  rules: []
synthetic_checks:
  enabled: true
  interval: 60
  checks: []
telegram:
  enabled: false
  parse_mode: "HTML"
  timeout_seconds: 10
  max_retries: 3
  retry_backoff_seconds: 5
telegram_bot:
  commands_enabled: false
  polling_timeout_seconds: 30
  per_user_rate_limit: 20
  per_chat_rate_limit: 20
  max_rows: 50
  command_timeout_seconds: 5
  max_concurrent_commands: 3
auth:
  enabled: true
  tokens: {}
  public_paths:
    - "/health"
    - "/metrics"
  token_header: "Authorization"
tls:
  enabled: false
ssrf:
  enabled: true
rate_limit:
  enabled: true
"#;

    fs::write(&config_path, yaml_content).unwrap();

    let config = Config::from_path(&config_path).unwrap();

    assert_eq!(config.agent.name, "test-agent");
    assert_eq!(config.agent.listen, "127.0.0.1:9090");
    assert_eq!(config.storage.path, "test.sqlite");
    assert!(config.metrics.enabled);
    assert!(config.api.enabled);
    assert_eq!(config.logging.level, "debug");
    assert!(config.discovery.enabled);
    assert_eq!(config.discovery.interval, 600);
    assert_eq!(config.health.interval, 30);
    assert!(!config.snmp.enabled);
    assert_eq!(config.snmp.interval, 120);
    assert_eq!(config.scheduler.concurrency, 5);
}

#[test]
fn test_config_from_missing_file() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("nonexistent.yaml");

    let result = Config::from_path(&config_path);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("Could not read config") || err.contains("No such file"));
}

#[test]
fn test_config_from_invalid_yaml() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("invalid.yaml");

    let invalid_yaml = "agent: { name: }"; // Invalid YAML - missing value
    fs::write(&config_path, invalid_yaml).unwrap();

    let result = Config::from_path(&config_path);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("Failed to parse YAML") || err.contains("parse"));
}

#[test]
fn test_config_from_empty_file() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("empty.yaml");

    fs::write(&config_path, "").unwrap();

    let result = Config::from_path(&config_path);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("Failed to parse YAML") || err.contains("parse"));
}

#[test]
fn test_config_from_partial_file() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("partial.yaml");

    // Only provide agent config, let others use defaults
    let yaml_content = r#"
agent:
  name: "partial-agent"
  listen: "0.0.0.0:7777"
"#;

    fs::write(&config_path, yaml_content).unwrap();

    let result = Config::from_path(&config_path);
    // yaml_serde will fail if required fields are missing
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("Failed to parse YAML") || err.contains("missing field"));
}

#[test]
fn test_expand_env_vars_simple() {
    std::env::set_var("TEST_VAR", "test_value");
    let input = "value: ${TEST_VAR}";
    let result = expand_env_vars(input, &Variables::now()).unwrap();
    assert_eq!(result, "value: test_value");
    std::env::remove_var("TEST_VAR");
}

#[test]
fn test_expand_env_vars_with_default() {
    let input = "value: ${MISSING_VAR:-default_value}";
    let result = expand_env_vars(input, &Variables::now()).unwrap();
    assert_eq!(result, "value: default_value");
}

#[test]
fn test_expand_env_vars_missing_required() {
    let input = "value: ${MISSING_REQUIRED_VAR}";
    let result = expand_env_vars(input, &Variables::now());
    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("Required environment variable"));
}

#[test]
fn test_expand_env_vars_multiple() {
    std::env::set_var("VAR1", "value1");
    std::env::set_var("VAR2", "value2");
    let input = "v1: ${VAR1}, v2: ${VAR2}";
    let result = expand_env_vars(input, &Variables::now()).unwrap();
    assert_eq!(result, "v1: value1, v2: value2");
    std::env::remove_var("VAR1");
    std::env::remove_var("VAR2");
}

#[test]
fn test_expand_env_vars_no_vars() {
    let input = "plain text without variables";
    let result = expand_env_vars(input, &Variables::now()).unwrap();
    assert_eq!(result, "plain text without variables");
}

#[test]
fn test_expand_env_vars_empty_default() {
    let input = "value: ${MISSING_VAR:-}";
    let result = expand_env_vars(input, &Variables::now()).unwrap();
    assert_eq!(result, "value: ");
}

#[test]
fn test_expand_env_vars_default_does_not_swallow_following_text() {
    std::env::remove_var("NETWATCH_TEST_UNSET_VAR");
    let input =
        "a: ${NETWATCH_TEST_UNSET_VAR:-}\nb: {inline}\nc: ${NETWATCH_TEST_UNSET_VAR:-dflt} end}\n";
    let result = expand_env_vars(input, &Variables::now()).unwrap();
    assert_eq!(result, "a: \nb: {inline}\nc: dflt end}\n");
}

/// The configuration of that text.
fn read(yaml: &str) -> anyhow::Result<ConfigFile> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("netwatch.yaml");
    fs::write(&path, yaml).unwrap();
    Config::read(&path)
}

/// `config.example.yaml` with something changed.
fn example(changes: &[(&str, &str)]) -> String {
    let mut yaml = include_str!("../config.example.yaml").to_string();
    for (from, to) in changes {
        assert_eq!(yaml.matches(from).count(), 1, "{from}");
        yaml = yaml.replace(from, to);
    }
    yaml
}

#[test]
fn an_option_that_does_not_exist_is_told() {
    let file = read(&example(&[])).unwrap();
    assert_eq!(file.unknown, Vec::<String>::new());
    file.config.validate().unwrap();

    let file = read(&example(&[
        ("agent:\n", "agnet: {}\nagent:\n  lisen: \"0.0.0.0:80\"\n"),
        (
            "    # Example synthetic checks:\n",
            "    - {id: ssh, name: SSH, check_type: tcp, target: \"10.0.0.1\", prot: 22, enabled: true}\n",
        ),
        // The credentials are read and never written, and that they exist must be known
        (
            "    communities: []                 #",
            "    communities: [\"c\"]\n    comunities: [\"c\"] #",
        ),
        (
            "  targets: []\n",
            "  targets:\n\
             \x20   - {id: a, address: 192.0.2.1, version: v2c, community: c, tag: [core], site: ~}\n\
             \x20   - {id: b, address: 192.0.2.2, version: v3, security_level: auth_priv,\n\
             \x20      username: u, auth_protocol: SHA256, auth_password: password-1,\n\
             \x20      priv_protocol: AES128, priv_password: password-2, timeout: 5}\n",
        ),
        (
            "    # Example alert rules:\n",
            "    - {id: d, name: D, enabled: true, entity_type: service, severity: critical,\n\
             \x20      cooldown_seconds: 60, condition: {type: down, window: 60}, labels: {team: x}}\n",
        ),
    ]))
    .unwrap();
    assert_eq!(
        file.unknown,
        [
            "agnet",
            "agent.lisen",
            "snmp.traps.comunities",
            "snmp.targets[0].tag",
            "snmp.targets[1].timeout",
            "alert.rules[0].condition.window",
            "synthetic_checks.checks[0].prot",
        ]
    );
    file.config.validate().unwrap();
    let told = file.warnings();
    assert_eq!(
        told[1],
        "agent.lisen: there is no such option, and it is ignored"
    );
}

#[test]
fn a_round_that_does_not_fit_in_its_interval_is_told() {
    let checks = |n: usize, more: &str| {
        let check = |i| {
            format!(
                "    - {{id: c{i}, name: c, check_type: tcp, target: a.example, enabled: true{more}}}\n"
            )
        };
        let all: String = (0..n).map(check).collect();
        let here = "    # Example synthetic checks:\n";
        let file = read(&example(&[(here, &all)])).unwrap();
        let mut warnings = file.warnings();
        warnings.retain(|warning| warning.starts_with("synthetic_checks"));
        warnings
    };
    // Ten at a time, 5 s each: 120 of them take 60 s
    assert!(checks(0, "").is_empty());
    assert!(checks(120, "").is_empty());
    let told = checks(121, "");
    let expected =
        "synthetic_checks: when nothing answers, a round takes about 61 s, more than its \
                    interval (60 s), and some are skipped";
    assert!(told[0].starts_with(expected), "{told:?}");
    assert!(checks(121, ", timeout_ms: 1000").is_empty());
    assert_eq!(checks(1, ", timeout_ms: 61000").len(), 1);
}

#[test]
fn a_check_that_fails_before_it_warns_is_told() {
    let warnings = |fails: u32, enabled: bool| {
        let check = format!(
            "    - {{id: shop, name: shop, check_type: tls, target: a.example, enabled: {enabled}, \
             check_expiry_days: {fails}, expiry_warning_days: [14, 30]}}\n"
        );
        let here = "    # Example synthetic checks:\n";
        let mut warnings = read(&example(&[(here, &check)])).unwrap().warnings();
        warnings.retain(|warning| warning.starts_with("synthetic check shop"));
        warnings
    };
    let told = warnings(30, true);
    assert!(told[0].contains("with less than 30 days left it fails"));
    assert!(warnings(29, true).is_empty() && warnings(30, false).is_empty());
}

/// Whoever has the token of an agent could make it pass for any other site.
#[test]
fn an_agent_that_chooses_its_site_is_told() {
    let warnings = |site: &str, collects: bool| {
        let token =
            format!("  tokens:\n    nw_1: {{username: a-1, role: agent, permissions: []{site}}}\n");
        let enabled = format!("collector:\n  enabled: {collects}\n");
        let changes = [
            ("  tokens: {}\n", token.as_str()),
            ("collector:\n  enabled: false\n", enabled.as_str()),
        ];
        let file = read(&example(&changes)).unwrap();
        file.config.validate().unwrap();
        assert_eq!(file.unknown, Vec::<String>::new());
        let mut warnings = file.warnings();
        warnings.retain(|warning| warning.contains("site"));
        warnings
    };
    assert_eq!(warnings("", true).len(), 1);
    assert!(warnings("", true)[0].contains("(a-1)"));
    assert!(warnings("", false).is_empty() && warnings(", site_id: lab", true).is_empty());
}

/// The tokens of the API are names too, and the name of what is ignored goes to the log.
#[test]
fn a_secret_that_is_out_of_place_is_not_told() {
    std::env::set_var("NW_TEST_MISPLACED", "s3cret");
    // As `scripts/api_token.py` makes them
    let token = "nw_q7Zt0cM1vX9aLr3KdW5yBn8HsPf2EjGuR4oTbY6iUe";
    let user = "{username: x, role: viewer, permissions: [Read], rol: y}";
    let file = read(&example(&[(
        "  tokens: {}\n",
        &format!(
            "  {token}: 1\n  my-2nd-password: 1\n  \"${{NW_TEST_MISPLACED}}\": 1\n\
             \x20 tokens: {{abc: {user}}}\n"
        ),
    )]))
    .unwrap();
    std::env::remove_var("NW_TEST_MISPLACED");
    assert_eq!(
        file.unknown,
        ["auth.…", "auth.…", "auth.…", "auth.tokens.….rol"]
    );
}

/// Nor is it in what is said of a file that cannot be read, which quotes what it finds in it.
#[test]
fn an_error_does_not_quote_the_file() {
    let token = "nw_q7Zt0cM1vX9aLr3KdW5yBn8HsPf2EjGuR4oTbY6iUe";
    let user = "username: x, role: viewer, permissions: [Read]";
    let target = "id: sw, address: 192.0.2.1, version: v2c";
    let tokens = "  tokens: {}\n";
    let targets = "  targets: []\n";
    let users = "    users: []                       # SNMPv3, authenticated and encrypted\n";
    let cases = [
        (
            tokens,
            format!("  tokens: {{{token}: {{username: x, role: Admin, permissions: [Read]}}}}\n"),
            "auth.tokens.…: expected one of `administrator`, `operator`, `viewer`, `agent` at line",
        ),
        (
            tokens,
            format!("  tokens: {{{token}: {{username: x, role: viewer}}}}\n"),
            "auth.tokens.…: missing field `permissions` at line",
        ),
        (
            tokens,
            format!("  tokens: {{{token}: {{{user}}}, {token}: {{{user}}}}}\n"),
            "auth.tokens: the same name twice at line",
        ),
        (
            tokens,
            format!("  tokens: {token}\n"),
            "auth.tokens: expected a map at line",
        ),
        (
            targets,
            format!("  targets: [{{{target}, community: 90210}}]\n"),
            "snmp.targets[0]: expected a string at line",
        ),
        (
            users,
            format!("    users: [{{username: u, auth_password:{token}}}]\n"),
            "snmp.traps.users[0]: expected one of `username`, ",
        ),
        // What has nothing of the file is told as it is
        (
            targets,
            "  targets: [{id: sw, address: 192.0.2.300, version: v2c}]\n".into(),
            "snmp.targets[0].address: invalid IP address syntax at line",
        ),
        (
            targets,
            "\ttargets: []\n".into(),
            "found a tab character that violates indentation at line",
        ),
    ];
    for (from, to, told) in cases {
        let error = format!("{:#}", read(&example(&[(from, &to)])).err().unwrap());
        assert!(error.contains(&format!(": {told}")), "{told}: {error}");
        for secret in ["q7Zt0c", "90210", "Admin"] {
            assert!(!error.contains(secret), "{error}");
        }
    }
}

/// What is left out of the file is worth the same as in a netwatch without one, which is what the
/// documentation gives as the default.
#[test]
fn an_option_that_is_left_out_has_its_default() {
    fn without_each(value: &Mapping, path: &str, all: &mut Vec<(String, Mapping)>) {
        for (key, inner) in value {
            let name = format!("{path}{}", key.as_str().unwrap());
            let mut rest = value.clone();
            rest.remove(key);
            all.push((name.clone(), rest));
            if let Value::Mapping(inner) = inner {
                let mut inside = Vec::new();
                without_each(inner, &format!("{name}."), &mut inside);
                all.extend(inside.into_iter().map(|(name, inner)| {
                    let mut changed = value.clone();
                    changed.insert(key.clone(), Value::Mapping(inner));
                    (name, changed)
                }));
            }
        }
    }
    let Value::Mapping(default) = yaml_serde::to_value(Config::default()).unwrap() else {
        unreachable!("a configuration is a mapping");
    };
    let mut all = Vec::new();
    without_each(&default, "", &mut all);
    let mut differ = Vec::new();
    let mut optional = 0;
    for (name, yaml) in all {
        // An error is an option that has to be there
        let Ok(config) = yaml_serde::from_value::<Config>(Value::Mapping(yaml)) else {
            continue;
        };
        optional += 1;
        let read = yaml_serde::to_value(config).unwrap();
        let value = name.split('.').fold(&read, |value, key| &value[key]);
        // With nothing in it, the default is where the option is used
        if !value.is_null() && read != Value::Mapping(default.clone()) {
            differ.push(name);
        }
    }
    assert!(optional > 100, "{optional}");
    assert_eq!(differ, Vec::<String>::new());
}

#[test]
fn values_that_leave_the_server_without_work_are_refused() {
    Config::default().validate().unwrap();
    type Change = fn(&mut Config);
    let cases: [(&str, Change); 11] = [
        ("agent.listen", |c| c.agent.listen = "localhost".into()),
        ("Invalid blocked CIDR", |c| {
            c.ssrf.blocked_cidrs = vec!["10.0.0.0/99".into()]
        }),
        ("scheduler.events_retention_days", |c| {
            c.scheduler.events_retention_days = Some(0)
        }),
        ("scheduler.check_results_retention_days", |c| {
            c.scheduler.check_results_retention_days = Some(u32::MAX)
        }),
        ("scheduler.incidents_retention_days", |c| {
            c.scheduler.incidents_retention_days = Some(6)
        }),
        ("scheduler.inventory_retention_days", |c| {
            c.scheduler.inventory_retention_days = Some(1_000_001)
        }),
        ("scheduler.retention_prune_interval", |c| {
            c.scheduler.retention_prune_interval = Some(0)
        }),
        ("synthetic_checks.interval", |c| {
            c.synthetic_checks.interval = Some(0)
        }),
        ("requires api.enabled", |c| {
            c.collector.enabled = true;
            c.api.enabled = false;
        }),
        ("collector.max_results_per_agent", |c| {
            c.collector.max_results_per_agent = 999
        }),
        ("collector.max_events_per_agent", |c| {
            c.collector.max_events_per_agent = 1_000_000_001
        }),
    ];
    for (told, change) in cases {
        let mut config = Config::default();
        change(&mut config);
        let refused = format!("{:#}", config.validate().unwrap_err());
        assert!(refused.contains(told), "{told}: {refused}");
    }

    // The interval of what is turned off says nothing
    let mut config = Config::default();
    config.synthetic_checks.interval = Some(0);
    config.synthetic_checks.enabled = Some(false);
    config.validate().unwrap();
}

#[test]
fn an_address_with_a_password_is_refused_without_it() {
    let url = "https://netwatch:s3cret@central.example";
    let mut config = Config::default();
    config.telegram.api_base_url = url.into();
    let telegram = format!("{:#}", config.validate().unwrap_err());
    let mut config = Config::default();
    config.upstream.enabled = true;
    config.upstream.agent_id = "a".into();
    config.upstream.site_id = "s".into();
    config.upstream.url = url.into();
    let upstream = format!("{:#}", config.validate().unwrap_err());
    for (told, option) in [
        (telegram, "telegram.api_base_url"),
        (upstream, "upstream.url"),
    ] {
        assert_eq!(told, format!("{option}: must not contain credentials"));
    }
}

/// What the documents tell to copy: a whole configuration as it is, and a part of one over the
/// template.
#[test]
fn the_examples_of_the_documents_are_valid() {
    fn put(under: &mut Value, over: &Value) {
        match (under, over) {
            (Value::Mapping(under), Value::Mapping(over)) => {
                for (key, value) in over {
                    match under.get_mut(key) {
                        Some(old) => put(old, value),
                        None => drop(under.insert(key.clone(), value.clone())),
                    }
                }
            }
            (under, over) => *under = over.clone(),
        }
    }
    /// The blocks between ```yaml and ```, without the margin of a list.
    fn blocks(text: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            let Some(margin) = line.strip_suffix("```yaml") else {
                continue;
            };
            let inside = lines.by_ref().take_while(|l| l.trim() != "```");
            let inside = inside.map(|l| l.strip_prefix(margin).unwrap_or(l));
            found.push(inside.collect::<Vec<_>>().join("\n"));
        }
        found
    }
    // Compose and Prometheus
    const OF_OTHERS: [&str; 8] = [
        "services",
        "volumes",
        "environment",
        "deploy",
        "global",
        "scrape_configs",
        "scrape_interval",
        "targets",
    ];
    let variable = regex::Regex::new(r"\$\{([A-Z0-9_]+)\}").unwrap();
    // Its lists with nothing but comments would be written back as `null`. And the expected
    // inventory of the example is that of this target.
    let template = example(&[
        ("  rules:\n", "  rules: []\n"),
        ("  checks:\n", "  checks: []\n"),
        (
            "  targets: []\n",
            "  targets: [{id: core-sw-1, address: 192.0.2.10, version: v2c, community: x}]\n",
        ),
    ]);
    let template: Value = yaml_serde::from_str(&template).unwrap();

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let documents = fs::read_dir(root.join("docs")).unwrap();
    let documents = documents.map(|file| file.unwrap().path());
    let documents = documents.filter(|path| path.extension().is_some_and(|e| e == "md"));
    let (mut whole, mut parts, mut wrong) = (0, 0, Vec::new());
    for path in documents.chain([root.join("README.md")]) {
        for block in blocks(&fs::read_to_string(&path).unwrap()) {
            let place = || {
                let first = block.lines().find(|l| !l.trim_start().starts_with('#'));
                format!("{}: {:?}", path.display(), first.unwrap_or_default())
            };
            let written = variable.replace_all(&block, "a-value-for-$1");
            let value: Value = match yaml_serde::from_str(&written) {
                Ok(value) => value,
                Err(e) => {
                    wrong.push(format!("{}: {e}", place()));
                    continue;
                }
            };
            let in_section = |section: &str, value: Value| {
                Value::Mapping(Mapping::from_iter([(section.into(), value)]))
            };
            let value = match value {
                Value::Sequence(_) => in_section("synthetic_checks", in_section("checks", value)),
                Value::Mapping(ref m) if m.contains_key("rules") => in_section("alert", value),
                value => value,
            };
            let sections = value.as_mapping().unwrap();
            if OF_OTHERS.iter().any(|name| sections.contains_key(*name)) {
                continue;
            }
            // An excerpt says that there is more
            let complete = ["agent", "storage"].map(|name| sections.contains_key(name))
                == [true; 2]
                && !block.contains("# ...");
            let yaml = if complete {
                whole += 1;
                written.into_owned()
            } else {
                parts += 1;
                let mut all = template.clone();
                put(&mut all, &value);
                yaml_serde::to_string(&all).unwrap()
            };
            match read(&yaml) {
                Ok(file) if !file.unknown.is_empty() => {
                    wrong.push(format!("{}: unknown {:?}", place(), file.unknown))
                }
                Ok(mut file) => {
                    // Windows has no captures, and refuses the examples that turn them on
                    file.config.capture.enabled &= !cfg!(windows);
                    if let Err(e) = file.config.validate() {
                        wrong.push(format!("{}: {e:#}", place()));
                    }
                }
                Err(e) => wrong.push(format!("{}: {e:#}", place())),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(whole >= 3 && parts >= 30, "{whole} whole and {parts} parts");
}
