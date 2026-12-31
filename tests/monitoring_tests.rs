//! TCP and ICMP checks against local sockets and the system `ping`, and the options of the
//! synthetic checks (DNS: `src/monitoring/dns.rs`; TLS: `tests/tls_check_tests.rs`).

use netwatch::config::SyntheticChecksConfig;
use netwatch::monitoring::{run_icmp_check, run_tcp_check, TcpCheck};
use netwatch::ssrf::{SsrfConfig, SsrfPolicy};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

fn policy(config: SsrfConfig) -> SsrfPolicy {
    SsrfPolicy::new(SsrfConfig {
        allow_loopback: true,
        ..config
    })
    .unwrap()
}

fn check(host: &str, port: u16) -> TcpCheck {
    TcpCheck {
        host: host.to_string(),
        port,
        // Windows takes two seconds to say that a port of its own is closed
        timeout_ms: 5000,
        expected_banner: None,
    }
}

/// A server that sends each piece, a moment apart, and then closes or stays silent.
async fn greeter(pieces: &'static [&'static str], closes: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                for piece in pieces {
                    let _ = stream.write_all(piece.as_bytes()).await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                if !closes {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn an_open_port_passes_by_address_and_by_name() {
    let port = greeter(&[], false).await;
    let policy = policy(SsrfConfig::default());
    for (host, policy) in [
        ("127.0.0.1", Some(&policy)),
        ("localhost", Some(&policy)),
        // The CLI has no policy; until 2026-12-23 it did not accept names either
        ("localhost", None),
    ] {
        let (res, phases) = run_tcp_check(policy, &check(host, port)).await;
        assert_eq!(res.error, None, "{host}");
        assert_eq!(res.target, format!("{host}:{port}"));
        assert!(res.success && res.latency_ms.is_some());
        assert_eq!(phases.dns_ms.is_some(), host == "localhost");
        assert!(phases.connect_ms.is_some() && phases.ttfb_ms.is_none());
    }
}

/// Every failure used to be reported as "SSRF validation failed", also the ones of the network.
#[tokio::test]
async fn a_failure_is_an_ssrf_refusal_only_when_the_policy_refuses() {
    let port = 1; // Nobody has it, and no other test can take it
    let open = policy(SsrfConfig::default());
    let (res, _) = run_tcp_check(Some(&open), &check("127.0.0.1", port)).await;
    assert_eq!(res.evidence, "tcp_probe");
    let error = res.error.unwrap();
    assert!(error.starts_with("connect: 127.0.0.1:"), "{error}");
    assert_eq!(res.latency_ms, None);

    let (res, _) = run_tcp_check(Some(&open), &check("no-such-name.invalid", port)).await;
    assert_eq!(res.evidence, "tcp_probe");
    let error = res.error.unwrap();
    assert!(error.contains("dns"), "{error}");

    let closed = SsrfPolicy::new(SsrfConfig::default()).unwrap();
    let web_only = policy(SsrfConfig {
        allowed_ports: vec![443],
        ..Default::default()
    });
    for policy in [&closed, &web_only] {
        let (res, phases) = run_tcp_check(Some(policy), &check("127.0.0.1", port)).await;
        assert_eq!(res.evidence, "ssrf_validation", "{:?}", res.error);
        assert_eq!(phases.connect_ms, None);
    }
}

#[tokio::test]
async fn the_greeting_of_the_server_can_be_checked() {
    let run = |port, expected: &str| {
        let check = TcpCheck {
            timeout_ms: 1500,
            expected_banner: Some(expected.to_string()),
            ..check("127.0.0.1", port)
        };
        async move { run_tcp_check(None, &check).await }
    };
    // In two pieces, and the server says nothing else
    let ssh = greeter(&["SSH-2.0-Open", "SSH_9.6\r\n"], false).await;
    let (res, phases) = run(ssh, "OpenSSH_9").await;
    assert_eq!(res.error, None);
    assert!(phases.ttfb_ms.is_some());

    let (res, _) = run(ssh, "dropbear").await;
    assert_eq!(
        res.error.unwrap(),
        r#"banner: "SSH-2.0-OpenSSH_9.6" does not contain "dropbear""#
    );
    let full = greeter(&["421 too many connections\r\n"], true).await;
    let (res, _) = run(full, "220").await;
    assert_eq!(
        res.error.unwrap(),
        r#"banner: "421 too many connections" does not contain "220""#
    );
    let (res, _) = run(greeter(&[], true).await, "220").await;
    assert_eq!(
        res.error.unwrap(),
        "banner: the server closed without sending anything"
    );
    let (res, _) = run(greeter(&[], false).await, "220").await;
    assert_eq!(res.error.unwrap(), "timeout after 1500 ms (banner)");
}

/// ICMP has no ports: with `ssrf.allowed_ports` every ping was refused, because the check
/// asked for port 0.
#[tokio::test]
async fn a_ping_answers_whatever_the_ports_of_the_policy() {
    let web_only = policy(SsrfConfig {
        allowed_ports: vec![443],
        ..Default::default()
    });
    for (target, policy) in [("127.0.0.1", Some(&web_only)), ("localhost", None)] {
        let (res, quality) = run_icmp_check(policy, target, 2, 1000).await;
        assert_eq!(res.error, None, "{target}");
        assert_eq!(
            (res.target.as_str(), res.evidence.as_str()),
            (target, "icmp")
        );
        assert!(res.success && res.latency_ms.is_some());
        let quality = quality.unwrap();
        assert_eq!((quality.sent, quality.received), (2, 2));
    }
}

#[tokio::test]
async fn a_failed_ping_says_why() {
    // Nothing is sent to a broadcast address, except by macOS, whose hosts answer to it. That one
    // needs to be told the interface of a link-local address
    let refused = if cfg!(target_os = "macos") {
        "fe80::1"
    } else {
        "255.255.255.255"
    };
    let (res, quality) = run_icmp_check(None, refused, 1, 1000).await;
    assert_eq!((res.success, res.evidence.as_str()), (false, "icmp"));
    let error = res.error.unwrap();
    assert!(error.starts_with("ping: "), "{error}");
    assert!(!error.contains("ping6"), "{error}");
    assert_eq!(quality, None);

    let blocked = SsrfPolicy::new(SsrfConfig::default()).unwrap();
    let (res, _) = run_icmp_check(Some(&blocked), "127.0.0.1", 1, 1000).await;
    assert_eq!(res.evidence, "ssrf_validation", "{:?}", res.error);
}

/// A check whose options are wrong, or belong to another type of check, stops the startup:
/// ignoring them would leave the operator thinking that they are being checked.
#[test]
fn the_options_of_the_checks_are_validated() {
    let validate = |checks: Vec<Value>| {
        let checks: Vec<Value> = checks
            .into_iter()
            .map(|options| {
                let mut check = json!({
                    "id": "c1", "name": "C", "check_type": "dns", "target": "example.test",
                    "enabled": true
                });
                let fields = check.as_object_mut().unwrap();
                fields.extend(options.as_object().unwrap().clone());
                check
            })
            .collect();
        serde_json::from_value::<SyntheticChecksConfig>(json!({ "checks": checks }))
            .unwrap()
            .validate()
    };
    for good in [
        json!({ "record_type": "mx", "expected_answers": ["mail.example.test"] }),
        json!({ "dns_server": "192.0.2.53", "dnssec": true }),
        json!({ "check_type": "tls", "starttls": "smtp" }),
        json!({ "check_type": "tls", "expiry_warning_days": [7, 30, 14] }),
        json!({ "check_type": "tcp", "port": 22, "expected_body": "SSH-2.0" }),
    ] {
        assert_eq!(validate(vec![good.clone()]), Ok(()), "{good}");
    }
    for (bad, why) in [
        (
            json!({ "record_type": "AAA" }),
            "record_type \"AAA\" must be one of A, AAAA",
        ),
        (
            json!({ "expected_answers": ["web"] }),
            "\"web\" must be an IP address or network",
        ),
        (
            json!({ "dns_server": "dns.test" }),
            "dns_server \"dns.test\" must be an IP address",
        ),
        (
            json!({ "check_type": "https", "dnssec": true }),
            "are for dns checks",
        ),
        (json!({ "starttls": "imap" }), "starttls is for tls checks"),
        (
            json!({ "check_type": "https", "expiry_warning_days": [30] }),
            "expiry_warning_days is for tls checks",
        ),
        (
            json!({ "check_type": "tls", "expiry_warning_days": [30, 14, 7, 1] }),
            "up to three different numbers",
        ),
        (
            json!({ "check_type": "tls", "expiry_warning_days": [30, 30] }),
            "up to three different numbers",
        ),
        (
            json!({ "check_type": "tls", "expiry_warning_days": [30, 0] }),
            "up to three different numbers",
        ),
        (json!({ "id": " " }), "the id is empty or repeated"),
    ] {
        let error = validate(vec![bad]).unwrap_err();
        assert!(error.contains(why), "{error}");
    }
    let twice = validate(vec![json!({}), json!({ "target": "other.test" })]);
    assert_eq!(
        twice.unwrap_err(),
        "synthetic check \"c1\": the id is empty or repeated"
    );
}
