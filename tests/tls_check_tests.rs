//! TLS synthetic checks (`netwatch::monitoring::run_tls_check`) against a local TLS
//! server with the test PKI (`tests/fixtures/tls`): name verification by rustls (IP
//! targets included), `verify_hostname: false`, expiry threshold and warnings, phases,
//! SSRF and error labelling.

use axum::{routing::get, Router};
use netwatch::config::{Config, SyntheticCheck, SyntheticCheckType};
use netwatch::events::{EventBus, EventType, Severity};
use netwatch::monitoring::{run_tls_check, StartTls, TlsCheck};
use netwatch::monitoring_jobs::register_monitoring_jobs;
use netwatch::scheduler::Scheduler;
use netwatch::server::{serve, TlsReloader};
use netwatch::ssrf::{SsrfConfig, SsrfPolicy};
use netwatch::storage::{CheckResultMessage, Storage};
use netwatch::tls::TlsConfig;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_util::sync::{CancellationToken, DropGuard};

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/tls/{}", env!("CARGO_MANIFEST_DIR"), name)
}

fn loopback_policy() -> SsrfPolicy {
    SsrfPolicy::new(SsrfConfig {
        allow_loopback: true,
        ..Default::default()
    })
    .unwrap()
}

/// TLS server with the fixture certificate (`localhost`, `127.0.0.1`) on `bind`.
async fn tls_server(bind: &str) -> Option<(u16, DropGuard)> {
    tls_server_with("server.pem", bind).await
}

/// `cert` has the key of `server.pem`.
async fn tls_server_with(cert: &str, bind: &str) -> Option<(u16, DropGuard)> {
    let listener = TcpListener::bind(bind).await.ok()?;
    let port = listener.local_addr().unwrap().port();
    let config = TlsConfig {
        enabled: true,
        cert_file: Some(fixture(cert)),
        key_file: Some(fixture("server.key")),
        ..TlsConfig::default()
    };
    let tls = TlsReloader::new(config.load_server_config().unwrap().unwrap());
    let token = CancellationToken::new();
    let app = Router::new().route("/", get(|| async { "ok" }));
    tokio::spawn(serve(listener, app, Some(tls), token.clone()));
    Some((port, token.drop_guard()))
}

fn check(host: &str, port: u16) -> TlsCheck {
    TlsCheck {
        host: host.to_string(),
        port,
        timeout_ms: 3000,
        check_expiry_days: Some(30),
        verify_hostname: true,
        ca_file: Some(fixture("ca.pem")),
        starttls: None,
    }
}

/// An IP target is verified against the IP SAN; before 2026-12-23 the check compared
/// it with the DNS SANs and always failed with "hostname verification failed".
#[tokio::test]
async fn ip_and_name_targets_pass_and_report_their_phases() {
    let (port, _server) = tls_server("127.0.0.1:0").await.unwrap();

    let (res, phases, _) = run_tls_check(&loopback_policy(), &check("127.0.0.1", port)).await;
    assert!(res.success, "{:?}", res.error);
    assert_eq!(res.protocol, "tls");
    assert_eq!(res.evidence, "tls_probe");
    assert_eq!(res.target, format!("127.0.0.1:{port}"));
    assert!(res.latency_ms.is_some());
    assert_eq!(phases.dns_ms, None, "IP literal");
    assert!(phases.connect_ms.is_some() && phases.tls_ms.is_some());
    assert_eq!(phases.ttfb_ms, None, "a TLS check sends no request");

    let (res, phases, _) = run_tls_check(&loopback_policy(), &check("localhost", port)).await;
    assert!(res.success, "{:?}", res.error);
    assert!(phases.dns_ms.is_some());
}

/// Errors after the SSRF validation used to come back as "SSRF validation failed".
#[tokio::test]
async fn an_unknown_issuer_is_a_tls_failure_not_an_ssrf_refusal() {
    let (port, _server) = tls_server("127.0.0.1:0").await.unwrap();
    let (res, phases, valid_until) = run_tls_check(
        &loopback_policy(),
        &TlsCheck {
            ca_file: None,
            ..check("localhost", port)
        },
    )
    .await;
    assert!(!res.success);
    assert_eq!(res.evidence, "tls_probe");
    let error = res.error.unwrap();
    assert!(
        error.starts_with("tls: invalid peer certificate"),
        "{error}"
    );
    assert!(phases.tls_ms.is_some());
    assert_eq!(valid_until, None);
}

#[tokio::test]
async fn the_expiry_threshold_fails_the_check() {
    let (port, _server) = tls_server("127.0.0.1:0").await.unwrap();
    // The fixture certificates are valid for about a hundred years
    let (res, _, valid_until) = run_tls_check(
        &loopback_policy(),
        &TlsCheck {
            check_expiry_days: Some(100_000),
            ..check("localhost", port)
        },
    )
    .await;
    assert!(!res.success);
    let error = res.error.unwrap();
    assert!(error.starts_with("certificate expires in "), "{error}");
    assert_eq!(res.latency_ms, None);
    // The date is known also when it is the reason
    let valid_until = valid_until.unwrap().to_rfc3339();
    assert!(valid_until.starts_with("2126-11-29T"), "{valid_until}");
}

/// Its handshake fails, and the date is known too: a name may have one server with a new
/// certificate and another one with this.
#[tokio::test]
async fn it_is_known_when_an_expired_certificate_ended() {
    let bind = "127.0.0.1:0";
    let (port, _server) = tls_server_with("expired.pem", bind).await.unwrap();
    let (res, _, valid_until) = run_tls_check(&loopback_policy(), &check("localhost", port)).await;
    let error = res.error.unwrap();
    assert!(
        error.starts_with("tls: invalid peer certificate: certificate expired"),
        "{error}"
    );
    let valid_until = valid_until.unwrap().to_rfc3339();
    assert_eq!(valid_until, "2026-02-01T00:00:00+00:00");
}

#[tokio::test]
async fn a_certificate_about_to_expire_is_told_and_its_check_passes() {
    let (port, _server) = tls_server("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = Arc::new(Storage::connect(path.to_str().unwrap()).await.unwrap());
    let bus = Arc::new(EventBus::new());
    let mut events = bus.subscribe();
    let (tx, mut results) = tokio::sync::mpsc::channel(10);
    let mut config = Config::default();
    config.discovery.enabled = false;
    config.synthetic_checks.checks = vec![SyntheticCheck {
        id: "shop".to_string(),
        check_type: SyntheticCheckType::Tls,
        target: "127.0.0.1".to_string(),
        port: Some(port),
        ca_file: Some(fixture("ca.pem")),
        expiry_warning_days: vec![100_000],
        enabled: true,
        ..Default::default()
    }];
    let (mut scheduler, policy) = (Scheduler::new(1), Arc::new(loopback_policy()));
    register_monitoring_jobs(&mut scheduler, storage, bus, tx, &config, policy)
        .await
        .unwrap();
    let running = tokio::spawn(async move { scheduler.run().await });
    let told = tokio::time::timeout(Duration::from_secs(60), events.recv());
    let told = told.await.expect("it is told").unwrap();
    running.abort();
    assert_eq!(told.event_type, EventType::ThresholdBreached);
    assert_eq!(told.severity, Severity::Warning);
    assert_eq!(
        told.metadata["title"],
        "Certificate expires on 2126-11-29: shop"
    );
    let Some(CheckResultMessage::WriteCheckResult(result)) = results.recv().await else {
        panic!("a result of the check");
    };
    assert!(result.success, "{:?}", result.error);
}

/// `verify_hostname: false` used to have no effect: rustls still checked the name.
#[tokio::test]
async fn verify_hostname_false_accepts_a_certificate_for_another_name() {
    // ::1 is not in the certificate (localhost and 127.0.0.1 are)
    let Some((port, _server)) = tls_server("[::1]:0").await else {
        eprintln!("skipped: no IPv6 loopback");
        return;
    };
    let (res, _, _) = run_tls_check(&loopback_policy(), &check("::1", port)).await;
    assert!(!res.success);
    let error = res.error.unwrap();
    assert!(error.contains("not valid for name"), "{error}");

    let (res, _, _) = run_tls_check(
        &loopback_policy(),
        &TlsCheck {
            verify_hostname: false,
            ..check("::1", port)
        },
    )
    .await;
    assert!(res.success, "{:?}", res.error);
}

#[tokio::test]
async fn the_ssrf_policy_and_the_timeout_apply() {
    let (port, _server) = tls_server("127.0.0.1:0").await.unwrap();
    let blocked = SsrfPolicy::new(SsrfConfig::default()).unwrap();
    for host in ["127.0.0.1", "localhost", "::ffff:127.0.0.1"] {
        let (res, phases, _) = run_tls_check(&blocked, &check(host, port)).await;
        assert_eq!(res.evidence, "ssrf_validation", "{host}: {:?}", res.error);
        assert_eq!(phases.connect_ms, None, "{host}");
    }

    // Accepts the connection and never answers the ClientHello
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            held.push(stream);
        }
    });
    let (res, _, _) = run_tls_check(
        &loopback_policy(),
        &TlsCheck {
            timeout_ms: 1000,
            ..check("127.0.0.1", silent_port)
        },
    )
    .await;
    assert_eq!(
        res.error.as_deref(),
        Some("timeout after 1000 ms (tls handshake)")
    );
}

/// A mail server on its submission port: clear text until STARTTLS, then TLS.
#[tokio::test]
async fn starttls_reaches_the_certificate_of_a_mail_server() {
    let config = TlsConfig {
        enabled: true,
        cert_file: Some(fixture("server.pem")),
        key_file: Some(fixture("server.key")),
        ..TlsConfig::default()
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(config.load_server_config().unwrap().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                stream.write_all(b"220 mx ESMTP\r\n").await.unwrap();
                let mut client = BufReader::new(&mut stream);
                let mut said = String::new();
                client.read_line(&mut said).await.unwrap();
                assert_eq!(said, "EHLO netwatch\r\n");
                client
                    .write_all(b"250-mx\r\n250 STARTTLS\r\n")
                    .await
                    .unwrap();
                said.clear();
                client.read_line(&mut said).await.unwrap();
                assert_eq!(said, "STARTTLS\r\n");
                client.write_all(b"220 go ahead\r\n").await.unwrap();
                let _ = acceptor.accept(stream).await;
            });
        }
    });

    let mail = TlsCheck {
        starttls: Some(StartTls::Smtp),
        ..check("localhost", port)
    };
    let (res, phases, _) = run_tls_check(&loopback_policy(), &mail).await;
    assert_eq!(res.error, None);
    assert!(phases.tls_ms.is_some());

    let (res, _, _) = run_tls_check(
        &loopback_policy(),
        &TlsCheck {
            check_expiry_days: Some(1_000_000),
            ..mail.clone()
        },
    )
    .await;
    assert!(res.error.unwrap().starts_with("certificate expires in"));

    // Another protocol does not understand this server
    let (res, _, _) = run_tls_check(
        &loopback_policy(),
        &TlsCheck {
            starttls: Some(StartTls::Imap),
            ..mail
        },
    )
    .await;
    assert_eq!(
        res.error.unwrap(),
        r#"starttls: the server answered "220 mx ESMTP" to "the connection""#
    );
}
