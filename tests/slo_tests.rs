use chrono::{DateTime, Duration, SecondsFormat, Utc};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState};
use netwatch::config::Config;
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::slo::{compute_slo, SloQuery};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use reqwest::Client;
use serde_json::Value;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use tokio::net::TcpListener;

async fn storage(dir: &TempDir) -> Arc<Storage> {
    let db = dir.path().join("test.sqlite");
    Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap())
}

async fn insert_check(st: &Storage, entity: &str, protocol: &str, success: bool, minutes_ago: i64) {
    let at = Utc::now() - Duration::minutes(minutes_ago);
    let at = at.to_rfc3339_opts(SecondsFormat::Millis, true);
    insert_check_at(st, entity, protocol, success, &at).await;
}

async fn insert_check_at(st: &Storage, entity: &str, protocol: &str, success: bool, at: &str) {
    sqlx::query(
        "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, observed_at) \
         VALUES (?, ?, 'Device', '10.0.0.1', ?, ?, ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(entity)
    .bind(protocol)
    .bind(success)
    .bind(at)
    .execute(&st.pool)
    .await
    .unwrap();
}

/// 100 ICMP checks, one per minute; checks 10..20 minutes ago failed.
async fn seed(st: &Storage) {
    for i in 0..100 {
        insert_check(st, "device-1", "icmp", !(10..20).contains(&i), i).await;
    }
    // Unrelated protocol/entity must not leak into the results
    insert_check(st, "device-1", "tcp", false, 1).await;
    insert_check(st, "device-2", "icmp", false, 1).await;
}

/// Boundaries sit half a minute off the checks (one per whole minute). `now` is the one of the
/// checks: writing many of them can take longer than that.
async fn insert_past_silence(
    st: &Storage,
    now: DateTime<Utc>,
    entity: &str,
    from_min_ago: i64,
    to_min_ago: i64,
) {
    let f = |m: i64| {
        (now - Duration::seconds(m * 60 + 30)).to_rfc3339_opts(SecondsFormat::Millis, true)
    };
    sqlx::query(
        "INSERT INTO silences (id, entity_id, reason, created_by, created_at, starts_at, expires_at) \
         VALUES (?, ?, 'planned work', 'ops', ?, ?, ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(entity)
    .bind(f(from_min_ago + 5))
    .bind(f(from_min_ago))
    .bind(f(to_min_ago))
    .execute(&st.pool)
    .await
    .unwrap();
}

fn query<'a>(entity: &'a str, exclude: bool) -> SloQuery<'a> {
    SloQuery {
        entity_id: entity,
        entity_type: None,
        protocol: Some("icmp"),
        target: 0.99,
        window: Duration::hours(24),
        now: Utc::now(),
        exclude_maintenance: exclude,
        labels: None,
    }
}

#[tokio::test]
async fn availability_and_budget_from_persisted_checks() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;

    let r = compute_slo(&st.pool, query("device-1", true))
        .await
        .unwrap();
    assert_eq!((r.total_checks, r.successful_checks), (100, 90));
    assert_eq!(r.availability, Some(0.9));
    let b = r.error_budget.unwrap();
    // 10% failures against a 1% allowance = 10x the budget
    assert!((b.consumed_ratio - 10.0).abs() < 1e-9);
    assert_eq!(b.remaining_ratio, 0.0);
}

#[tokio::test]
async fn no_observations_is_no_data_not_an_outage() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    let r = compute_slo(&st.pool, query("ghost", true)).await.unwrap();
    assert_eq!(r.status, "no_data");
    assert_eq!(r.availability, None);
    assert!(r.error_budget.is_none());
}

#[tokio::test]
async fn window_limits_observations() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;
    let mut q = query("device-1", true);
    q.window = Duration::minutes(30);
    let r = compute_slo(&st.pool, q).await.unwrap();
    // minutes 0..=29 ago: 30 checks, 10 of them failed
    assert_eq!((r.total_checks, r.successful_checks), (30, 20));
}

/// The dates are text, with a fraction or without it.
#[tokio::test]
async fn the_window_begins_and_ends_when_it_says() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    for (at, inside) in [
        ("2026-12-24T23:59:59.499+00:00", false),
        ("2026-12-24T23:59:59.500+00:00", true),
        ("2026-12-24T23:59:59.501Z", true),
        ("2026-12-25T00:00:00+00:00", true),
        ("2026-12-25T00:59:59Z", true),
        ("2026-12-25T00:59:59.500+00:00", true),
        ("2026-12-25T00:59:59.501+00:00", false),
    ] {
        insert_check_at(&st, "device-1", "icmp", inside, at).await;
    }
    let mut q = query("device-1", true);
    q.window = Duration::hours(1);
    q.now = "2026-12-25T00:59:59.500Z".parse().unwrap();
    let r = compute_slo(&st.pool, q).await.unwrap();
    assert_eq!((r.total_checks, r.successful_checks), (5, 5));
}

#[tokio::test]
async fn maintenance_window_is_excluded_when_requested() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;
    // Covers the 10 failures plus the successes at 9, 20, 21 and 22 minutes ago
    insert_past_silence(&st, Utc::now(), "device-1", 22, 8).await;
    // A silence for another entity must not matter
    insert_past_silence(&st, Utc::now(), "device-2", 60, 1).await;

    let with = compute_slo(&st.pool, query("device-1", true))
        .await
        .unwrap();
    assert_eq!(with.excluded_maintenance_checks, 14);
    assert_eq!((with.total_checks, with.successful_checks), (86, 86));
    assert_eq!(with.error_budget.unwrap().consumed_ratio, 0.0);

    let without = compute_slo(&st.pool, query("device-1", false))
        .await
        .unwrap();
    assert_eq!(without.excluded_maintenance_checks, 0);
    assert_eq!((without.total_checks, without.successful_checks), (100, 90));
}

#[tokio::test]
async fn subnet_and_tag_silences_exclude_maintenance_of_the_entities_they_match() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;
    // Same window as above, but selected by tag (labels come from the config).
    let f = |m: i64| {
        (Utc::now() - Duration::seconds(m * 60 + 30)).to_rfc3339_opts(SecondsFormat::Millis, true)
    };
    sqlx::query(
        "INSERT INTO silences (id, tag, reason, created_by, created_at, starts_at, expires_at) \
         VALUES ('s1', 'rack-4', 'planned work', 'ops', ?, ?, ?)",
    )
    .bind(f(27))
    .bind(f(22))
    .bind(f(8))
    .execute(&st.pool)
    .await
    .unwrap();

    let mut labels = netwatch::silences::EntityLabels::default();
    labels.insert("device-1", vec![], vec!["rack-4".to_string()]);
    let with_labels = SloQuery {
        labels: Some(&labels),
        ..query("device-1", true)
    };
    let r = compute_slo(&st.pool, with_labels).await.unwrap();
    assert_eq!(r.excluded_maintenance_checks, 14);
    // Without the labels the tag is unknown and nothing is excluded.
    let r = compute_slo(&st.pool, query("device-1", true))
        .await
        .unwrap();
    assert_eq!(r.excluded_maintenance_checks, 0);

    // A subnet silence matches a device whose id is its IP: the checks 5-9
    // minutes ago failed during the maintenance and are excluded.
    for i in 0..10 {
        insert_check(&st, "10.7.0.9", "icmp", i < 5, i).await;
    }
    sqlx::query(
        "INSERT INTO silences (id, subnet, reason, created_by, created_at, starts_at, expires_at) \
         VALUES ('s2', '10.7.0.0/16', 'planned work', 'ops', ?, ?, ?)",
    )
    .bind(f(15))
    .bind(f(10))
    .bind(f(4))
    .execute(&st.pool)
    .await
    .unwrap();
    let r = compute_slo(&st.pool, query("10.7.0.9", true))
        .await
        .unwrap();
    assert_eq!(r.excluded_maintenance_checks, 5);
    assert_eq!((r.total_checks, r.successful_checks), (5, 5));
}

#[tokio::test]
async fn cancelled_silence_only_excludes_until_cancellation() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;
    // Window nominally covers minutes 22..8 ago but was cancelled 15 minutes ago
    insert_past_silence(&st, Utc::now(), "device-1", 22, 8).await;
    let cancelled_at =
        (Utc::now() - Duration::seconds(15 * 60 + 30)).to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query("UPDATE silences SET cancelled_at = ?, cancelled_by = 'ops'")
        .bind(cancelled_at)
        .execute(&st.pool)
        .await
        .unwrap();

    let r = compute_slo(&st.pool, query("device-1", true))
        .await
        .unwrap();
    // Excluded: minutes 22..=16 ago (7 checks, all successes except 16..19 -> 4 failures)
    assert_eq!(r.excluded_maintenance_checks, 7);
    assert_eq!((r.total_checks, r.successful_checks), (93, 87));
}

#[tokio::test]
async fn invalid_target_is_rejected() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    for t in [0.0, 1.0, 1.5] {
        let mut q = query("device-1", true);
        q.target = t;
        assert!(compute_slo(&st.pool, q).await.is_err());
    }
}

/// A device that answers SNMP, whose ping fails.
async fn two_things_with_one_id(st: &Storage, id: &str) {
    for i in 0..10 {
        insert_check(st, id, "icmp", false, i).await;
        insert_check(st, id, "snmp", true, i).await;
    }
    sqlx::query("UPDATE check_results SET entity_type = 'Service' WHERE protocol = 'icmp'")
        .execute(&st.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_objective_is_of_one_of_the_two_things_with_the_same_id() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    two_things_with_one_id(&st, "router").await;
    let of = |entity_type, protocol| SloQuery {
        entity_type,
        protocol,
        ..query("router", true)
    };
    for (asked, counted) in [
        (of(Some("device"), None), (10, 10)),
        (of(Some("service"), None), (10, 0)),
        (of(None, None), (20, 10)),
        // It has none of a device: the type may be only that of the incident
        (of(Some("device"), Some("icmp")), (10, 0)),
        (of(Some("gateway"), None), (20, 10)),
    ] {
        let which = (asked.entity_type, asked.protocol);
        let report = compute_slo(&st.pool, asked).await.unwrap();
        let got = (report.total_checks, report.successful_checks);
        assert_eq!(got, counted, "{which:?}");
    }
}

#[tokio::test]
async fn slo_endpoint_reports_budget_and_burn() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;
    two_things_with_one_id(&st, "router").await;
    two_things_with_one_id(&st, "switch").await;

    let slo = "{fast_burn_rate: 12, slow_burn_rate: 11, objectives: [
        {entity_id: device-1, protocol: icmp, target: 95, fast_burn_rate: 1.5, slow_burn_rate: 1},
        {entity_id: router, entity_type: service, target: 90},
        {entity_id: switch, target: 90}]}";
    let config = Config {
        slo: yaml_serde::from_str(slo).unwrap(),
        ..Config::default()
    };
    config.validate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let state = AppState::new(
        st,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig {
            enabled: false,
            ..AuthConfig::default()
        })),
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(config),
    );
    let app = router(state);
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });

    let client = Client::new();
    let body: Value = client
        .get(format!(
            "{base}/api/v1/slo?entity_id=device-1&target=99&protocol=icmp&window=24h"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["report"]["total_checks"], 100);
    assert_eq!(body["report"]["availability"], 0.9);
    // Last hour: 10 failures in 60 checks (16.7x); last 6h: 10 in 100 (10x), which is not enough
    // for the burn rates of the section
    assert!(body["burn"]["rate_1h"].as_f64().unwrap() > 14.4);
    assert!((body["burn"]["rate_6h"].as_f64().unwrap() - 10.0).abs() < 1e-9);
    assert_eq!(body["burn"]["status"], "ok");
    assert_eq!(body["burn"]["fast_burn_rate"], 12.0);
    // What is an objective is judged with its own burn rates: 10 failures in 60 checks and in
    // 100, with 5 % allowed, are 3.3 and 2 times too fast
    let url = format!("{base}/api/v1/slo?entity_id=device-1&target=95&protocol=icmp");
    let body: Value = client.get(url).send().await.unwrap().json().await.unwrap();
    assert_eq!(body["burn"]["fast_burn_rate"], 1.5);
    assert_eq!(body["burn"]["status"], "fast_burn");
    // And only with the results of its own type, if it says it
    for (asked, checks) in [
        ("router&target=90", 10),
        ("router&target=99", 20),
        ("switch&target=90", 20),
    ] {
        let url = format!("{base}/api/v1/slo?entity_id={asked}");
        let body: Value = client.get(url).send().await.unwrap().json().await.unwrap();
        assert_eq!(body["report"]["total_checks"], checks, "{asked}");
    }

    for bad in [
        "entity_id=device-1&target=100",
        "entity_id=device-1&target=99&window=2d",
        "entity_id=%20&target=99",
    ] {
        let resp = client
            .get(format!("{base}/api/v1/slo?{bad}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{bad}");
    }
}

mod burn_alerts {
    use super::*;
    use netwatch::config::SloConfig;
    use netwatch::events::{EventBus, EventType};
    use netwatch::incidents::{Incident, IncidentSeverity, IncidentStore};
    use netwatch::slo::{SloMonitor, SloObjective};
    use std::collections::HashMap;

    fn objective() -> SloObjective {
        SloObjective {
            entity_id: "device-1".to_string(),
            entity_type: None,
            protocol: Some("icmp".to_string()),
            target: 99.0,
            fast_burn_rate: None,
            slow_burn_rate: None,
        }
    }

    /// One check per minute for the last hour; every other one fails when `failing`.
    async fn seed_hour(st: &Storage, failing: bool) {
        for i in 0..60 {
            insert_check(st, "device-1", "icmp", !(failing && i % 2 == 0), i).await;
        }
    }

    #[test]
    fn two_objectives_cannot_share_an_alert() {
        let of = |protocols: [&str; 2]| -> SloConfig {
            let objective = |protocol| format!("{{entity_id: web, target: 99, {protocol}}}");
            let text = format!("objectives: [{}]", protocols.map(objective).join(", "));
            yaml_serde::from_str(&text).unwrap()
        };
        of(["protocol: tcp", "protocol: http"]).validate().unwrap();
        of(["protocol: tcp", ""]).validate().unwrap();
        for repeated in [["protocol: tcp"; 2], [""; 2]] {
            let error = of(repeated).validate().unwrap_err().to_string();
            assert!(error.contains("objective web: there is another"), "{error}");
        }
    }

    #[tokio::test]
    async fn the_burn_rates_are_those_of_the_objective_or_of_the_section() {
        let dir = tempdir().unwrap();
        let st = storage(&dir).await;
        // Half of the checks fail: with a target of 90 %, five times too fast
        seed_hour(&st, true).await;
        let judged = |slo: SloConfig| {
            let pool = st.pool.clone();
            async move {
                slo.validate().unwrap();
                let bus = Arc::new(EventBus::new());
                let mut rx = bus.subscribe();
                let mut monitor = SloMonitor::new(pool, bus).with_thresholds(slo.thresholds());
                monitor.evaluate(&slo.objectives, Utc::now()).await.unwrap();
                rx.try_recv().ok()
            }
        };
        let of = |section: &str, objective: &str| -> SloConfig {
            let text = format!(
                "{{{section} objectives: [{{entity_id: device-1, entity_type: gateway, \
                   protocol: icmp, target: 90{objective}}}]}}"
            );
            yaml_serde::from_str(&text).unwrap()
        };

        let slo = of("", "");
        // The critical one never fires with this target
        let warnings = slo.unreachable();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("fast_burn_rate is 14.4"),
            "{warnings:?}"
        );
        assert!(warnings[0].contains("10.0 at most"), "{warnings:?}");
        assert!(judged(slo).await.is_none());

        let section = "fast_burn_rate: 8, slow_burn_rate: 3,";
        let slo = of(section, "");
        assert!(slo.unreachable().is_empty());
        let event = judged(slo).await.unwrap();
        assert_eq!(event.severity, netwatch::events::Severity::Warning);
        assert_eq!(event.entity_type, netwatch::events::EntityType::Gateway);
        assert_eq!(event.evidence.threshold.unwrap().threshold, 3.0);

        let event = judged(of(section, ", fast_burn_rate: 4")).await.unwrap();
        assert_eq!(event.severity, netwatch::events::Severity::Critical);
        assert_eq!(event.evidence.threshold.unwrap().threshold, 4.0);

        for (section, objective, whose) in [
            ("fast_burn_rate: 5,", "", "slo:"),
            ("slow_burn_rate: 0,", "", "slo:"),
            ("slow_burn_rate: .nan,", "", "slo:"),
            ("", ", fast_burn_rate: 5", "slo objective device-1:"),
            ("", ", slow_burn_rate: -1", "slo objective device-1:"),
        ] {
            let error = of(section, objective).validate().unwrap_err().to_string();
            assert!(error.contains(whose), "{section}{objective}: {error}");
        }
    }

    #[tokio::test]
    async fn emits_breach_once_then_recovery() {
        let dir = tempdir().unwrap();
        let st = storage(&dir).await;
        seed_hour(&st, true).await;
        let bus = Arc::new(EventBus::new());
        let mut rx = bus.subscribe();
        let mut monitor = SloMonitor::new(st.pool.clone(), bus.clone());
        let objectives = [objective()];

        monitor.evaluate(&objectives, Utc::now()).await.unwrap();
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.event_type, EventType::ThresholdBreached);
        assert_eq!(ev.dedup_key, "slo_burn:device-1:icmp");

        // Same state: no duplicate
        monitor.evaluate(&objectives, Utc::now()).await.unwrap();
        assert!(rx.try_recv().is_err());

        // A flood of recent successes dilutes both windows below the slow threshold
        for _ in 0..700 {
            insert_check(&st, "device-1", "icmp", true, 0).await;
        }
        monitor.evaluate(&objectives, Utc::now()).await.unwrap();
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.event_type, EventType::ThresholdRecovered);
        assert_eq!(ev.dedup_key, "slo_burn:device-1:icmp");
    }

    #[tokio::test]
    async fn what_the_other_one_with_its_id_does_not_answer_is_not_its_failure() {
        let dir = tempdir().unwrap();
        let st = storage(&dir).await;
        two_things_with_one_id(&st, "router").await;
        // If nobody says which one it is about, the failures of both count
        for (entity_type, burns) in [
            (Some("device"), false),
            (Some("service"), true),
            (None, true),
        ] {
            let bus = Arc::new(EventBus::new());
            let mut rx = bus.subscribe();
            let of_the_router = SloObjective {
                entity_id: "router".to_string(),
                entity_type: entity_type.map(str::to_string),
                protocol: None,
                ..objective()
            };
            let mut monitor = SloMonitor::new(st.pool.clone(), bus);
            monitor
                .evaluate(&[of_the_router], Utc::now())
                .await
                .unwrap();
            assert_eq!(rx.try_recv().is_ok(), burns, "{entity_type:?}");
        }
    }

    #[tokio::test]
    async fn a_couple_of_failures_are_not_a_trend() {
        let dir = tempdir().unwrap();
        let st = storage(&dir).await;
        let bus = Arc::new(EventBus::new());
        let mut rx = bus.subscribe();
        let mut monitor = SloMonitor::new(st.pool.clone(), bus.clone());
        // Netwatch has just been installed: two failures of three checks are 67 times too fast
        for (minutes_ago, success) in [(3, true), (2, false), (1, false)] {
            insert_check(&st, "device-1", "icmp", success, minutes_ago).await;
        }
        monitor.evaluate(&[objective()], Utc::now()).await.unwrap();
        assert!(rx.try_recv().is_err());
        insert_check(&st, "device-1", "icmp", false, 0).await;
        monitor.evaluate(&[objective()], Utc::now()).await.unwrap();
        let event = rx.try_recv().unwrap();
        assert_eq!(event.event_type, EventType::ThresholdBreached);
        assert_eq!(event.severity, netwatch::events::Severity::Critical);
    }

    /// After a restart without its check, the failures of the last hours are still there.
    #[tokio::test]
    async fn an_objective_of_what_is_no_longer_checked_is_not_judged() {
        let dir = tempdir().unwrap();
        let st = storage(&dir).await;
        seed_hour(&st, true).await;
        let bus = Arc::new(EventBus::new());
        let mut rx = bus.subscribe();
        let mut config = Config::default();
        config.synthetic_checks.checks = vec![netwatch::config::SyntheticCheck {
            id: "device-1".to_string(),
            check_type: netwatch::config::SyntheticCheckType::Icmp,
            ..Default::default()
        }];
        for (jobs, events) in [(&[][..], 0), (&["synthetic_check_device-1"][..], 1)] {
            let checked = netwatch::unwatched::Checked::new(&config, jobs, None);
            let mut monitor = SloMonitor::new(st.pool.clone(), bus.clone()).with_checked(checked);
            monitor.evaluate(&[objective()], Utc::now()).await.unwrap();
            assert_eq!(rx.len(), events, "{jobs:?}");
        }
        assert_eq!(rx.try_recv().unwrap().dedup_key, "slo_burn:device-1:icmp");
    }

    /// Its alert ends when another one takes its place, and it is announced again if it is back.
    #[tokio::test]
    async fn the_objective_of_a_gateway_that_comes_back_burns_again() {
        let dir = tempdir().unwrap();
        let st = storage(&dir).await;
        let id = "gateway-10.0.0.1";
        for i in 0..60 {
            insert_check(&st, id, "icmp", false, i).await;
        }
        let bus = Arc::new(EventBus::new());
        let mut rx = bus.subscribe();
        let (tell, gateways) = tokio::sync::watch::channel(Default::default());
        let checked = netwatch::unwatched::Checked::new(&Config::default(), &[], Some(gateways));
        let mut monitor = SloMonitor::new(st.pool.clone(), bus).with_checked(checked);
        let of_the_gateway = SloObjective {
            entity_id: id.to_string(),
            ..objective()
        };
        for (gateway, events) in [
            ("gateway-10.0.0.1", 1),
            ("gateway-10.0.0.1", 0),
            ("gateway-10.0.0.2", 0),
            ("gateway-10.0.0.1", 1),
        ] {
            tell.send_replace([gateway.to_string()].into());
            monitor
                .evaluate(std::slice::from_ref(&of_the_gateway), Utc::now())
                .await
                .unwrap();
            assert_eq!(rx.len(), events, "{gateway}");
            while rx.try_recv().is_ok() {}
        }
    }

    #[tokio::test]
    async fn healthy_or_missing_data_emits_nothing() {
        let dir = tempdir().unwrap();
        let st = storage(&dir).await;
        let bus = Arc::new(EventBus::new());
        let mut rx = bus.subscribe();
        let mut monitor = SloMonitor::new(st.pool.clone(), bus.clone());

        // No observations at all
        monitor.evaluate(&[objective()], Utc::now()).await.unwrap();
        assert!(rx.try_recv().is_err());

        seed_hour(&st, false).await;
        monitor.evaluate(&[objective()], Utc::now()).await.unwrap();
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn recovers_an_incident_left_open_before_restart() {
        let dir = tempdir().unwrap();
        let st = storage(&dir).await;
        seed_hour(&st, false).await;
        let incident = Incident::new(
            "slo_burn:device-1:icmp".to_string(),
            "device-1".to_string(),
            "Device".to_string(),
            IncidentSeverity::Critical,
            "burn".to_string(),
            None,
            vec![],
            HashMap::new(),
            None,
        );
        IncidentStore::new(st.pool.clone())
            .create(&incident)
            .await
            .unwrap();

        let bus = Arc::new(EventBus::new());
        let mut rx = bus.subscribe();
        // Fresh monitor = restarted process with no memory of the earlier breach
        let mut monitor = SloMonitor::new(st.pool.clone(), bus.clone());
        monitor.evaluate(&[objective()], Utc::now()).await.unwrap();
        assert_eq!(
            rx.try_recv().unwrap().event_type,
            EventType::ThresholdRecovered
        );
    }

    #[test]
    fn config_validation() {
        let mut cfg = SloConfig::default();
        assert!(cfg.validate().is_ok());
        cfg.objectives.push(objective());
        assert!(cfg.validate().is_ok());

        for bad_target in [0.0, 100.0, 120.0, -1.0] {
            let mut o = objective();
            o.target = bad_target;
            assert!(o.validate().is_err(), "{bad_target}");
        }
        let mut o = objective();
        o.entity_id = " ".to_string();
        assert!(o.validate().is_err());
        let mut o = objective();
        o.entity_type = Some("rack".to_string());
        assert!(o.validate().is_err());
        cfg.interval = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn example_config_loads_and_slo_section_is_optional() {
        for var in ["API_TOKEN", "SNMP_AUTH_PASSWORD", "SNMP_PRIV_PASSWORD"] {
            std::env::set_var(var, "x");
        }
        let example = format!("{}/config.example.yaml", env!("CARGO_MANIFEST_DIR"));
        let cfg = netwatch::config::Config::from_path(&std::path::PathBuf::from(&example)).unwrap();
        assert!(cfg.slo.objectives.is_empty());

        let dir = tempdir().unwrap();
        let original = std::fs::read_to_string(&example).unwrap();

        // Older config files have no `slo` section at all
        let start = original.find("\nslo:\n").unwrap();
        let end = original.find("# Kafka configuration").unwrap();
        let without = format!("{}\n{}", &original[..start], &original[end..]);
        assert!(!without.contains("\nslo:\n"));
        let path = dir.path().join("without_slo.yaml");
        std::fs::write(&path, without).unwrap();
        let cfg = netwatch::config::Config::from_path(&path).unwrap();
        assert!(cfg.slo.enabled && cfg.slo.objectives.is_empty());

        let with = original
            .replace("  interval: 60                      # seconds between evaluations", "  interval: 30")
            .replace(
                "  objectives: []\n",
                "  objectives:\n    - entity_id: \"device-1\"\n      protocol: \"icmp\"\n      target: 99.9\n",
            );
        let path = dir.path().join("with_slo.yaml");
        std::fs::write(&path, with).unwrap();
        let cfg = netwatch::config::Config::from_path(&path).unwrap();
        assert_eq!(cfg.slo.interval, 30);
        assert_eq!(cfg.slo.objectives.len(), 1);
        assert_eq!(cfg.slo.objectives[0].entity_type, None);
        assert!(cfg.slo.validate().is_ok());
    }
}

/// Independent `percentile_cont` (linear interpolation between closest ranks).
fn expected_percentile(sorted: &[f64], p: f64) -> f64 {
    let rank = p / 100.0 * (sorted.len() - 1) as f64;
    let (lo, hi) = (rank.floor() as usize, rank.ceil() as usize);
    sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo as f64)
}

/// 24 hours of ICMP bursts, one per minute, written through the production writer:
/// an outage 3 h ago (30 min), planned maintenance 10-11 h ago (failing, excluded)
/// and a degradation going on right now (2 min). The SLO endpoint (what the web UI
/// shows) must report exactly the values computed by hand below.
#[tokio::test]
async fn a_simulated_day_produces_the_expected_slo_values() {
    use netwatch::storage::{CheckResult, CheckResultMessage, CheckResultWriter};
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqliteSynchronous};

    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    let maintenance = 601..=660;
    let failed = |i: i64| i < 2 || (180..210).contains(&i) || maintenance.contains(&i);
    let loss = |i: i64| {
        if failed(i) {
            100.0
        } else if i % 10 == 0 {
            20.0
        } else {
            0.0
        }
    };
    let jitter = |i: i64| (!failed(i)).then_some((i % 4) as f64 * 0.5);
    let latency = |i: i64| (!failed(i)).then_some(10 + (i % 50) as u128);

    // It does not wait for the disk after each check: on a slow one, 1440 waits take longer than the
    // minute between two checks, and the first ones would be out of the window by the end
    let options = SqliteConnectOptions::new()
        .filename(dir.path().join("test.sqlite"))
        .synchronous(SqliteSynchronous::Off);
    let pool = SqlitePool::connect_with(options).await.unwrap();
    let (writer, tx) = CheckResultWriter::new(pool, 256);
    let writer_handle = tokio::spawn(writer.run());
    let now = Utc::now();
    for i in 0..1440i64 {
        let at = now - Duration::minutes(i);
        tx.send(CheckResultMessage::WriteCheckResult(CheckResult {
            id: uuid::Uuid::new_v4().to_string(),
            entity_id: "web".to_string(),
            entity_type: "Service".to_string(),
            target: "10.0.0.1".to_string(),
            protocol: "icmp".to_string(),
            success: !failed(i),
            latency_ms: latency(i),
            error: failed(i).then(|| "no reply".to_string()),
            consecutive_failures: 0,
            consecutive_successes: 0,
            last_state_change: false,
            previous_state: None,
            packet_loss_pct: Some(loss(i)),
            jitter_ms: jitter(i),
            phases: None,
            observed_at: at,
            created_at: at,
        }))
        .await
        .unwrap();
    }
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    writer_handle.await.unwrap();
    insert_past_silence(&st, now, "web", 660, 600).await;
    for i in 0..10 {
        insert_check(&st, "few", "icmp", i > 1, i).await;
    }

    // Expected values, by hand.
    let counted: Vec<i64> = (0..1440).filter(|i| !maintenance.contains(i)).collect();
    let failures = counted.iter().filter(|&&i| failed(i)).count() as f64;
    assert_eq!((counted.len(), failures as usize), (1380, 32));
    let availability = (1380.0 - failures) / 1380.0;
    let consumed = (1.0 - availability) / (1.0 - 0.999);
    let mut latencies: Vec<f64> = counted
        .iter()
        .filter_map(|&i| latency(i).map(|v| v as f64))
        .collect();
    latencies.sort_by(f64::total_cmp);
    let mean_loss = counted.iter().map(|&i| loss(i)).sum::<f64>() / 1380.0;
    let jitters: Vec<f64> = counted.iter().filter_map(|&i| jitter(i)).collect();
    let mean_jitter = jitters.iter().sum::<f64>() / jitters.len() as f64;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let state = AppState::new(
        st,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig {
            enabled: false,
            ..AuthConfig::default()
        })),
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(Config::default()),
    );
    tokio::spawn(async move {
        axum::serve(listener, router(state).into_make_service())
            .await
            .unwrap();
    });
    let body: Value = Client::new()
        .get(format!(
            "{base}/api/v1/slo?entity_id=web&target=99.9&protocol=icmp&window=24h"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let report = &body["report"];
    let close = |v: &Value, expected: f64| (v.as_f64().unwrap() - expected).abs() < 1e-9;

    assert_eq!(report["status"], "ok");
    assert_eq!(report["total_checks"], 1380);
    assert_eq!(report["successful_checks"], 1348);
    assert_eq!(report["excluded_maintenance_checks"], 60);
    assert!(close(&report["availability"], availability), "{report}");
    assert!(close(&report["error_budget"]["consumed_ratio"], consumed));
    assert_eq!(report["latency_ms"]["samples"], 1348);
    for (key, p) in [("p50", 50.0), ("p95", 95.0), ("p99", 99.0)] {
        let expected = expected_percentile(&latencies, p);
        assert!(
            close(&report["latency_ms"][key], expected),
            "{key}: {report}"
        );
    }
    assert!(close(&report["packet_loss_pct"], mean_loss), "{report}");
    assert!(close(&report["jitter_ms"], mean_jitter), "{report}");

    // Burn: last hour 2 failures in 60 checks, last 6 h 32 in 360 -> fast burn.
    assert!(
        close(&body["burn"]["rate_1h"], (2.0 / 60.0) / 0.001),
        "{body}"
    );
    assert!(
        close(&body["burn"]["rate_6h"], (32.0 / 360.0) / 0.001),
        "{body}"
    );
    assert_eq!(body["burn"]["status"], "fast_burn");

    // The same rate with two failures says nothing yet
    let url = format!("{base}/api/v1/slo?entity_id=few&target=99.9");
    let body: Value = reqwest::get(url).await.unwrap().json().await.unwrap();
    assert!(close(&body["burn"]["rate_1h"], 0.2 / 0.001), "{body}");
    assert_eq!(body["burn"]["status"], "ok");
}
