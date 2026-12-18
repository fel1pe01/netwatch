use chrono::{Duration, SecondsFormat, Utc};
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
    let at =
        (Utc::now() - Duration::minutes(minutes_ago)).to_rfc3339_opts(SecondsFormat::Millis, true);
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

/// Boundaries sit half a minute off the checks (one per whole minute) so timing jitter
/// between inserts can never move a check across a boundary.
async fn insert_past_silence(st: &Storage, entity: &str, from_min_ago: i64, to_min_ago: i64) {
    let f = |m: i64| {
        (Utc::now() - Duration::seconds(m * 60 + 30)).to_rfc3339_opts(SecondsFormat::Millis, true)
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
        protocol: Some("icmp"),
        target: 0.99,
        window: Duration::hours(24),
        now: Utc::now(),
        exclude_maintenance: exclude,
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

#[tokio::test]
async fn maintenance_window_is_excluded_when_requested() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;
    // Covers the 10 failures plus the successes at 9, 20, 21 and 22 minutes ago
    insert_past_silence(&st, "device-1", 22, 8).await;
    // A silence for another entity must not matter
    insert_past_silence(&st, "device-2", 60, 1).await;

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
async fn cancelled_silence_only_excludes_until_cancellation() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;
    // Window nominally covers minutes 22..8 ago but was cancelled 15 minutes ago
    insert_past_silence(&st, "device-1", 22, 8).await;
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

#[tokio::test]
async fn slo_endpoint_reports_budget_and_burn() {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    seed(&st).await;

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
    // Last hour: 10 failures in 60 checks (16.7x); last 6h: 10 in 100 (10x) -> slow burn only
    assert!(body["burn"]["rate_1h"].as_f64().unwrap() > 14.4);
    assert!((body["burn"]["rate_6h"].as_f64().unwrap() - 10.0).abs() < 1e-9);
    assert_eq!(body["burn"]["status"], "slow_burn");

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
