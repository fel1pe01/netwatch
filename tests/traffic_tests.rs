use chrono::{Duration, SecondsFormat, Utc};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState};
use netwatch::config::Config;
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use netwatch::traffic::{top_interfaces, Direction, SortBy};
use serde_json::Value;
use std::sync::Arc;
use tempfile::tempdir;

fn ts(mins_ago: i64) -> String {
    (Utc::now() - Duration::minutes(mins_ago)).to_rfc3339_opts(SecondsFormat::Millis, true)
}

async fn add_interface(st: &Storage, target: &str, idx: i64, name: &str, speed: i64) {
    sqlx::query(
        "INSERT OR IGNORE INTO snmp_devices (target_id, address, sys_name, last_polled_at) VALUES (?, 'a', ?, ?)",
    )
    .bind(target)
    .bind(format!("{target}-name"))
    .bind(ts(0))
    .execute(&st.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO snmp_interfaces (target_id, if_index, if_name, if_descr, if_type, if_mtu, speed_bps, \
         admin_status, oper_status, in_octets, out_octets, counter_bits, in_errors, out_errors, in_discards, \
         out_discards, observed_at) VALUES (?, ?, ?, 'd', 6, 1500, ?, 1, 1, 0, 0, 64, 0, 0, 0, 0, ?)",
    )
    .bind(target)
    .bind(idx)
    .bind(name)
    .bind(speed)
    .bind(ts(0))
    .execute(&st.pool)
    .await
    .unwrap();
}

async fn add_points(st: &Storage, target: &str, idx: i64, points: &[(i64, f64, f64)]) {
    for (mins_ago, in_bps, out_bps) in points {
        sqlx::query(
            "INSERT INTO snmp_interface_history (target_id, if_index, observed_at, in_bps, out_bps, in_octets, \
             out_octets, in_errors, out_errors) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0)",
        )
        .bind(target)
        .bind(idx)
        .bind(ts(*mins_ago))
        .bind(in_bps)
        .bind(out_bps)
        .execute(&st.pool)
        .await
        .unwrap();
    }
}

async fn seed() -> (Arc<Storage>, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let db = dir.path().join("t.sqlite");
    let st = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
    // uplink: heavy steady inbound; access: low traffic with a short spike; old: only outside the window
    add_interface(&st, "sw1", 1, "uplink", 1_000_000_000).await;
    add_interface(&st, "sw1", 2, "access", 100_000_000).await;
    add_interface(&st, "sw2", 1, "old", 0).await;
    let uplink: Vec<_> = (0..30)
        .map(|m| (m * 2, 400_000_000.0, 50_000_000.0))
        .collect();
    add_points(&st, "sw1", 1, &uplink).await;
    let mut access: Vec<_> = (0..30)
        .map(|m| (m * 2 + 1, 1_000_000.0, 1_000_000.0))
        .collect();
    access.push((20, 90_000_000.0, 2_000_000.0)); // spike
    add_points(&st, "sw1", 2, &access).await;
    add_points(&st, "sw2", 1, &[(3 * 60, 999_000_000.0, 999_000_000.0)]).await;
    (st, dir)
}

#[tokio::test]
async fn ranks_by_average_peak_percentile_and_volume() {
    let (st, _d) = seed().await;
    let rank = |by, dir| {
        let pool = st.pool.clone();
        async move {
            top_interfaces(&pool, Utc::now(), Duration::hours(1), None, by, dir, 10)
                .await
                .unwrap()
                .0
        }
    };

    let by_avg = rank(SortBy::Avg, Direction::Total).await;
    let names: Vec<_> = by_avg.iter().map(|t| t.if_name.clone().unwrap()).collect();
    // the 3 h old sample is outside the 1 h window, so "old" is absent
    assert_eq!(names, vec!["uplink", "access"]);
    assert_eq!(by_avg[0].device_name.as_deref(), Some("sw1-name"));
    assert!((by_avg[0].inbound.avg_bps - 400_000_000.0).abs() < 1.0);
    assert!((by_avg[0].avg_utilization_pct.unwrap() - 40.0).abs() < 1e-6);

    // Peak: the access spike is only 90 Mbit/s, uplink still wins
    let by_peak = rank(SortBy::Peak, Direction::In).await;
    assert_eq!(by_peak[0].if_name.as_deref(), Some("uplink"));
    assert_eq!(by_peak[1].inbound.peak_bps, 90_000_000.0);
    // ...but its p95 ignores the single spike
    assert_eq!(by_peak[1].inbound.p95_bps, 1_000_000.0);

    // Volume ranks uplink first; outbound ranking also puts it first (50 vs ~1 Mbit/s)
    let by_volume = rank(SortBy::Volume, Direction::Out).await;
    assert_eq!(by_volume[0].if_name.as_deref(), Some("uplink"));
    assert!(by_volume[0].outbound.volume_bytes > by_volume[1].outbound.volume_bytes * 10.0);

    // Wider window includes the old interface; target filter and limit work
    let wide = top_interfaces(
        &st.pool,
        Utc::now(),
        Duration::hours(6),
        None,
        SortBy::Avg,
        Direction::Total,
        10,
    )
    .await
    .unwrap()
    .0;
    assert_eq!(wide.len(), 3);
    assert!(wide
        .iter()
        .any(|t| t.target_id == "sw2" && t.avg_utilization_pct.is_none()));
    let one = top_interfaces(
        &st.pool,
        Utc::now(),
        Duration::hours(6),
        Some("sw1"),
        SortBy::Avg,
        Direction::Total,
        1,
    )
    .await
    .unwrap()
    .0;
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].target_id, "sw1");
}

#[tokio::test]
async fn api_validates_parameters_and_returns_ranking() {
    let (st, _d) = seed().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
    let client = reqwest::Client::new();

    let v: Value = client
        .get(format!(
            "{base}/api/v1/traffic/top?window=1h&by=volume&direction=in&limit=1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["if_name"], "uplink");
    assert_eq!(v["truncated"], false);

    for bad in [
        "window=2d",
        "by=bogus",
        "direction=sideways",
        "limit=0",
        "limit=101",
    ] {
        let r = client
            .get(format!("{base}/api/v1/traffic/top?{bad}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{bad}");
    }
}

fn hourly(days: i64, pct_at: impl Fn(f64) -> f64) -> Vec<(i64, f64, f64)> {
    // 1 Gbit/s link: 1 % = 10 Mbit/s; the busier direction is "in"
    (0..days * 24)
        .map(|h| {
            let d = -(h as f64) / 24.0;
            (h * 60, pct_at(d) * 10_000_000.0, 1_000_000.0)
        })
        .collect()
}

#[tokio::test]
async fn capacity_trend_reports_time_to_threshold_with_interval() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("t.sqlite");
    let st = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
    add_interface(&st, "sw1", 1, "growing", 1_000_000_000).await;
    add_interface(&st, "sw1", 2, "flat", 1_000_000_000).await;
    add_interface(&st, "sw1", 3, "full", 1_000_000_000).await;
    add_interface(&st, "sw1", 4, "new", 1_000_000_000).await;
    add_points(&st, "sw1", 1, &hourly(14, |d| 20.0 + d)).await; // +1 %/day, 20 % now
    add_points(&st, "sw1", 2, &hourly(14, |_| 30.0)).await;
    add_points(&st, "sw1", 3, &hourly(14, |d| 95.0 + d * 0.1)).await;
    add_points(&st, "sw1", 4, &hourly(1, |_| 10.0)[..10]).await; // 10 hourly buckets only

    let items = netwatch::capacity_interfaces::interface_capacity(
        &st.pool,
        Utc::now(),
        Duration::days(30),
        80.0,
        None,
    )
    .await
    .unwrap();
    let get = |name: &str| {
        items
            .iter()
            .find(|i| i.if_name.as_deref() == Some(name))
            .unwrap()
    };

    let growing = get("growing");
    assert_eq!(growing.status, "growing");
    let days = growing.time_to_threshold.as_ref().unwrap().days.unwrap();
    assert!((days - 60.0).abs() < 6.0, "days to 80% = {days}"); // within 10 % of 60
    assert!((growing.fit.as_ref().unwrap().slope_per_day - 1.0).abs() < 0.05);
    assert!((growing.headroom_pct.unwrap() - 60.0).abs() < 2.0);

    assert_eq!(get("flat").status, "ok");
    assert!(get("flat")
        .time_to_threshold
        .as_ref()
        .unwrap()
        .days
        .is_none());
    assert_eq!(get("full").status, "saturated");
    assert_eq!(get("new").status, "insufficient_data");
    // Most constrained first: saturated, then the one approaching the threshold
    let order: Vec<_> = items.iter().map(|i| i.if_name.clone().unwrap()).collect();
    assert_eq!(order[0], "full");
    assert_eq!(order[1], "growing");

    // API: validation and payload
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
    let client = reqwest::Client::new();
    let v: Value = client
        .get(format!(
            "{base}/api/v1/capacity/interfaces?window=30d&threshold=80"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 4);
    assert_eq!(v["items"][1]["status"], "growing");
    assert!(v["items"][1]["time_to_threshold"]["days_low"].is_number());
    for bad in ["window=1h", "threshold=0", "threshold=150"] {
        let r = client
            .get(format!("{base}/api/v1/capacity/interfaces?{bad}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{bad}");
    }
}
