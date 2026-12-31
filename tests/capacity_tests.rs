//! Capacity: the trend of the latencies in the report, and the job that warns before something
//! runs out.

use chrono::{DateTime, Duration, Utc};
use netwatch::capacity_devices::{device_capacity, Thresholds};
use netwatch::capacity_interfaces::interface_capacity;
use netwatch::capacity_planning::{
    CapacityConfig, CapacityPlanner, CapacityReport, TrendAnalysis, TrendModel,
};
use netwatch::capacity_watch::CapacityWatch;
use netwatch::config::Config;
use netwatch::events::{Event, EventBus, EventType, Severity};
use netwatch::incidents::{IncidentEngine, IncidentSeverity, IncidentState, IncidentStore};
use netwatch::retention::Retention;
use netwatch::snmp::{HostResources, InterfaceMetrics};
use netwatch::snmp_store::{record_device_history, record_history, InterfaceSample};
use netwatch::storage::Storage;
use std::sync::Arc;

#[path = "support/snmp_hours.rs"]
mod snmp_hours;

struct Lab {
    _dir: tempfile::TempDir,
    storage: Arc<Storage>,
    now: DateTime<Utc>,
}

impl Lab {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        Self {
            storage: Arc::new(storage),
            now: Utc::now(),
            _dir: dir,
        }
    }

    /// Successful checks with this latency, these hours ago.
    async fn checks(&self, entity: &str, protocol: &str, checks: &[(f64, f64)]) {
        let mut tx = self.storage.pool.begin().await.unwrap();
        for (hours_ago, latency) in checks {
            let at = self.now - Duration::seconds((hours_ago * 3600.0) as i64);
            sqlx::query(
                "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, \
                   success, latency_ms, observed_at) VALUES (?, ?, 'service', 'x', ?, 1, ?, ?)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(entity)
            .bind(protocol)
            .bind(latency)
            .bind(at.to_rfc3339())
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    async fn report(&self, nominal_capacity: Option<f64>) -> CapacityReport {
        let config = CapacityConfig {
            nominal_capacity,
            ..CapacityConfig::default()
        };
        let planner = CapacityPlanner::new(self.storage.clone(), config);
        planner.analyze_capacity().await.unwrap()
    }

    /// The only trend, with a capacity of 1000 ms.
    async fn trend(&self) -> TrendAnalysis {
        let report = self.report(Some(1000.0)).await;
        assert_eq!(report.trends.len(), 1, "{report:?}");
        report.trends[0].clone()
    }
}

/// One value a day, the last one now: `f` gets the days since the first.
fn daily(days: i32, f: impl Fn(f64) -> f64) -> Vec<(f64, f64)> {
    let ago = |day| f64::from(days - 1 - day) * 24.0;
    (0..days).map(|day| (ago(day), f(day.into()))).collect()
}

/// Up and down around a value, the same way every time.
fn noise(day: f64) -> f64 {
    ((day * 7919.0) % 11.0) - 5.0
}

#[tokio::test]
async fn a_line_is_projected_to_the_day_it_reaches_the_threshold() {
    let lab = Lab::new().await;
    lab.checks("web", "http", &daily(29, |day| 100.0 + 10.0 * day))
        .await;
    let trend = lab.trend().await;
    assert_eq!(
        trend.model,
        TrendModel::Linear,
        "a line keeps the linear model"
    );
    assert_eq!(
        (trend.sample_count, trend.saturation_threshold),
        (29, 800.0)
    );
    assert_eq!(trend.capacity_source, "nominal_capacity");
    assert!(trend.r_squared > 0.999, "{trend:?}");
    // 380 ms now, 10 more each day: 42 days
    let days = |at: Option<DateTime<Utc>>| (at.unwrap() - lab.now).num_minutes() as f64 / 1440.0;
    assert!(
        (days(trend.time_to_saturation) - 42.0).abs() < 0.5,
        "{trend:?}"
    );
    // Without any noise there is no doubt
    assert!((days(trend.time_to_saturation_low) - 42.0).abs() < 0.5);
    assert!((days(trend.time_to_saturation_high) - 42.0).abs() < 0.5);
}

#[tokio::test]
async fn the_interval_has_the_true_date_and_grows_with_the_confidence() {
    let lab = Lab::new().await;
    let values = daily(29, |day| 100.0 + 2.0 * day + noise(day));
    lab.checks("web", "http", &values).await;
    let mut widths = Vec::new();
    for confidence_level in [0.8, 0.95, 0.99] {
        let config = CapacityConfig {
            confidence_level,
            nominal_capacity: Some(1000.0),
            ..CapacityConfig::default()
        };
        let planner = CapacityPlanner::new(lab.storage.clone(), config);
        let trend = planner.analyze_capacity().await.unwrap().trends[0].clone();
        let low = trend.time_to_saturation_low.unwrap();
        let high = trend.time_to_saturation_high.unwrap();
        // It gets to 800 ms 350 days after the first one, which was 28 days ago
        let expected = lab.now + Duration::days(350 - 28);
        assert!(low < expected && expected < high, "{low} {expected} {high}");
        assert_eq!(trend.confidence_level, confidence_level);
        widths.push(high - low);
    }
    assert!(widths[0] < widths[1] && widths[1] < widths[2], "{widths:?}");
}

#[tokio::test]
async fn what_does_not_grow_has_no_date() {
    let lab = Lab::new().await;
    lab.checks("falls", "icmp", &daily(29, |day| 200.0 - 2.0 * day))
        .await;
    lab.checks("flat", "icmp", &daily(29, |_| 100.0)).await;
    lab.checks("nearly", "icmp", &daily(29, |day| 799.0 - day))
        .await;
    // It would take longer than the calendar has
    lab.checks("tiny", "icmp", &daily(29, |day| 100.0 + day * 1e-9))
        .await;
    let report = lab.report(Some(1000.0)).await;
    assert_eq!(report.trends.len(), 4, "{report:?}");
    assert!(report.critical_resources.is_empty(), "{report:?}");
    let slope = |entity: &str| {
        let trend = report.trends.iter().find(|t| t.entity_id == entity);
        trend.unwrap().slope
    };
    assert!(slope("falls") < 0.0 && slope("flat") == 0.0 && slope("nearly") < 0.0);
}

#[tokio::test]
async fn exponential_growth_uses_the_exponential_model() {
    let lab = Lab::new().await;
    // Doubles every week: 10 → 160 over 28 days; threshold 80 % of 1000.
    let k = std::f64::consts::LN_2 / 7.0;
    lab.checks("web", "icmp", &daily(29, |day| 10.0 * (k * day).exp()))
        .await;
    let trend = lab.trend().await;
    assert_eq!(trend.model, TrendModel::Exponential, "{trend:?}");
    assert_eq!(trend.step_change, None);
    let fit = trend.exponential.as_ref().unwrap();
    assert!(fit.r_squared > 0.999 && fit.r_squared > trend.r_squared);
    let doubling_days = fit.doubling_time_seconds.unwrap() / 86400.0;
    assert!((doubling_days - 7.0).abs() < 0.01, "{doubling_days}");

    // Truth: 160·e^(k·t) = 800 at t = ln(5)/k days from now
    let expected = 5f64.ln() / k;
    let days = |at: Option<DateTime<Utc>>| (at.unwrap() - lab.now).num_minutes() as f64 / 1440.0;
    let projected = days(trend.time_to_saturation);
    assert!(
        (projected - expected).abs() < 0.1 * expected,
        "{projected} {expected}"
    );
    assert!(days(trend.time_to_saturation_low) <= projected);
    assert!(trend.trend_summary().starts_with("exponential, x2 every"));
}

#[tokio::test]
async fn after_a_jump_only_the_new_level_counts() {
    let lab = Lab::new().await;
    // 50 ms and, since 14 days ago, 80: a line through both would reach 800 one day
    let level = |day: f64| if day < 15.0 { 50.0 } else { 80.0 };
    let values = daily(29, |day| level(day) + noise(day) / 10.0);
    lab.checks("web", "icmp", &values).await;
    let report = lab.report(Some(1000.0)).await;
    assert!(report.critical_resources.is_empty(), "{report:?}");

    // The same, and now it does grow
    let lab = Lab::new().await;
    let values = daily(29, |day| level(day) + 5.0 * (day - 15.0).max(0.0));
    let slow = |(ago, value): &(f64, f64)| {
        (
            *ago,
            if *ago > 13.0 * 24.0 {
                50.0
            } else {
                *value + 200.0
            },
        )
    };
    let values: Vec<_> = values.iter().map(slow).collect();
    lab.checks("web", "icmp", &values).await;
    let trend = lab.trend().await;
    let step = trend.step_change.clone().unwrap();
    assert!(
        (step.before - 50.0).abs() < 1.0 && step.after > 280.0,
        "{step:?}"
    );
    assert!((lab.now - step.at).num_days() - 13 <= 1, "{step:?}");
    assert_eq!(trend.sample_count, 14);
    // 345 ms now and 5 more each day
    let days = (trend.time_to_saturation.unwrap() - lab.now).num_days();
    assert!((88..=93).contains(&days), "{days}");
    assert!(lab
        .report(Some(1000.0))
        .await
        .to_markdown()
        .contains("50.0 to 3"));

    // Too soon to tell: it says why
    let lab = Lab::new().await;
    let values = daily(29, |day| if day < 23.0 { 50.0 } else { 80.0 });
    lab.checks("web", "icmp", &values).await;
    let report = lab.report(None).await;
    assert!(report.trends.is_empty());
    let why = &report.insufficient_data[0];
    assert!(why.contains("it went from 50.0 to 80.0 on"), "{why}");
    assert!(why.contains("only 6 samples"), "{why}");

    // A new level that neither grows nor falls is no trend, but it is worth knowing
    let lab = Lab::new().await;
    let values = daily(29, |day| level(day) + noise(day));
    lab.checks("web", "icmp", &values).await;
    let report = lab.report(None).await;
    let why = &report.insufficient_data[0];
    assert!(why.contains("it went from 5"), "{why}");
    assert!(why.contains("no clear trend"), "{why}");
}

#[tokio::test]
async fn what_is_already_too_slow_is_critical_now() {
    let lab = Lab::new().await;
    lab.checks("grows", "icmp", &daily(29, |day| 700.0 + 10.0 * day))
        .await;
    lab.checks("flat", "icmp", &daily(29, |day| 900.0 + noise(day)))
        .await;
    lab.checks("falls", "icmp", &daily(29, |day| 700.0 - 10.0 * day))
        .await;
    let report = lab.report(Some(1000.0)).await;
    let critical = report.critical_resources.iter().map(|trend| {
        assert_eq!(trend.time_to_saturation, Some(report.generated_at));
        trend.entity_id.as_str()
    });
    assert_eq!(critical.collect::<Vec<_>>(), ["flat", "grows"]);
    // Next to the highest value that was seen it only says that it grows
    let report = lab.report(None).await;
    assert!(report.critical_resources.is_empty(), "{report:?}");
    assert_eq!(report.trends.len(), 2);
}

#[tokio::test]
async fn what_nobody_checks_any_more_is_not_projected() {
    let lab = Lab::new().await;
    let old: Vec<_> = daily(20, |day| 100.0 + 10.0 * day)
        .into_iter()
        .map(|(ago, value)| (ago + 9.0 * 24.0, value))
        .collect();
    lab.checks("gone", "icmp", &old).await;
    let report = lab.report(None).await;
    assert!(report.trends.is_empty(), "{report:?}");
    let why = &report.insufficient_data[0];
    assert!(why.contains("no checks since"), "{why}");
}

#[tokio::test]
async fn many_checks_in_an_hour_are_one_sample() {
    let lab = Lab::new().await;
    let minutes: Vec<_> = (1..59).map(|m| (f64::from(m) / 60.0, 100.0)).collect();
    lab.checks("new", "icmp", &minutes).await;
    let random = daily(29, |day| 100.0 + noise(day * day + 3.0));
    lab.checks("random", "icmp", &random).await;
    let report = lab.report(None).await;
    assert!(report.trends.is_empty(), "{report:?}");
    let why = report.insufficient_data.join("\n");
    assert!(
        why.contains("new:icmp_latency_ms (1 samples)") || why.contains("(2 samples)"),
        "{why}"
    );
    assert!(
        why.contains("random:icmp_latency_ms (no clear trend"),
        "{why}"
    );
}

#[tokio::test]
async fn the_report_has_the_most_urgent_first_and_each_protocol_apart() {
    let lab = Lab::new().await;
    lab.checks("slow", "icmp", &daily(29, |day| 100.0 + day))
        .await;
    lab.checks("fast", "icmp", &daily(29, |day| 500.0 + 10.0 * day))
        .await;
    // Its name has the separator of `resource_id`
    lab.checks(
        "gateway-fe80::1",
        "http",
        &daily(29, |day| 200.0 + 2.0 * day),
    )
    .await;
    lab.checks("fast", "http", &daily(29, |_| 20.0)).await;
    let report = lab.report(Some(1000.0)).await;
    assert_eq!(report.trends.len(), 4);
    let urgent = report
        .critical_resources
        .iter()
        .map(|t| t.entity_id.as_str());
    assert_eq!(
        urgent.collect::<Vec<_>>(),
        ["fast", "gateway-fe80::1", "slow"]
    );
    let md = report.to_markdown();
    for text in [
        "# Capacity Planning Report",
        "| http_latency_ms | gateway-fe80::1 |",
        "95 % Interval",
        "**Saturation Threshold:** 80%",
        "linear regression",
    ] {
        assert!(md.contains(text), "{text}\n{md}");
    }
    let json: serde_json::Value = serde_json::from_str(&report.to_json().unwrap()).unwrap();
    assert_eq!(json["trends"].as_array().unwrap().len(), 4);
    assert_eq!(json["trends"][0]["resource_type"], "latency");
    assert_eq!(json["config_used"]["nominal_capacity"], 1000.0);

    // Without a capacity, the highest hourly average
    let report = lab.report(None).await;
    let slow = report
        .trends
        .iter()
        .find(|t| t.entity_id == "slow")
        .unwrap();
    assert_eq!(slow.capacity_source, "max_observed_proxy");
    assert!((slow.saturation_threshold - 128.0 * 0.8).abs() < 0.01);
}

#[tokio::test]
async fn the_api_uses_the_section_and_refuses_another_format() {
    use netwatch::{api, auth, rate_limit, ssrf};
    let lab = Lab::new().await;
    lab.checks("web", "http", &daily(29, |day| 100.0 + 10.0 * day))
        .await;
    let section = "{nominal_capacity: 500, saturation_threshold_pct: 90, enabled: false}";
    let config = Config {
        capacity: yaml_serde::from_str(section).unwrap(),
        ..Config::default()
    };
    let state = api::AppState::new(
        lab.storage.clone(),
        Arc::new(ssrf::SsrfState::new(ssrf::SsrfConfig::default()).unwrap()),
        Arc::new(auth::AuthState::new(auth::AuthConfig {
            enabled: false,
            ..auth::AuthConfig::default()
        })),
        Arc::new(rate_limit::RateLimiter::new(
            rate_limit::RateLimitConfig::default(),
        )),
        Arc::new(config),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/api/v1/capacity/report",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move {
        axum::serve(listener, api::router(state).into_make_service())
            .await
            .unwrap();
    });
    let client = reqwest::Client::new();
    let ask = |format: &str| {
        let request = client
            .post(&url)
            .json(&serde_json::json!({"format": format}));
        async move {
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            (status, response.json::<serde_json::Value>().await.unwrap())
        }
    };
    let (status, report) = ask("json").await;
    assert_eq!(status, 200, "{report}");
    assert_eq!(report["trends"][0]["saturation_threshold"], 450.0);
    let (status, report) = ask("markdown").await;
    assert_eq!(status, 200);
    let text = report["report"].as_str().unwrap();
    assert!(text.contains("**Nominal Capacity:** 500"), "{text}");
    assert_eq!(ask("pdf").await.0, 400);
    lab.storage.pool.close().await;
    assert_eq!(ask("json").await.0, 503, "it is not an empty report");
}

#[tokio::test]
async fn the_api_uses_the_configured_threshold_and_hides_the_mac_addresses() {
    use netwatch::{api, auth, rate_limit, ssrf};
    let mut watch = Watch::new().await;
    watch.after(0, |_| 50.0, |_| 65.0).await;
    sqlx::query("UPDATE snmp_devices SET sys_name = 'SEP001122334455'")
        .execute(&watch.lab.storage.pool)
        .await
        .unwrap();
    watch.config.capacity.saturation_threshold_pct = 60.0;
    let tokens = [
        ("viewer", auth::Role::Viewer),
        ("operator", auth::Role::Operator),
    ];
    let tokens = tokens.map(|(name, role)| {
        let user = auth::AuthUser::new(name.to_string(), role);
        (name.to_string(), user)
    });
    let state = api::AppState::new(
        watch.lab.storage.clone(),
        Arc::new(ssrf::SsrfState::new(ssrf::SsrfConfig::default()).unwrap()),
        Arc::new(auth::AuthState::new(auth::AuthConfig {
            enabled: true,
            tokens: tokens.into(),
            ..auth::AuthConfig::default()
        })),
        Arc::new(rate_limit::RateLimiter::new(
            rate_limit::RateLimitConfig::default(),
        )),
        Arc::new(watch.config.clone()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api/v1", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, api::router(state).into_make_service())
            .await
            .unwrap();
    });
    let client = reqwest::Client::new();
    let get = |path: &str, token: &str| {
        let request = client.get(format!("{url}/{path}")).bearer_auth(token);
        async move {
            let response = request.send().await.unwrap();
            assert_eq!(response.status().as_u16(), 200);
            response.json::<serde_json::Value>().await.unwrap()
        }
    };
    let paths = [
        "capacity/interfaces",
        "capacity/devices",
        "traffic/top?window=7d",
    ];
    for path in paths {
        let name = &get(path, "operator").await["items"][0]["device_name"];
        assert_eq!(name, "SEP001122334455", "{path}");
        let item = &get(path, "viewer").await["items"][0];
        assert_eq!(item["target_id"], "sw-1", "{path}");
        assert!(item["device_name"].is_null(), "{path}: {item}");
    }
    let ports = get("capacity/interfaces", "viewer").await;
    assert_eq!(ports["threshold_pct"], 60.0);
    assert_eq!(ports["items"][0]["status"], "saturated");
    let ports = get("capacity/interfaces?threshold=80", "viewer").await;
    assert_eq!(ports["items"][0]["status"], "ok");
}

#[test]
fn a_wrong_section_does_not_start() {
    let mut config = Config {
        capacity: yaml_serde::from_str("{enabled: true, interval: 3600}").unwrap(),
        ..Config::default()
    };
    config.validate().unwrap();
    assert_eq!(config.capacity.warn_within_days, 14);
    assert!(config.capacity.too_short().is_none());
    let day = "lookback_window_seconds: 86400";
    config.capacity = yaml_serde::from_str(day).unwrap();
    config.validate().unwrap();
    assert!(config.capacity.too_short().unwrap().contains("is 1 days"));
    config.capacity.warn_within_days = 0;
    assert!(config.capacity.too_short().is_none());
    for wrong in [
        "interval: 0",
        "min_samples: 2",
        "lookback_window_seconds: 3600",
        "saturation_threshold_pct: 0",
        "saturation_threshold_pct: 101",
        "confidence_level: 0.5",
        "nominal_capacity: 0",
        "nominal_capacity: .nan",
        "warn_within_days: 400",
    ] {
        config.capacity = yaml_serde::from_str(wrong).unwrap();
        assert!(config.validate().is_err(), "{wrong}");
    }
}

/// The SNMP history of a device and of its interface, and the job.
struct Watch {
    lab: Lab,
    watch: CapacityWatch,
    bus: EventBus,
    events: tokio::sync::broadcast::Receiver<Event>,
    engine: IncidentEngine,
    config: Config,
}

impl Watch {
    async fn new() -> Self {
        let lab = Lab::new().await;
        let bus = EventBus::new();
        let store = Arc::new(IncidentStore::new(lab.storage.pool.clone()));
        for sql in [
            "INSERT INTO snmp_devices (target_id, address, last_polled_at) \
             VALUES ('sw-1', '10.0.0.2:161', '2026-12-24T00:00:00Z')",
            "INSERT INTO snmp_interfaces VALUES \
               ('sw-1', 7, 'Gi0/7', 'uplink', 6, 1500, 1000000000, 1, 1, 0, 0, 64, 0, 0, 0, 0, \
                NULL, NULL, '2026-12-24T00:00:00Z', 20)",
        ] {
            sqlx::query(sql).execute(&lab.storage.pool).await.unwrap();
        }
        Self {
            events: bus.subscribe(),
            engine: IncidentEngine::new(store, bus.subscribe(), 300),
            watch: CapacityWatch::default(),
            lab,
            bus,
            config: Config::default(),
        }
    }

    /// What the job says after some days, if in the two weeks before the CPU and the interface
    /// had this use: they get the days from now.
    async fn after(
        &mut self,
        days: i64,
        cpu: impl Fn(f64) -> f64,
        port: impl Fn(f64) -> f64,
    ) -> Vec<Event> {
        self.lab.now += Duration::days(days);
        let mut tx = self.lab.storage.pool.begin().await.unwrap();
        for table in ["snmp_device_history", "snmp_interface_history"] {
            let sql = sqlx::AssertSqlSafe(format!("DELETE FROM {table}"));
            sqlx::query(sql).execute(&mut *tx).await.unwrap();
        }
        for hour in 0..14 * 24 {
            let day = -f64::from(hour) / 24.0;
            let at = self.lab.now - Duration::hours(hour.into());
            let at = at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            sqlx::query(
                "INSERT INTO snmp_device_history (target_id, observed_at, cpu_load_percent) \
                 VALUES ('sw-1', ?, ?)",
            )
            .bind(&at)
            .bind(cpu(day))
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO snmp_interface_history (target_id, if_index, observed_at, in_bps, \
                   out_bps, in_octets, out_octets, in_errors, out_errors) \
                 VALUES ('sw-1', 7, ?, ?, 0, 0, 0, 0, 0)",
            )
            .bind(&at)
            .bind(port(day) * 1e7)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
        snmp_hours::refill(&self.lab.storage.pool).await;
        self.look().await
    }

    async fn look(&mut self) -> Vec<Event> {
        let (pool, config) = (&self.lab.storage.pool, &self.config.capacity);
        let looked = self.watch.run(pool, &self.bus, config, self.lab.now);
        looked.await.unwrap();
        let mut events = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            self.engine.process_event(event.clone()).await.unwrap();
            events.push(event);
        }
        events
    }

    /// The severities of the open incidents.
    async fn open(&self) -> Vec<IncidentSeverity> {
        let all = self.engine.store.list_all(100, 0).await.unwrap();
        let open = all.iter().filter(|i| i.state == IncidentState::Open);
        open.map(|i| i.severity).collect()
    }

    async fn pending(&self) -> bool {
        let pool = &self.lab.storage.pool;
        netwatch::capacity_watch::pending(pool).await.unwrap()
    }
}

#[tokio::test]
async fn what_is_running_out_is_told_in_advance_until_it_no_longer_is() {
    let mut watch = Watch::new().await;
    // It has to be so for two days, also if the process is restarted
    let events = watch.after(0, |_| 60.0, |day| 68.0 + day).await;
    assert!(events.is_empty(), "{events:?}");
    assert!(watch.pending().await, "it remembers it");
    watch.watch = CapacityWatch::default();
    let events = watch.after(1, |_| 60.0, |day| 69.0 + day).await;
    assert!(events.is_empty(), "{events:?}");
    watch.watch = CapacityWatch::default();
    let events = watch.after(1, |_| 60.0, |day| 70.0 + day).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.event_type, EventType::ThresholdBreached);
    let about = (event.entity_id.as_str(), event.dedup_key.as_str());
    assert_eq!(about, ("sw-1", "capacity:sw-1:if7"));
    let message = event.metadata["message"].as_str().unwrap();
    assert_eq!(
        message,
        "sw-1: the average use of Gi0/7 is 70 % and grows 1.0 points a day. It gets to 80 % in \
         10 days (between 10 and 10)"
    );
    assert_eq!(watch.open().await, [IncidentSeverity::Warning]);
    // Once, also after a restart
    watch.watch = CapacityWatch::default();
    assert!(watch.look().await.is_empty());
    assert!(watch.pending().await);

    // It gets there, and that is told once too
    let events = watch.after(12, |_| 60.0, |day| 82.0 + day).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].severity, Severity::Critical);
    let message = events[0].metadata["message"].as_str().unwrap();
    assert_eq!(
        message,
        "sw-1: the use of Gi0/7 was 82 % in its last 24 hours"
    );
    assert_eq!(watch.open().await, [IncidentSeverity::Critical]);
    assert!(watch.look().await.is_empty());

    // It ends, and it is the CPU now
    let events = watch.after(14, |_| 95.0, |_| 65.0).await;
    let types: Vec<_> = events
        .iter()
        .map(|e| (&e.event_type, e.dedup_key.as_str()))
        .collect();
    assert_eq!(
        types,
        [
            (&EventType::ThresholdRecovered, "capacity:sw-1:if7"),
            (&EventType::ThresholdBreached, "capacity:sw-1:cpu")
        ]
    );
    assert_eq!(watch.open().await, [IncidentSeverity::Critical]);

    // Turned off, what was announced ends
    watch.config.capacity.warn_within_days = 0;
    assert_eq!(watch.look().await.len(), 1);
    assert!(watch.open().await.is_empty());
    assert!(!watch.pending().await);
}

/// Port 7 of `sw-1`, which is of 1 Gbit/s.
fn sample(in_bps: f64, out_bps: f64) -> InterfaceSample {
    let metrics = serde_json::json!({
        "if_index": 7, "if_name": "Gi0/7", "if_descr": "uplink", "if_type": 6, "if_mtu": 1500,
        "if_speed": 1_000_000_000, "if_admin_status": 1, "if_oper_status": 1, "if_in_octets": 0,
        "if_out_octets": 0, "counter_bits": 64, "if_in_errors": 0, "if_out_errors": 0,
        "if_in_discards": 0, "if_out_discards": 0,
    });
    InterfaceSample {
        metrics: serde_json::from_value::<InterfaceMetrics>(metrics).unwrap(),
        in_bps: Some(in_bps),
        out_bps: Some(out_bps),
    }
}

/// The CPU and the memory, of 1000 bytes.
fn host(cpu: Option<f64>, used: Option<u64>) -> HostResources {
    HostResources {
        cpu_load_percent: cpu,
        memory_total_bytes: Some(1000),
        memory_used_bytes: used,
    }
}

/// The trends of who has just updated are those of who has had the hours from the beginning.
#[tokio::test]
async fn a_poll_adds_to_its_hour_what_the_migration_takes_from_its_sample() {
    let lab = Lab::new().await;
    let pool = &lab.storage.pool;
    let no_memory = HostResources {
        memory_total_bytes: Some(0),
        ..host(Some(50.0), Some(500))
    };
    for (minute, port, host) in [
        (0, (1e6, 3e6), host(Some(10.0), Some(100))),
        (59, (5e6, 2e6), host(None, Some(300))),
        (60, (7e6, 7e6), host(Some(20.0), None)),
        (70, (0.0, 1.5), no_memory),
        (125, (1.0, 0.0), host(None, None)),
    ] {
        let at = "2026-12-30T10:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let at = at + Duration::minutes(minute);
        record_history(pool, "sw-1", &[sample(port.0, port.1)], at)
            .await
            .unwrap();
        record_device_history(pool, "sw-1", &host, at)
            .await
            .unwrap();
    }
    let hours = || async move {
        let ports = "SELECT target_id, if_index, hour, busier_bps, samples \
             FROM snmp_interface_hours ORDER BY hour";
        let devices = "SELECT target_id, hour, cpu_percent, cpu_samples, memory_percent, \
             memory_samples FROM snmp_device_hours ORDER BY hour";
        type Device = (String, i64, f64, i64, f64, i64);
        let ports = sqlx::query_as::<_, (String, i64, i64, f64, i64)>(ports);
        let devices = sqlx::query_as::<_, Device>(devices);
        tokio::try_join!(ports.fetch_all(pool), devices.fetch_all(pool)).unwrap()
    };
    let polled = hours().await;
    let ports: Vec<_> = polled.0.iter().map(|hour| (hour.3, hour.4)).collect();
    assert_eq!(ports, [(8e6, 2), (7e6 + 1.5, 2), (1.0, 1)]);
    let devices: Vec<_> = polled.1.iter().map(|d| (d.2, d.3, d.4, d.5)).collect();
    let expected = [(10.0, 1, 40.0, 2), (70.0, 2, 0.0, 0), (0.0, 0, 0.0, 0)];
    assert_eq!(devices, expected);
    snmp_hours::refill(pool).await;
    assert_eq!(polled, hours().await);
}

/// The samples go after two weeks, and what the trends need of them does not.
#[tokio::test]
async fn a_month_of_history_is_seen_though_the_samples_are_gone() {
    let watch = Watch::new().await;
    let (pool, now) = (&watch.lab.storage.pool, watch.lab.now);
    // For 40 days, a third of a point more each day, and the memory twice
    for hour in (0..40 * 24).rev() {
        let days = f64::from(hour) / 24.0;
        let at = now - Duration::hours(hour.into());
        let used = (50.0 - days / 3.0) * 1e7;
        let wrote = record_history(pool, "sw-1", &[sample(used / 2.0, used)], at).await;
        assert_eq!(wrote.unwrap(), 1);
        let host = HostResources {
            cpu_load_percent: Some(40.0),
            memory_total_bytes: Some(1_000_000),
            memory_used_bytes: Some(800_000 - (days * 2.0 / 3.0 * 10_000.0) as u64),
        };
        let wrote = record_device_history(pool, "sw-1", &host, at).await;
        assert!(wrote.unwrap());
    }
    // As much as the job looks back, and no less than the month that the API and the bot ask for.
    // The longest one goes first: what is deleted does not come back
    for (lookback, kept) in [(35, 35), (14, 30)] {
        let mut config = Config::default();
        config.capacity.lookback_window_seconds = lookback * 86_400;
        Retention::new(&config).prune(pool, now).await.unwrap();
        let all = Duration::days(40);
        let ports = interface_capacity(pool, now, all, 80.0, None);
        let devices = device_capacity(pool, now, all, Thresholds::default(), Some("sw-1"));
        let (ports, devices) = tokio::try_join!(ports, devices).unwrap();
        assert_eq!((ports.len(), devices.len()), (1, 1));
        let resources = devices[0].resources.iter();
        let resources = resources.map(|resource| (resource.resource, &resource.assessment));
        let port = std::iter::once(("port", &ports[0].trend));
        let mut seen = Vec::new();
        for (what, trend) in port.chain(resources) {
            assert_eq!(trend.buckets, kept * 24 + 1, "{what} {trend:?}");
            let grows = trend.fit.as_ref().unwrap().slope_per_day;
            let now = trend.current_pct.unwrap();
            seen.push((what, (grows * 100.0).round(), now.round()));
        }
        let expected = [
            ("port", 33.0, 50.0),
            ("cpu", 0.0, 40.0),
            ("memory", 67.0, 80.0),
        ];
        assert_eq!(seen, expected);
    }
    let samples: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM snmp_interface_history), \
         (SELECT COUNT(*) FROM snmp_device_history)",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(samples, (14 * 24 + 1, 14 * 24 + 1));
}

/// Another one can have the same number in another device.
#[tokio::test]
async fn each_port_is_judged_by_its_own_hours() {
    let Lab { _dir, storage, now } = Lab::new().await;
    let expected = [
        ("sw-1", 1, 50, 10.0),
        ("sw-1", 2, 60, 20.0),
        ("sw-2", 2, 70, 30.0),
        ("sw-2", 3, 80, 40.0),
    ];
    for (device, port, hours, pct) in expected {
        sqlx::query(
            "INSERT INTO snmp_interfaces SELECT ?1, ?2, 'port', 'port', 6, 1500, 1000000000, 1, \
             1, 0, 0, 64, 0, 0, 0, 0, NULL, NULL, '2026-12-24T00:00:00Z', NULL",
        )
        .bind(device)
        .bind(port)
        .execute(&storage.pool)
        .await
        .unwrap();
        for hour in 0..hours {
            sqlx::query(
                "INSERT INTO snmp_interface_hours (target_id, if_index, hour, busier_bps, samples) \
                 VALUES (?, ?, ?, ?, 2)",
            )
            .bind(device)
            .bind(port)
            .bind(now.timestamp() / 3600 - hour)
            .bind(pct * 1e7 * 2.0)
            .execute(&storage.pool)
            .await
            .unwrap();
        }
    }
    let ports = interface_capacity(&storage.pool, now, Duration::days(30), 80.0, None);
    let ports = ports.await.unwrap();
    let mut found: Vec<_> = ports
        .iter()
        .map(|port| {
            let now = port.current_utilization_pct.unwrap().round();
            (port.target_id.as_str(), port.if_index, port.buckets, now)
        })
        .collect();
    found.sort_by_key(|&(device, port, ..)| (device, port));
    assert_eq!(
        found,
        expected.map(|(d, p, hours, pct)| (d, p, hours as usize, pct))
    );

    // Of one device, and not so far back
    let ports = interface_capacity(&storage.pool, now, Duration::hours(9), 80.0, Some("sw-2"));
    let ports = ports.await.unwrap();
    let mut found: Vec<_> = ports.iter().map(|p| (p.if_index, p.buckets)).collect();
    found.sort_unstable();
    assert_eq!(found, [(2, 10), (3, 10)]);
}

#[tokio::test]
async fn a_mac_address_in_the_name_of_a_port_is_not_told() {
    let mut watch = Watch::new().await;
    sqlx::query("UPDATE snmp_interfaces SET if_name = 'port of aa:bb:cc:dd:ee:ff'")
        .execute(&watch.lab.storage.pool)
        .await
        .unwrap();
    let events = watch.after(0, |_| 10.0, |_| 95.0).await;
    let message = events[0].metadata["message"].as_str().unwrap();
    assert_eq!(
        message,
        "sw-1: the use of interface 7 was 95 % in its last 24 hours"
    );
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains("aa:bb"), "{all}");
}

#[tokio::test]
async fn what_an_operator_closes_or_silences_is_not_told_each_hour() {
    let mut watch = Watch::new().await;
    let pool = watch.lab.storage.pool.clone();
    assert_eq!(watch.after(0, |_| 95.0, |_| 10.0).await.len(), 1);
    let store = watch.engine.store.clone();
    let id = store.list_all(1, 0).await.unwrap()[0].id.clone();
    let closed = store.modify(&id, |incident| {
        incident.resolve("ana".to_string(), Some("we know".to_string()))
    });
    closed.await.unwrap().unwrap();
    assert!(watch.look().await.is_empty());
    assert!(!watch.pending().await);
    // A week later it is worth saying again
    let week_ago = (Utc::now() - Duration::days(8)).to_rfc3339();
    sqlx::query("UPDATE incidents SET resolved_at = ?")
        .bind(week_ago)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(watch.look().await.len(), 1);
    assert_eq!(watch.open().await.len(), 1);

    // During a silence it waits, once
    let mut watch = Watch::new().await;
    let pool = watch.lab.storage.pool.clone();
    let silences = netwatch::silences::SilenceStore::new(pool.clone());
    let silence = netwatch::silences::NewSilence {
        entity_id: Some("sw-1".to_string()),
        entity_type: None,
        subnet: None,
        tag: None,
        reason: "new line on its way".to_string(),
        created_by: "ana".to_string(),
        starts_at: None,
        expires_at: Utc::now() + Duration::days(30),
        recurrence: None,
    };
    silences.create(silence).await.unwrap();
    assert_eq!(watch.after(0, |_| 95.0, |_| 10.0).await.len(), 1);
    assert!(watch.open().await.is_empty());
    assert!(watch.look().await.is_empty());
    assert!(watch.pending().await);
}
