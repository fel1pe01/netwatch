use chrono::{Duration, SecondsFormat, Utc};
use netwatch::incidents::{Incident, IncidentSeverity, IncidentStore};
use netwatch::metrics::AppMetrics;
use netwatch::monitoring::metrics::*;
use netwatch::state_metrics;
use netwatch::storage::Storage;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use tempfile::tempdir;

fn gauge(name: &str, label: Option<(&str, &str)>) -> Option<f64> {
    prometheus::gather()
        .into_iter()
        .find(|f| f.name() == name)?
        .metric
        .iter()
        .find(|m| match label {
            None => true,
            Some((k, v)) => m.label.iter().any(|l| l.name() == k && l.value() == v),
        })
        .map(|m| m.get_gauge().value())
}

fn now_ts(offset_secs: i64) -> String {
    (Utc::now() + Duration::seconds(offset_secs)).to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Single test: these gauges are process-global, so value assertions must not run in parallel.
#[tokio::test]
async fn state_gauges_reflect_database() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("t.sqlite");
    let storage = Storage::connect(db.to_str().unwrap()).await.unwrap();
    let pool = &storage.pool;

    // Before any data every label value exists and is zero
    state_metrics::init();
    state_metrics::refresh(pool).await.unwrap();
    assert_eq!(
        gauge("netwatch_incidents_open", Some(("severity", "critical"))),
        Some(0.0)
    );
    assert_eq!(gauge("netwatch_silences_active", None), Some(0.0));

    // Incidents: 2 critical open, 1 warning acknowledged (counted open), 1 resolved
    let store = IncidentStore::new(pool.clone());
    for (key, sev, state) in [
        ("a", IncidentSeverity::Critical, "open"),
        ("b", IncidentSeverity::Critical, "open"),
        ("c", IncidentSeverity::Warning, "ack"),
        ("d", IncidentSeverity::Info, "resolved"),
    ] {
        let mut i = Incident::new(
            key.to_string(),
            format!("dev-{key}"),
            "Device".to_string(),
            sev,
            "t".to_string(),
            None,
            vec![],
            HashMap::new(),
            None,
        );
        match state {
            "ack" => i.acknowledge("ops".into(), None).unwrap(),
            "resolved" => i.resolve("ops".into(), None).unwrap(),
            _ => {}
        }
        store.create(&i).await.unwrap();
    }

    // Silences: one active, one expired, one cancelled
    for (id, start, end, cancelled) in [
        ("s1", -60, 3600, false),
        ("s2", -7200, -3600, false),
        ("s3", -60, 3600, true),
    ] {
        sqlx::query(
            "INSERT INTO silences (id, entity_id, reason, created_by, created_at, starts_at, expires_at, cancelled_at) \
             VALUES (?, 'x', 'r', 'ops', ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(now_ts(start))
        .bind(now_ts(start))
        .bind(now_ts(end))
        .bind(cancelled.then(|| now_ts(0)))
        .execute(pool)
        .await
        .unwrap();
    }

    // Latest check per (entity, protocol): only the newest row counts; old rows are ignored, and
    // those from the future
    for (entity, proto, ok, secs_ago) in [
        ("d1", "icmp", false, 600),
        ("d1", "icmp", true, 60),  // latest: up
        ("d2", "icmp", false, 30), // latest: down
        ("d2", "icmp", true, -7200),
        ("d3", "tcp", true, 7200), // older than one hour: not counted
    ] {
        let at = now_ts(-secs_ago);
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, observed_at, created_at) \
             VALUES (?, ?, 'Device', 't', ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(entity)
        .bind(proto)
        .bind(ok)
        .bind(&at)
        .bind(&at)
        .execute(pool)
        .await
        .unwrap();
    }

    // SNMP: one target up, one down, one never answered; interfaces up/down/other
    for (id, ok_at, err) in [
        ("t1", Some(now_ts(0)), None),
        ("t2", Some(now_ts(-9)), Some("timeout")),
        ("t3", None, None),
    ] {
        sqlx::query(
            "INSERT INTO snmp_devices (target_id, address, last_polled_at, last_success_at, last_error) \
             VALUES (?, 'a', ?, ?, ?)",
        )
        .bind(id)
        .bind(now_ts(0))
        .bind(ok_at)
        .bind(err)
        .execute(pool)
        .await
        .unwrap();
    }
    for (idx, oper) in [(1, 1), (2, 1), (3, 2), (4, 7)] {
        sqlx::query(
            "INSERT INTO snmp_interfaces (target_id, if_index, if_name, if_descr, if_type, if_mtu, speed_bps, \
             admin_status, oper_status, in_octets, out_octets, counter_bits, in_errors, out_errors, in_discards, \
             out_discards, observed_at) VALUES ('t1', ?, 'n', 'd', 6, 1500, 0, 1, ?, 0, 0, 64, 0, 0, 0, 0, ?)",
        )
        .bind(idx)
        .bind(oper)
        .bind(now_ts(0))
        .execute(pool)
        .await
        .unwrap();
    }

    state_metrics::refresh(pool).await.unwrap();
    state_metrics::set_slo_statuses(&[("fast_burn".to_string(), 2), ("ok".to_string(), 1)]);

    let g = |n: &str, k: &str, v: &str| gauge(n, Some((k, v)));
    assert_eq!(
        g("netwatch_incidents_open", "severity", "critical"),
        Some(2.0)
    );
    assert_eq!(
        g("netwatch_incidents_open", "severity", "warning"),
        Some(1.0)
    );
    assert_eq!(g("netwatch_incidents_open", "severity", "info"), Some(0.0));
    assert_eq!(g("netwatch_incidents", "state", "open"), Some(2.0));
    assert_eq!(g("netwatch_incidents", "state", "acknowledged"), Some(1.0));
    assert_eq!(g("netwatch_incidents", "state", "resolved"), Some(1.0));
    assert_eq!(gauge("netwatch_silences_active", None), Some(1.0));
    assert_eq!(g("netwatch_monitored_checks", "state", "up"), Some(1.0));
    assert_eq!(g("netwatch_monitored_checks", "state", "down"), Some(1.0));
    assert_eq!(g("netwatch_snmp_targets", "state", "up"), Some(1.0));
    assert_eq!(g("netwatch_snmp_targets", "state", "down"), Some(1.0));
    assert_eq!(g("netwatch_snmp_targets", "state", "unknown"), Some(1.0));
    assert_eq!(
        g("netwatch_snmp_interfaces", "oper_status", "up"),
        Some(2.0)
    );
    assert_eq!(
        g("netwatch_snmp_interfaces", "oper_status", "down"),
        Some(1.0)
    );
    assert_eq!(
        g("netwatch_snmp_interfaces", "oper_status", "other"),
        Some(1.0)
    );
    assert_eq!(
        g("netwatch_slo_objectives", "status", "fast_burn"),
        Some(2.0)
    );
    assert_eq!(g("netwatch_slo_objectives", "status", "no_data"), Some(0.0));

    // Resolving an incident moves it out of the open gauges on the next refresh
    let c = store.find_by_dedup_key("a").await.unwrap().unwrap();
    let resolved = store.modify(&c.id, |i| i.resolve("ops".into(), None));
    resolved.await.unwrap().unwrap();
    state_metrics::refresh(pool).await.unwrap();
    assert_eq!(
        g("netwatch_incidents_open", "severity", "critical"),
        Some(1.0)
    );
}

/// Every `netwatch_*` metric used by a dashboard or an alert rule must be exported, and
/// every label the expression groups by must exist on the series Prometheus stores.
#[test]
fn dashboards_and_rules_only_use_exported_metrics() {
    // Make every metric family exist
    let _app = AppMetrics::new();
    state_metrics::init();
    netwatch::metrics::init_operational_metrics();
    HEALTH_CHECK_TOTAL.with_label_values(&["icmp"]).inc();
    HEALTH_CHECK_FAILURES_TOTAL
        .with_label_values(&["icmp"])
        .inc();
    HEALTH_CHECK_LATENCY_SECONDS
        .with_label_values(&["icmp"])
        .observe(0.1);
    SYNTHETIC_CHECK_TOTAL_DURATION_SECONDS
        .with_label_values(&["http"])
        .observe(0.1);
    SYNTHETIC_CHECK_PHASE_DURATION_SECONDS
        .with_label_values(&["https", "tls"])
        .observe(0.1);
    SYNTHETIC_CHECK_TOTAL
        .with_label_values(&["http", "success"])
        .inc();
    NETWATCH_SCHEDULER_JOBS_TOTAL
        .with_label_values(&["job"])
        .inc();
    NETWATCH_SCHEDULER_ERRORS_TOTAL
        .with_label_values(&["job"])
        .inc();
    NETWATCH_SCHEDULER_SKIPPED_TOTAL
        .with_label_values(&["job"])
        .inc();

    let gathered = prometheus::gather();
    let exported: BTreeSet<String> = gathered.iter().map(|f| f.name().to_string()).collect();
    // Label names of each family as Prometheus stores them: a scraped `job` or
    // `instance` label clashes with the target labels and becomes `exported_*`.
    let labels_of: HashMap<String, BTreeSet<String>> = gathered
        .iter()
        .map(|f| {
            let names = f
                .metric
                .iter()
                .flat_map(|m| m.label.iter().map(|l| l.name().to_string()))
                .map(|n| match n.as_str() {
                    "job" | "instance" => format!("exported_{n}"),
                    _ => n,
                })
                .collect();
            (f.name().to_string(), names)
        })
        .collect();

    let root = env!("CARGO_MANIFEST_DIR");
    let mut exprs = Vec::new();
    for entry in std::fs::read_dir(format!("{root}/grafana/dashboards")).unwrap() {
        let path = entry.unwrap().path();
        let dash: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("{} is not valid JSON: {e}", path.display()));
        for panel in dash["panels"].as_array().unwrap() {
            for t in panel["targets"].as_array().into_iter().flatten() {
                exprs.push((
                    path.display().to_string(),
                    t["expr"].as_str().unwrap().to_string(),
                ));
            }
        }
    }
    let rules: Value = yaml_serde::from_str(
        &std::fs::read_to_string(format!("{root}/prometheus/rules/netwatch.yml")).unwrap(),
    )
    .unwrap();
    for group in rules["groups"].as_array().unwrap() {
        for rule in group["rules"].as_array().unwrap() {
            exprs.push((
                "netwatch.yml".to_string(),
                rule["expr"].as_str().unwrap().to_string(),
            ));
        }
    }
    assert!(
        exprs.len() > 20,
        "expected to find dashboard and rule expressions"
    );

    // Labels every netwatch series gets from the scrape: job, instance and the
    // static labels of the netwatch job in prometheus/prometheus.yml.
    let prometheus_config: Value = yaml_serde::from_str(
        &std::fs::read_to_string(format!("{root}/prometheus/prometheus.yml")).unwrap(),
    )
    .unwrap();
    let mut target_labels: BTreeSet<String> = ["job", "instance"].map(String::from).into();
    for scrape in prometheus_config["scrape_configs"].as_array().unwrap() {
        if scrape["job_name"] == "netwatch" {
            for config in scrape["static_configs"].as_array().into_iter().flatten() {
                if let Some(labels) = config["labels"].as_object() {
                    target_labels.extend(labels.keys().cloned());
                }
            }
        }
    }

    let re = regex::Regex::new(r"netwatch_[a-z0-9_]+").unwrap();
    let grouping = regex::Regex::new(r"\b(?:by|without)\s*\(([^)]*)\)").unwrap();
    for (file, expr) in exprs {
        let mut allowed = target_labels.clone();
        let mut own_labels = BTreeSet::new();
        for m in re.find_iter(&expr) {
            let name = m.as_str();
            let base = ["_bucket", "_sum", "_count"]
                .iter()
                .find_map(|s| name.strip_suffix(s))
                .filter(|b| exported.contains(*b))
                .unwrap_or(name);
            assert!(
                exported.contains(base),
                "{file}: metric '{name}' is not exported by netwatch (expr: {expr})"
            );
            if name.ends_with("_bucket") {
                allowed.insert("le".to_string());
            }
            own_labels.extend(labels_of.get(base).into_iter().flatten().cloned());
        }
        if !re.is_match(&expr) {
            continue;
        }
        allowed.extend(own_labels.iter().cloned());
        for clause in grouping.captures_iter(&expr) {
            for label in clause[1]
                .split(',')
                .map(str::trim)
                .filter(|l| !l.is_empty())
            {
                assert!(
                    allowed.contains(label),
                    "{file}: groups by '{label}', which the metrics of this expression do not have (expr: {expr})"
                );
                assert!(
                    !(label == "job" && own_labels.contains("exported_job")),
                    "{file}: netwatch's own `job` label arrives as `exported_job`; `by (job)` groups by the scrape job (expr: {expr})"
                );
            }
        }
    }
}

/// What a panel of Grafana shows for a value: the text and the colour of its mapping, and the colour
/// of its thresholds.
fn shown(panel: &Value, value: i64) -> (String, String, String) {
    let defaults = &panel["fieldConfig"]["defaults"];
    let mapped = defaults["mappings"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|mapping| mapping["options"].get(value.to_string()))
        .unwrap_or_else(|| panic!("{}: no text for {value}", panel["title"]));
    let steps = defaults["thresholds"]["steps"].as_array().unwrap();
    let step = steps
        .iter()
        .rfind(|step| {
            step["value"]
                .as_f64()
                .is_none_or(|from| value as f64 >= from)
        })
        .unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_string();
    (
        text(&mapped["text"]),
        text(&mapped["color"]),
        text(&step["color"]),
    )
}

/// Before 0.2.1 the overview said "Down", in red, of a netwatch that was running, and "No data" when
/// there were no alerts.
#[test]
fn dashboards_say_what_happens() {
    let root = env!("CARGO_MANIFEST_DIR");
    let (mut services, mut alerts) = (0, 0);
    for entry in std::fs::read_dir(format!("{root}/grafana/dashboards")).unwrap() {
        let dash = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        let dash: Value = serde_json::from_str(&dash).unwrap();
        for panel in dash["panels"].as_array().unwrap() {
            for target in panel["targets"].as_array().into_iter().flatten() {
                let expr = target["expr"].as_str().unwrap();
                if expr.starts_with("up{") {
                    services += 1;
                    let as_text = |(text, mapping, threshold): (String, String, String)| {
                        format!("{text} {mapping} {threshold}")
                    };
                    assert_eq!(as_text(shown(panel, 1)), "Up green green");
                    assert_eq!(as_text(shown(panel, 0)), "Down red red");
                }
                if expr.contains("ALERTS{") {
                    alerts += 1;
                    assert!(expr.ends_with(" or vector(0)"), "no alerts is 0: {expr}");
                }
            }
        }
    }
    assert!(services > 0 && alerts > 1, "{services} and {alerts} panels");
}

/// Prometheus replaces `$X` with a variable of its container, which gets none from compose.yaml, and
/// knows no default values: `${X:-production}` is an empty label.
#[test]
fn the_labels_of_prometheus_have_a_value() {
    let root = env!("CARGO_MANIFEST_DIR");
    let config: Value = yaml_serde::from_str(
        &std::fs::read_to_string(format!("{root}/prometheus/prometheus.yml")).unwrap(),
    )
    .unwrap();
    let labels = config["global"]["external_labels"].as_object().unwrap();
    assert!(!labels.is_empty());
    for (name, value) in labels {
        let value = value.as_str().unwrap();
        assert!(!value.is_empty() && !value.contains('$'), "{name}: {value}");
    }
}

/// Cardinality policy: state gauges only use fixed enumeration labels, never entity-like ones.
#[test]
fn state_gauges_use_only_enumeration_labels() {
    state_metrics::init();
    let allowed = ["state", "severity", "oper_status", "status", "kind"];
    let families = [
        "netwatch_incidents",
        "netwatch_incidents_open",
        "netwatch_silences_active",
        "netwatch_silences_stale",
        "netwatch_monitored_checks",
        "netwatch_snmp_targets",
        "netwatch_snmp_interfaces",
        "netwatch_slo_objectives",
        "netwatch_inventory_differences",
    ];
    let gathered = prometheus::gather();
    for name in families {
        let family = gathered
            .iter()
            .find(|f| f.name() == name)
            .unwrap_or_else(|| panic!("{name} not exported"));
        assert!(family.metric.len() <= 4, "{name}: too many series");
        for m in &family.metric {
            for l in &m.label {
                assert!(allowed.contains(&l.name()), "{name}: label {}", l.name());
            }
        }
    }
}
