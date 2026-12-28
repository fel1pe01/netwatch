//! The alerts that nothing would end. What opens an incident is what closes it: a check that
//! passes, a rule that is no longer met. When that is taken out of the configuration, or the
//! default gateway is another one, nobody looks at it any more and its incident would last until
//! somebody closed it. This ends those alerts, saying why.

use crate::config::{AlertRule, Config, ALERT_TOPOLOGY};
use crate::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use crate::topology_builder::gateway_node_id;
use anyhow::Result;
use chrono::{SecondsFormat, Utc};
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};

/// Metadata of an event that ends an alert which has not cleared: why it ends.
pub const REASON: &str = "reason";

const CHECK: &str = "check_failed:";
const RULE: &str = "alert:";
const OBJECTIVE: &str = "slo_burn:";
const FLOW: &str = "flow:";

/// An alert with its incident open, or that waits for the end of a silence or of an outage.
#[derive(Debug, sqlx::FromRow)]
struct Announced {
    dedup_key: String,
    entity_id: String,
    entity_type: String,
}

async fn announced(pool: &SqlitePool) -> Result<Vec<Announced>> {
    Ok(sqlx::query_as(
        "SELECT dedup_key, entity_id, entity_type FROM incidents \
         WHERE state IN ('open', 'acknowledged') \
         UNION SELECT dedup_key, entity_id, entity_type FROM deferred_alerts ORDER BY 1",
    )
    .fetch_all(pool)
    .await?)
}

/// Ends, when the server starts, the alerts of what the configuration no longer has or has turned
/// off. `jobs` are the ones that the scheduler is going to run. The rest of what can open an
/// incident (agents, anomalies, capacity, inventory, failing jobs) ends its own.
pub async fn end_orphans(
    pool: &SqlitePool,
    bus: &EventBus,
    config: &Config,
    jobs: &[&str],
) -> Result<()> {
    let watched = Watched::new(config, jobs);
    for alert in announced(pool).await? {
        if let Some(why) = watched.gone(&alert) {
            end(bus, &alert, &why).await?;
        }
    }
    if !watched.flows {
        sqlx::query("UPDATE flow_findings SET ended_at = ? WHERE ended_at IS NULL")
            .bind(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true))
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// Ends the alerts about the checks of an entity that has just stopped being watched.
pub async fn end_of(pool: &SqlitePool, bus: &EventBus, entity_id: &str, why: &str) -> Result<()> {
    let of_checks = |key: &str| [CHECK, RULE, OBJECTIVE].iter().any(|k| key.starts_with(k));
    for alert in announced(pool).await? {
        if alert.entity_id == entity_id && of_checks(&alert.dedup_key) {
            end(bus, &alert, &format!("{entity_id} {why}")).await?;
        }
    }
    Ok(())
}

async fn end(bus: &EventBus, alert: &Announced, why: &str) -> Result<()> {
    tracing::info!("The alert {} ends: {why}", alert.dedup_key);
    let entity_type = serde_json::from_value(alert.entity_type.to_lowercase().into());
    let mut event = Event::new(
        // Not `CheckCompleted`: nothing says that it works
        EventType::ThresholdRecovered,
        alert.entity_id.clone(),
        entity_type.unwrap_or(EntityType::System),
        Severity::Info,
        "unwatched".to_string(),
        EventEvidence::default(),
    )
    .with_metadata("message".to_string(), why.into())
    .with_metadata(REASON.to_string(), why.into());
    event.dedup_key = alert.dedup_key.clone();
    Ok(bus.emit(event).await?)
}

/// What the server is going to look at.
struct Watched<'a> {
    /// The protocols that each entity is checked with
    checked: HashMap<&'a str, HashSet<&'static str>>,
    /// The job of the gateways ends the alerts of those that are no longer one
    gateways: bool,
    rules: Vec<&'a AlertRule>,
    objectives: HashSet<String>,
    flows: bool,
}

impl<'a> Watched<'a> {
    fn new(config: &'a Config, jobs: &[&str]) -> Self {
        let runs = |job: &str| jobs.contains(&job);
        let mut checked: HashMap<&str, HashSet<&str>> = HashMap::new();
        for check in &config.synthetic_checks.checks {
            if runs(&format!("synthetic_check_{}", check.id)) {
                let protocols = checked.entry(&check.id).or_default();
                protocols.insert(check.protocol());
            }
        }
        for target in &config.snmp.targets {
            if runs(&format!("snmp_poll_{}", target.id)) {
                checked.entry(&target.id).or_default().insert("snmp");
            }
        }
        if runs("health_check_icmp") {
            checked.entry("local").or_default().insert("icmp");
        }
        let rules = config.alert.rules.iter();
        let objectives = config.slo.objectives.iter();
        Self {
            checked,
            gateways: runs("gateway_checks"),
            rules: match runs("alert_evaluation") {
                true => rules.filter(|rule| rule.enabled).collect(),
                false => Vec::new(),
            },
            objectives: match runs("slo_burn_rate") {
                true => objectives.map(|objective| objective.key()).collect(),
                false => HashSet::new(),
            },
            flows: config.flows.enabled,
        }
    }

    /// Why nothing looks at what an alert is about, unless something does.
    fn gone(&self, alert: &Announced) -> Option<String> {
        let (key, id) = (alert.dedup_key.as_str(), alert.entity_id.as_str());
        let unchecked = || format!("{id} is no longer checked");
        if key.starts_with(CHECK) {
            return (!self.checks(id, None)).then(unchecked);
        }
        if key.starts_with(OBJECTIVE) {
            return match self.objectives.contains(key) {
                false => Some(format!("{id} no longer has this objective")),
                true => (!self.checks(id, None)).then(unchecked),
            };
        }
        if key.starts_with(RULE) {
            // The ids may have a colon, and a protocol does not
            let of = |rule: &&&AlertRule| key.strip_prefix(&format!("{RULE}{}:{id}:", rule.id));
            let applies = self.rules.iter().find_map(|rule| {
                let protocol = of(&rule).filter(|protocol| !protocol.contains(':'))?;
                Some((*rule, protocol))
            });
            let Some((rule, protocol)) = applies else {
                return Some("its alert rule is no longer in use".to_string());
            };
            if rule.entity_type == ALERT_TOPOLOGY {
                return None;
            }
            let applies = rule.entity_type.eq_ignore_ascii_case(&alert.entity_type)
                && rule.protocol.as_deref().is_none_or(|p| p == protocol);
            return match applies {
                false => Some(format!("the rule {} no longer applies to {id}", rule.id)),
                true => (!self.checks(id, Some(protocol)))
                    .then(|| format!("{id} is no longer checked with {protocol}")),
            };
        }
        (key.starts_with(FLOW) && !self.flows).then(|| "flow records are turned off".to_string())
    }

    fn checks(&self, id: &str, protocol: Option<&str>) -> bool {
        let with = |known: &HashSet<&str>| protocol.is_none_or(|p| known.contains(p));
        self.checked.get(id).is_some_and(with)
            || self.gateways && id.starts_with(&gateway_node_id(""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What of this configuration is no longer looked at, with the reason.
    fn orphans(config: &str, jobs: &[&str], alerts: &[(&str, &str, &str)]) -> Vec<String> {
        let mut whole = serde_json::to_value(Config::default()).unwrap();
        let sections: serde_json::Value = yaml_serde::from_str(config).unwrap();
        for (name, section) in sections.as_object().unwrap() {
            for (option, value) in section.as_object().unwrap() {
                whole[name][option] = value.clone();
            }
        }
        let config: Config = serde_json::from_value(whole).unwrap();
        let watched = Watched::new(&config, jobs);
        let gone = |(key, id, entity_type): &(&str, &str, &str)| {
            watched.gone(&Announced {
                dedup_key: key.to_string(),
                entity_id: id.to_string(),
                entity_type: entity_type.to_string(),
            })
        };
        alerts.iter().filter_map(gone).collect()
    }

    const CONFIG: &str = r#"
synthetic_checks:
  checks:
    - {id: web, name: web, check_type: https, target: example.com, enabled: true}
    - {id: off, name: off, check_type: tcp, target: example.com, enabled: false}
snmp:
  enabled: true
  targets: [{id: "sw:1", address: 10.0.0.1, version: v2c, community: x}]
alert:
  rules:
    - {id: "slow:1", name: n, entity_type: service, enabled: true, severity: warning,
       cooldown_seconds: 0, condition: {type: latency_threshold, threshold_ms: 1}}
    - {id: only_tcp, name: n, entity_type: service, protocol: tcp, enabled: true, severity: warning,
       cooldown_seconds: 0, condition: {type: down}}
    - {id: unused, name: n, entity_type: service, enabled: false, severity: warning,
       cooldown_seconds: 0, condition: {type: down}}
    - {id: net, name: n, entity_type: topology, enabled: true, severity: warning,
       cooldown_seconds: 0, condition: {type: topology_change, window_seconds: 60}}
slo:
  objectives: [{entity_id: web, target: 99}, {entity_id: past, target: 99}]
flows: {enabled: true}
"#;
    const JOBS: [&str; 5] = [
        "synthetic_check_web",
        "snmp_poll_sw:1",
        "gateway_checks",
        "alert_evaluation",
        "slo_burn_rate",
    ];

    #[test]
    fn what_is_watched_goes_on() {
        let alerts = [
            ("check_failed:web", "web", "Service"),
            ("check_failed:sw:1", "sw:1", "Device"),
            // Its job knows whether it is still one
            (
                "check_failed:gateway-10.0.0.1",
                "gateway-10.0.0.1",
                "Gateway",
            ),
            ("alert:slow:1:web:https", "web", "Service"),
            ("alert:net:network:discovery", "network", "System"),
            ("slo_burn:web:any", "web", "Device"),
            ("flow:scan:10.0.0.9", "10.0.0.9", "Device"),
            // These end their own
            ("collector_error:x", "x", "Collector"),
            ("agent_silent:a", "a", "System"),
            ("inventory:route:x", "x", "Device"),
        ];
        assert_eq!(orphans(CONFIG, &JOBS, &alerts), Vec::<String>::new());
    }

    #[test]
    fn what_is_not_watched_any_more_ends_and_says_why() {
        let alerts = [
            ("check_failed:off", "off", "Service"),
            ("check_failed:local", "local", "Device"),
            ("alert:gone:web:https", "web", "Service"),
            ("alert:unused:web:https", "web", "Service"),
            ("alert:only_tcp:web:https", "web", "Service"),
            // It was a check of its port
            ("alert:slow:1:web:tcp", "web", "Service"),
            ("slo_burn:web:icmp", "web", "Service"),
            ("slo_burn:past:any", "past", "Device"),
        ];
        assert_eq!(
            orphans(CONFIG, &JOBS, &alerts),
            [
                "off is no longer checked",
                "local is no longer checked",
                "its alert rule is no longer in use",
                "its alert rule is no longer in use",
                "the rule only_tcp no longer applies to web",
                "web is no longer checked with tcp",
                "web no longer has this objective",
                "past is no longer checked",
            ]
        );
        // Everything turned off
        let alerts = [
            ("check_failed:web", "web", "Service"),
            (
                "check_failed:gateway-10.0.0.1",
                "gateway-10.0.0.1",
                "Gateway",
            ),
            ("alert:net:network:discovery", "network", "System"),
            ("slo_burn:web:any", "web", "Device"),
            ("flow:scan:10.0.0.9", "10.0.0.9", "Device"),
        ];
        let off = CONFIG.replace("flows: {enabled: true}", "flows: {enabled: false}");
        assert_eq!(orphans(&off, &[], &alerts).len(), alerts.len());
    }
}
