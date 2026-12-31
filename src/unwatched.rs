//! The alerts that nothing would end. What opens an incident is what closes it: a check that
//! passes, a rule that is no longer met. When that is taken out of the configuration, or the
//! default gateway is another one, nobody looks at it any more and its incident would last until
//! somebody closed it. This ends those alerts, saying why, and [`Checked`] keeps the results that
//! are left behind from opening them again.

use crate::certificates::PREFIX as CERTIFICATE;
use crate::config::{AlertRule, Config, ALERT_TOPOLOGY};
use crate::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use crate::topology_builder::gateway_node_id;
use anyhow::Result;
use chrono::{SecondsFormat, Utc};
use sqlx::SqlitePool;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use tokio::sync::watch;

/// Metadata of an event that ends an alert which has not cleared: why it ends.
pub const REASON: &str = "reason";

const CHECK: &str = "check_failed:";
const RULE: &str = "alert:";
const OBJECTIVE: &str = "slo_burn:";
const FLOW: &str = "flow:";

/// The ids of the default gateways: they change while the server runs.
pub type Gateways = watch::Receiver<BTreeSet<String>>;

/// What the server checks now. The results outlive their check, so whoever judges those of the
/// last hours asks here first: the alert of something that nobody checks would never end.
#[derive(Debug, Clone)]
pub struct Checked {
    /// The jobs of each one, with the protocol of their checks
    entities: HashMap<String, Vec<(String, &'static str)>>,
    /// `None` if nobody pings them
    gateways: Option<Gateways>,
}

impl Checked {
    /// `jobs` are the ones that the scheduler is going to run.
    pub fn new(config: &Config, jobs: &[&str], gateways: Option<Gateways>) -> Self {
        let mut entities: HashMap<String, Vec<(String, &str)>> = HashMap::new();
        let mut checks = |id: &str, job: String, protocol| {
            if jobs.contains(&job.as_str()) {
                let its_jobs = entities.entry(id.to_string()).or_default();
                its_jobs.push((job, protocol));
            }
        };
        for check in &config.synthetic_checks.checks {
            let job = format!("synthetic_check_{}", check.id);
            checks(&check.id, job, check.protocol());
        }
        for target in &config.snmp.targets {
            checks(&target.id, format!("snmp_poll_{}", target.id), "snmp");
        }
        checks("local", "health_check_icmp".to_string(), "icmp");
        Self { entities, gateways }
    }

    /// The jobs that check an entity, with the protocol of each one: none if nobody does.
    pub fn jobs(&self, id: &str) -> Vec<(String, &'static str)> {
        let mut jobs = self.entities.get(id).cloned().unwrap_or_default();
        if let Some(gateways) = &self.gateways {
            if gateways.borrow().contains(id) {
                jobs.push(("gateway_checks".to_string(), "icmp"));
            }
        }
        jobs
    }

    /// The protocols that an entity is checked with: none if it is not.
    pub fn protocols(&self, id: &str) -> HashSet<&'static str> {
        let jobs = self.jobs(id).into_iter();
        jobs.map(|(_, protocol)| protocol).collect()
    }

    /// Whether an entity is checked: with this protocol, if there is one.
    pub fn has(&self, id: &str, protocol: Option<&str>) -> bool {
        let protocols = self.protocols(id);
        protocol.map_or(!protocols.is_empty(), |p| protocols.contains(p))
    }
}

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

/// The address of the default gateway, of now or of before, whose checks an alert is about. What
/// the configuration checks can have any id, such as `gateway-home`.
fn gateway_of(alert: &Announced) -> Option<&str> {
    let address = alert.entity_id.strip_prefix(&gateway_node_id(""))?;
    let ip = address.split('%').next()?; // `fe80::1%eth0`
    let about = |kind: &str| alert.dedup_key.starts_with(kind);
    let of_its_checks = match alert.entity_type.to_lowercase().as_str() {
        "gateway" => [CHECK, RULE, OBJECTIVE].into_iter().any(about),
        // That of an objective that does not say it
        "device" => about(OBJECTIVE),
        _ => false,
    };
    (of_its_checks && ip.parse::<IpAddr>().is_ok()).then_some(address)
}

/// Ends the alerts about the checks of a gateway (its address) that is not the default one now.
pub async fn end_of_gateway(pool: &SqlitePool, bus: &EventBus, gateway: &str) -> Result<()> {
    for alert in announced(pool).await? {
        if gateway_of(&alert) == Some(gateway) {
            let why = format!("{} is no longer the default gateway", alert.entity_id);
            end(bus, &alert, &why).await?;
        }
    }
    Ok(())
}

/// The default gateways of now or of before (their addresses) whose checks have an alert.
pub async fn alerting_gateways(pool: &SqlitePool) -> Result<BTreeSet<String>> {
    let alerts = announced(pool).await?;
    let gateways = alerts.iter().filter_map(gateway_of);
    Ok(gateways.map(str::to_string).collect())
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
    checked: Checked,
    /// The job of the gateways ends the alerts of those that are no longer one
    gateways: bool,
    rules: Vec<&'a AlertRule>,
    /// Their keys, with the protocol that they are about if it is only one
    objectives: HashMap<String, Option<&'a str>>,
    /// The checks that warn before their certificate expires
    certificates: HashSet<&'a str>,
    flows: bool,
}

impl<'a> Watched<'a> {
    fn new(config: &'a Config, jobs: &[&str]) -> Self {
        let runs = |job: &str| jobs.contains(&job);
        let rules = config.alert.rules.iter();
        let objectives = config.slo.objectives.iter();
        let checks = config.synthetic_checks.checks.iter();
        Self {
            checked: Checked::new(config, jobs, None),
            gateways: runs("gateway_checks"),
            rules: match runs("alert_evaluation") {
                true => rules.filter(|rule| rule.enabled).collect(),
                false => Vec::new(),
            },
            objectives: match runs("slo_burn_rate") {
                true => objectives
                    .map(|objective| (objective.key(), objective.protocol.as_deref()))
                    .collect(),
                false => HashMap::new(),
            },
            certificates: checks
                .filter(|check| !check.expiry_warning_days.is_empty())
                .map(|check| check.id.as_str())
                .filter(|id| runs(&format!("synthetic_check_{id}")))
                .collect(),
            flows: config.flows.enabled,
        }
    }

    /// Why nothing looks at what an alert is about, unless something does.
    fn gone(&self, alert: &Announced) -> Option<String> {
        let (key, id) = (alert.dedup_key.as_str(), alert.entity_id.as_str());
        let unchecked = |protocol: Option<&str>| {
            let its_job_knows = self.gateways && gateway_of(alert).is_some();
            (!its_job_knows && !self.checked.has(id, protocol)).then(|| match protocol {
                Some(protocol) => format!("{id} is no longer checked with {protocol}"),
                None => format!("{id} is no longer checked"),
            })
        };
        if key.starts_with(CHECK) {
            return unchecked(None);
        }
        if key.starts_with(OBJECTIVE) {
            return match self.objectives.get(key) {
                None => Some(format!("{id} no longer has this objective")),
                Some(protocol) => unchecked(*protocol),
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
                true => unchecked(Some(protocol)),
            };
        }
        if key.starts_with(CERTIFICATE) && !self.certificates.contains(id) {
            return Some(format!("nobody looks at the certificate of {id} any more"));
        }
        (key.starts_with(FLOW) && !self.flows).then(|| "flow records are turned off".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sections of a configuration, with the defaults for the rest.
    fn whole(config: &str) -> serde_json::Value {
        let mut whole = serde_json::to_value(Config::default()).unwrap();
        let sections: serde_json::Value = yaml_serde::from_str(config).unwrap();
        for (name, section) in sections.as_object().unwrap() {
            for (option, value) in section.as_object().unwrap() {
                whole[name][option] = value.clone();
            }
        }
        whole
    }

    /// What of this configuration is no longer looked at, with the reason.
    fn orphans(config: &str, jobs: &[&str], alerts: &[(&str, &str, &str)]) -> Vec<String> {
        let config: Config = serde_json::from_value(whole(config)).unwrap();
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
    - {id: shop, name: shop, check_type: tls, target: example.com, enabled: true,
       expiry_warning_days: [30]}
    - {id: shut, name: shut, check_type: tls, target: example.com, enabled: false,
       expiry_warning_days: [30]}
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
  objectives:
    - {entity_id: web, target: 99}
    - {entity_id: web, protocol: https, target: 99}
    - {entity_id: web, protocol: tcp, target: 99}
    - {entity_id: past, target: 99}
    - {entity_id: gateway-fe80::1%eth0, target: 99}
    - {entity_id: gateway-10.0.0.1, entity_type: service, target: 99}
flows: {enabled: true}
"#;
    const JOBS: [&str; 6] = [
        "synthetic_check_web",
        "synthetic_check_shop",
        "snmp_poll_sw:1",
        "gateway_checks",
        "alert_evaluation",
        "slo_burn_rate",
    ];

    #[test]
    fn what_is_checked_now_is_known_with_its_protocols() {
        let (tell, gateways) = watch::channel(BTreeSet::new());
        let config = serde_json::from_value(whole(CONFIG)).unwrap();
        let checked = Checked::new(&config, &JOBS, Some(gateways));
        assert!(checked.has("web", None) && checked.has("web", Some("https")));
        assert!(checked.has("sw:1", Some("snmp")));
        assert!(!checked.has("web", Some("tcp")));
        assert!(!checked.has("off", None) && !checked.has("local", None));
        let gateway = "gateway-10.0.0.1";
        assert!(!checked.has(gateway, None));
        tell.send_replace([gateway.to_string()].into());
        assert!(checked.has(gateway, Some("icmp")) && !checked.has(gateway, Some("tcp")));
        tell.send_replace(["gateway-10.0.0.2".to_string()].into());
        assert!(!checked.has(gateway, None));
    }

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
            (
                "slo_burn:gateway-fe80::1%eth0:any",
                "gateway-fe80::1%eth0",
                "Device",
            ),
            ("alert:slow:1:web:https", "web", "Service"),
            ("alert:net:network:discovery", "network", "System"),
            ("slo_burn:web:any", "web", "Device"),
            ("slo_burn:web:https", "web", "Device"),
            ("cert_expiry:shop", "shop", "Service"),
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
            // Checks of the configuration, whatever their ids say
            ("check_failed:gateway-home", "gateway-home", "Service"),
            (
                "check_failed:gateway-10.0.0.1",
                "gateway-10.0.0.1",
                "Service",
            ),
            (
                "slo_burn:gateway-10.0.0.1:any",
                "gateway-10.0.0.1",
                "Service",
            ),
            ("alert:gone:web:https", "web", "Service"),
            ("alert:unused:web:https", "web", "Service"),
            ("alert:only_tcp:web:https", "web", "Service"),
            // It was a check of its port
            ("alert:slow:1:web:tcp", "web", "Service"),
            ("slo_burn:web:icmp", "web", "Service"),
            ("slo_burn:web:tcp", "web", "Service"),
            ("slo_burn:past:any", "past", "Device"),
            // It has no warnings now, and the other one does not run
            ("cert_expiry:web", "web", "Service"),
            ("cert_expiry:shut", "shut", "Service"),
        ];
        assert_eq!(
            orphans(CONFIG, &JOBS, &alerts),
            [
                "off is no longer checked",
                "local is no longer checked",
                "gateway-home is no longer checked",
                "gateway-10.0.0.1 is no longer checked",
                "gateway-10.0.0.1 is no longer checked",
                "its alert rule is no longer in use",
                "its alert rule is no longer in use",
                "the rule only_tcp no longer applies to web",
                "web is no longer checked with tcp",
                "web no longer has this objective",
                "web is no longer checked with tcp",
                "past is no longer checked",
                "nobody looks at the certificate of web any more",
                "nobody looks at the certificate of shut any more",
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
