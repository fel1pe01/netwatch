//! How everything is, at a glance: what is checked and how it goes, the incidents that are not
//! over, what is unusual and what is silenced. It is what the Telegram bot, its daily summary, the
//! model that answers questions and the first page of the web start from.

use crate::anomaly::{self, Anomaly, AnomalyFilter};
use crate::config::Config;
use crate::incident_report::redact_str;
use crate::incidents::{Incident, IncidentState, IncidentStore};
use crate::multisite::{self, AgentView};
use crate::silences::{EntityLabels, Silence, SilenceStore};
use crate::state_tracker::StateTrackerConfig;
use crate::storage::{failing_jobs, latest_check, latest_checks, not_ahead, LatestCheck};
use crate::topology_builder::ServiceSpec;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{BTreeMap, HashMap, HashSet};

/// How an entity is, the worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    /// Enough checks in a row have failed
    Down,
    /// The last check has failed, but not enough of them in a row to say that it is down
    Failing,
    /// It answers again, but not enough times in a row to say that it is over
    Recovering,
    /// It answers, and an incident of it is not over
    Degraded,
    /// It should be checked, and there are no recent results
    Unknown,
    Up,
}

/// Something that is checked.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EntityStatus {
    pub id: String,
    /// As the checks call it: `Service`, `Device`, `Gateway`...
    pub entity_type: String,
    /// What the configuration calls it, unless it is its id
    pub name: Option<String>,
    pub protocol: String,
    pub target: String,
    pub health: Health,
    /// When it began to fail or, if it answers, when its last outage ended. `None` if there has
    /// not been any since there are results
    pub since: Option<DateTime<Utc>>,
    pub checked_at: Option<DateTime<Utc>>,
    pub latency_ms: Option<i64>,
    pub error: Option<String>,
    /// Its alerts wait for the end of a silence
    pub silenced: bool,
}

impl EntityStatus {
    /// Its last check failed.
    pub fn is_failing(&self) -> bool {
        matches!(self.health, Health::Down | Health::Failing)
    }
}

#[derive(Debug, Clone)]
pub struct Overview {
    pub now: DateTime<Utc>,
    /// The worst first and, of those, the ones that have been longer like that
    pub entities: Vec<EntityStatus>,
    /// Those that are not over, the most serious first
    pub incidents: Vec<Incident>,
    /// Those that last and that nobody has said that are false
    pub anomalies: Vec<Anomaly>,
    /// Those in force
    pub silences: Vec<Silence>,
    /// Jobs of netwatch itself that fail once and again
    pub failing_jobs: Vec<String>,
    /// The netwatch of other places, if this one collects what they send
    pub agents: Vec<AgentView>,
}

/// Something that the configuration says that has to be checked.
struct Expected {
    name: Option<String>,
    protocol: String,
    target: String,
    /// Seconds between its checks
    every: u64,
}

/// A result older than this many intervals says nothing about the present...
const LATE: u64 = 3;
/// ...nor one older than this, however often it is checked.
const AT_LEAST: Duration = Duration::minutes(5);

fn is_recent(at: DateTime<Utc>, every: u64, now: DateTime<Utc>) -> bool {
    let late = i64::try_from(every.saturating_mul(LATE)).unwrap_or(i64::MAX / 1000);
    now - at <= Duration::seconds(late).max(AT_LEAST)
}

/// An id and what it is of: a device that answers to SNMP can have a check with its same id.
type Whose = (String, &'static str);

fn expected(config: &Config) -> BTreeMap<Whose, Expected> {
    let mut expected = BTreeMap::new();
    if config.snmp.enabled {
        for target in &config.snmp.targets {
            let device = Expected {
                name: None,
                protocol: "snmp".to_string(),
                target: target.address.to_string(),
                every: config.snmp.interval,
            };
            expected.insert((target.id.clone(), "Device"), device);
        }
    }
    let checks = &config.synthetic_checks;
    if checks.enabled.unwrap_or(true) {
        for check in ServiceSpec::from_checks(&checks.checks) {
            let service = Expected {
                name: Some(check.label).filter(|name| *name != check.id),
                protocol: check.protocol,
                target: check.target,
                every: checks.interval.unwrap_or(60),
            };
            expected.insert((check.id, "Service"), service);
        }
    }
    expected
}

impl Overview {
    pub async fn read(pool: &SqlitePool, config: &Config, now: DateTime<Utc>) -> Result<Self> {
        let incidents = IncidentStore::new(pool.clone()).list_active().await?;
        let silences = SilenceStore::new(pool.clone()).active_at(now).await?;

        let active = AnomalyFilter {
            active: Some(true),
            ..Default::default()
        };
        let (mut anomalies, _) = anomaly::list(pool, &active, 500, 0).await?;
        anomalies.retain(|anomaly| anomaly.false_positive != Some(true));

        let mut failing_jobs: Vec<String> = failing_jobs(pool).await?.into_iter().collect();
        failing_jobs.sort();
        let agents = match config.collector.enabled {
            true => multisite::list_agents(pool, now, config.collector.stale_after()).await?,
            false => Vec::new(),
        };
        let mut overview = Self {
            now,
            entities: Vec::new(),
            incidents,
            anomalies,
            silences,
            failing_jobs,
            agents,
        };
        overview.entities = overview.look_at_all(pool, config).await?;
        Ok(overview)
    }

    async fn look_at_all(&self, pool: &SqlitePool, config: &Config) -> Result<Vec<EntityStatus>> {
        let mut expected = expected(config);
        let labels = EntityLabels::from_config(config);
        // With `MAX`, SQLite takes the other columns from the same row. If the last change is that
        // it went down, it has not recovered yet
        let changes: Vec<(String, String, String, bool)> = sqlx::query_as(
            "SELECT entity_id, entity_type, MAX(observed_at), success FROM check_results \
             INDEXED BY idx_check_results_state_changes \
             WHERE last_state_change = 1 AND observed_at <= ? GROUP BY entity_id, entity_type",
        )
        .bind(not_ahead(self.now))
        .fetch_all(pool)
        .await?;
        let recovered: HashMap<(String, String), String> = changes
            .into_iter()
            .filter(|(.., success)| *success)
            .map(|(id, entity_type, at, _)| ((id, entity_type), at))
            .collect();

        let mut checks = latest_checks(pool).await?;
        // Only one of each id. What is missing is something else with the same id, or has never
        // been checked
        let ids: HashSet<String> = checks.iter().map(|check| check.entity_id.clone()).collect();
        for (id, entity_type) in expected.keys().filter(|(id, _)| ids.contains(id)) {
            let known = |c: &LatestCheck| c.entity_id == *id && c.entity_type == *entity_type;
            if !checks.iter().any(known) {
                checks.extend(latest_check(pool, id, entity_type).await?);
            }
        }

        let mut entities = Vec::new();
        for check in checks {
            let whose = expected
                .keys()
                .find(|(id, entity_type)| {
                    *id == check.entity_id && *entity_type == check.entity_type
                })
                .cloned();
            let known = whose.and_then(|whose| expected.remove(&whose));
            // The gateways and the check of this host are not in the configuration
            let every = known.as_ref().map(|k| k.every);
            let every = every.unwrap_or(config.discovery.gateway_check_interval);
            let recent = is_recent(check.observed_at, every, self.now);
            if known.is_none() && !recent {
                // It is not checked any more
                continue;
            }
            let health = match recent {
                true => self.health_of(&check, config),
                false => Health::Unknown,
            };
            let since = match health {
                Health::Down | Health::Failing => failing_since(pool, &check).await?,
                Health::Unknown => None,
                _ => {
                    let whose = (check.entity_id.clone(), check.entity_type.clone());
                    recovered.get(&whose).and_then(|at| at.parse().ok())
                }
            };
            entities.push(EntityStatus {
                silenced: false,
                name: known.and_then(|k| k.name),
                health,
                since,
                checked_at: Some(check.observed_at),
                latency_ms: check.latency_ms.filter(|_| check.success),
                error: check.error.as_deref().map(redact_str),
                target: redact_str(&check.target),
                protocol: check.protocol,
                entity_type: check.entity_type,
                id: check.entity_id,
            });
        }
        // Never checked yet
        let never = expected.into_iter();
        entities.extend(never.map(|((id, entity_type), expected)| EntityStatus {
            id,
            entity_type: entity_type.to_string(),
            name: expected.name,
            protocol: expected.protocol,
            target: redact_str(&expected.target),
            health: Health::Unknown,
            since: None,
            checked_at: None,
            latency_ms: None,
            error: None,
            silenced: false,
        }));
        for entity in &mut entities {
            let target = labels.target(&entity.id, &entity.entity_type);
            entity.silenced = self.silences.iter().any(|s| s.matches_target(&target));
        }
        entities.sort_by(|a, b| {
            let long = (a.since.is_none(), a.since).cmp(&(b.since.is_none(), b.since));
            a.health.cmp(&b.health).then(long).then(a.id.cmp(&b.id))
        });
        Ok(entities)
    }

    fn health_of(&self, check: &LatestCheck, config: &Config) -> Health {
        let threshold = StateTrackerConfig::from(&config.scheduler).consecutive_failures_threshold;
        let down = |i: &Incident| i.dedup_key.starts_with("check_failed:");
        // That a device does not answer to SNMP says nothing of its other check
        let of_another = |i: &Incident| down(i) && i.entity_type != check.entity_type;
        let incidents = self.incidents.iter();
        let of_it: Vec<&Incident> = incidents
            .filter(|i| i.entity_id == check.entity_id && !of_another(i))
            .collect();
        match check.success {
            false if check.consecutive_failures >= i64::from(threshold) => Health::Down,
            false => Health::Failing,
            true if of_it.iter().any(|i| down(i)) => Health::Recovering,
            true if !of_it.is_empty() => Health::Degraded,
            true => Health::Up,
        }
    }

    /// How something is, or the worst of it if it is checked in more than one way.
    pub fn entity(&self, id: &str) -> Option<&EntityStatus> {
        self.entities.iter().find(|entity| entity.id == id)
    }

    /// The checks of something, the worst first: more than one if a device that answers to SNMP
    /// has the id of a check.
    pub fn checks_of<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a EntityStatus> {
        self.entities.iter().filter(move |entity| entity.id == id)
    }

    /// What tells the results of an entity from those of another one with the same id.
    pub fn protocol_apart<'a>(&self, entity: &'a EntityStatus) -> Option<&'a str> {
        let alone = self.checks_of(&entity.id).count() < 2;
        (!alone).then_some(entity.protocol.as_str())
    }

    pub fn count(&self, health: Health) -> usize {
        self.entities.iter().filter(|e| e.health == health).count()
    }

    /// The agents that say nothing.
    pub fn silent_agents(&self) -> impl Iterator<Item = &AgentView> {
        self.agents.iter().filter(|agent| agent.status != "online")
    }

    /// Leaves only what is about an entity, besides what is about netwatch itself.
    pub fn only(mut self, id: &str, config: &Config) -> Self {
        self.entities.retain(|entity| entity.id == id);
        self.incidents.retain(|incident| incident.entity_id == id);
        self.anomalies.retain(|anomaly| anomaly.entity_id == id);
        // An incident can be about something that is not checked, such as an agent
        let types = self.entities.iter().map(|entity| &entity.entity_type);
        let types = types.chain(self.incidents.iter().map(|incident| &incident.entity_type));
        let labels = EntityLabels::from_config(config);
        let mut targets: Vec<_> = types.map(|kind| labels.target(id, kind)).collect();
        let unknown = targets.is_empty();
        if unknown {
            targets.push(labels.target(id, ""));
        }
        self.silences.retain(|silence| {
            // Of what type it is, only its silences may say
            unknown && silence.entity_id.as_deref() == Some(id)
                || targets.iter().any(|target| silence.matches_target(target))
        });
        self
    }

    /// For the API: how many there are of everything, and the first `limit` entities and
    /// incidents.
    pub fn view(&self, limit: usize) -> Value {
        use Health::*;
        let health = [Down, Failing, Recovering, Degraded, Unknown, Up].into_iter();
        let health: Vec<Value> = health
            .map(|health| json!({"health": health, "count": self.count(health)}))
            .collect();
        let incidents = self.incidents.iter();
        let open = incidents.clone().filter(|i| i.state == IncidentState::Open);
        let incidents = incidents.clone().take(limit).map(|i| {
            json!({
                "id": i.id,
                "title": i.title,
                "severity": i.severity,
                "state": i.state,
                "entity_id": i.entity_id,
                "entity_type": i.entity_type,
                "created_at": i.created_at,
                "acknowledged_by": i.acknowledged_by,
            })
        });
        let silent = self.silent_agents().map(|agent| {
            json!({
                "agent_id": agent.agent_id,
                "site_id": agent.site_id,
                "last_seen_at": agent.last_seen_at,
            })
        });
        json!({
            "now": self.now,
            "health": health,
            "entities": {
                "total": self.entities.len(),
                "items": self.entities.iter().take(limit).collect::<Vec<_>>(),
            },
            "incidents": {
                "total": self.incidents.len(),
                "open": open.count(),
                "items": incidents.collect::<Vec<_>>(),
            },
            "anomalies": self.anomalies.len(),
            "silences": self.silences.len(),
            "failing_jobs": self.failing_jobs,
            "silent_agents": silent.collect::<Vec<_>>(),
        })
    }

    /// What is not as it should, the worst first.
    pub fn troubled(&self) -> impl Iterator<Item = &EntityStatus> {
        self.entities.iter().filter(|e| e.health != Health::Up)
    }
}

/// The first of the failures in a row of an entity.
async fn failing_since(pool: &SqlitePool, last: &LatestCheck) -> Result<Option<DateTime<Utc>>> {
    let first: Option<String> = sqlx::query_scalar(
        "SELECT MIN(observed_at) FROM check_results \
         WHERE entity_id = ?1 AND entity_type = ?2 AND observed_at > COALESCE( \
             (SELECT observed_at FROM check_results \
              WHERE entity_id = ?1 AND entity_type = ?2 AND success = 1 AND observed_at <= ?3 \
              ORDER BY observed_at DESC LIMIT 1), '')",
    )
    .bind(&last.entity_id)
    .bind(&last.entity_type)
    .bind(last.observed_at.to_rfc3339())
    .fetch_one(pool)
    .await?;
    Ok(first.map(|at| at.parse()).transpose()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incidents::IncidentSeverity;
    use crate::silences::NewSilence;
    use crate::storage::Storage;
    use serde_json::json;

    struct Net {
        pool: SqlitePool,
        config: Config,
        now: DateTime<Utc>,
        _dir: tempfile::TempDir,
    }

    impl Net {
        /// Watches these services, once a minute.
        async fn new(services: &[&str]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("t.sqlite");
            let checks: Vec<_> = services
                .iter()
                .map(|id| {
                    json!({"id": id, "name": id, "check_type": "http", "enabled": true,
                           "target": format!("https://ana:secret@{id}.example.com/?token=x"),
                           "tags": ["core"]})
                })
                .collect();
            let mut config = Config::default();
            config.synthetic_checks.interval = Some(60);
            config.synthetic_checks.checks = serde_json::from_value(json!(checks)).unwrap();
            Self {
                pool: Storage::connect(path.to_str().unwrap()).await.unwrap().pool,
                config,
                now: Utc::now(),
                _dir: dir,
            }
        }

        /// A result a minute, the last one `ago` minutes ago: `.` went well and `x` did not. With
        /// `o` it went well, but not enough times in a row to say that it is not down.
        async fn checks(&self, entity: &str, ago: i64, results: &str) {
            self.checks_as("Service", entity, ago, results).await;
        }

        async fn checks_as(&self, kind: &str, entity: &str, ago: i64, results: &str) {
            let mut failures = 0;
            for (n, result) in results.chars().enumerate() {
                let success = result != 'x';
                let recovered = result == '.' && failures >= 3;
                failures = if success { 0 } else { failures + 1 };
                let before = ago + (results.len() - 1 - n) as i64;
                sqlx::query(
                    "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, \
                       success, latency_ms, error, consecutive_failures, last_state_change, \
                       observed_at, created_at) \
                     VALUES (?1, ?2, ?8, 'https://ana:secret@x/', 'http', ?3, 12, ?4, ?5, \
                       ?6, ?7, ?7)",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(entity)
                .bind(success)
                .bind((!success).then_some("no route"))
                .bind(failures)
                .bind(failures == 3 || recovered)
                .bind((self.now - Duration::minutes(before)).to_rfc3339())
                .bind(kind)
                .execute(&self.pool)
                .await
                .unwrap();
            }
        }

        async fn incident(&self, entity: &str, key: &str) {
            let of_an_agent = key == "agent_silent";
            let incident = Incident::new(
                format!("{key}:{entity}"),
                entity.to_string(),
                if of_an_agent { "System" } else { "Service" }.to_string(),
                IncidentSeverity::Warning,
                key.to_string(),
                None,
                vec![],
                Default::default(),
                None,
            );
            let store = IncidentStore::new(self.pool.clone());
            store.create(&incident).await.unwrap();
        }

        async fn read(&self) -> Overview {
            Overview::read(&self.pool, &self.config, self.now)
                .await
                .unwrap()
        }
    }

    fn told(overview: &Overview) -> Vec<(&str, Health, Option<i64>)> {
        let minutes = |at: DateTime<Utc>| (overview.now - at).num_minutes();
        let entities = overview.entities.iter();
        let told = entities.map(|e| (e.id.as_str(), e.health, e.since.map(minutes)));
        told.collect()
    }

    /// Three hours ahead: the clock was wrong, and somebody has set it right.
    #[tokio::test]
    async fn results_from_the_future_do_not_say_how_things_are_now() {
        let net = Net::new(&["down", "up"]).await;
        net.checks("down", 0, ".xxx").await;
        net.checks("down", -180, "xxx.").await;
        net.checks("up", 0, "...").await;
        net.checks("up", -180, ".xxx").await;
        let expected = [("down", Health::Down, Some(2)), ("up", Health::Up, None)];
        assert_eq!(told(&net.read().await), expected);
    }

    #[tokio::test]
    async fn the_worst_comes_first_and_then_what_has_been_longer_like_that() {
        let services = [
            "up",
            "back",
            "slow",
            "new",
            "late",
            "failing",
            "down",
            "older",
            "recovering",
        ];
        let net = Net::new(&services).await;
        net.checks("up", 0, "...").await;
        net.checks("back", 0, ".xxx..").await;
        net.checks("slow", 0, "..").await;
        net.incident("slow", "alert:latency").await;
        // A minute has three to be late, and at least five minutes
        net.checks("late", 6, ".xxx").await;
        net.checks("failing", 0, "..xx").await;
        net.checks("down", 0, ".xxx").await;
        net.checks("older", 1, ".xxxxx").await;
        net.checks("recovering", 0, ".xxxx.").await;
        net.incident("recovering", "check_failed:Service").await;
        // It is not in the configuration: a gateway while it is checked, and then nothing
        net.checks("gateway-10.0.0.1", 0, "..").await;
        net.checks("gateway-10.0.0.2", 60, "xxx").await;

        let overview = net.read().await;
        let expected = [
            ("older", Health::Down, Some(5)),
            ("down", Health::Down, Some(2)),
            ("failing", Health::Failing, Some(1)),
            ("recovering", Health::Recovering, Some(0)),
            ("slow", Health::Degraded, None),
            ("late", Health::Unknown, None),
            ("new", Health::Unknown, None),
            ("back", Health::Up, Some(1)),
            ("gateway-10.0.0.1", Health::Up, None),
            ("up", Health::Up, None),
        ];
        assert_eq!(told(&overview), expected);
        assert_eq!(overview.count(Health::Down), 2);
        assert_eq!(overview.troubled().count(), 7);
    }

    #[tokio::test]
    async fn what_begins_to_answer_has_not_recovered_yet() {
        let net = Net::new(&["web"]).await;
        net.checks("web", 0, ".xxxx.xxxo").await;
        net.incident("web", "check_failed").await;
        // Its last change is that it went down, which is not when an outage ended
        let expected = [("web", Health::Recovering, None)];
        assert_eq!(told(&net.read().await), expected);
    }

    #[tokio::test]
    async fn a_check_and_a_device_with_the_same_id_are_two_things() {
        let mut net = Net::new(&["router", "web"]).await;
        net.config.snmp.enabled = true;
        net.config.snmp.targets = serde_json::from_value(json!([
            {"id": "router", "address": "192.0.2.1", "version": "v2c", "community": "public"},
            {"id": "switch", "address": "192.0.2.2", "version": "v2c", "community": "public"},
        ]))
        .unwrap();
        // It does not answer to pings, and it does to SNMP a moment later
        net.checks("router", 1, ".xxxx").await;
        net.incident("router", "check_failed").await;
        net.checks_as("Device", "router", 0, "...").await;
        net.checks("web", 0, ".").await;

        let overview = net.read().await;
        let expected = [
            ("router", Health::Down, Some(4)),
            ("switch", Health::Unknown, None),
            ("router", Health::Up, None),
            ("web", Health::Up, None),
        ];
        assert_eq!(told(&overview), expected);
        assert_eq!(overview.entity("router").unwrap().entity_type, "Service");
        assert_eq!(overview.checks_of("router").count(), 2);
    }

    #[tokio::test]
    async fn it_says_nothing_that_should_not_be_read() {
        let net = Net::new(&["web", "new"]).await;
        net.checks("web", 0, "x").await;
        let overview = net.read().await;
        for entity in &overview.entities {
            assert!(!entity.target.contains("secret"), "{}", entity.target);
            assert!(!entity.target.contains("token=x"), "{}", entity.target);
        }
        let web = overview.entity("web").unwrap();
        assert!(web.is_failing());
        assert_eq!(web.error.as_deref(), Some("no route"));
        assert_eq!(web.latency_ms, None);
        assert!(overview.entity("other").is_none());
    }

    #[tokio::test]
    async fn only_the_silences_in_force_count() {
        let net = Net::new(&["web", "db"]).await;
        let store = SilenceStore::new(net.pool.clone());
        let silence =
            |entity: Option<&str>, tag: Option<&str>, starts: i64, ends: i64| NewSilence {
                entity_id: entity.map(str::to_string),
                entity_type: None,
                subnet: None,
                tag: tag.map(str::to_string),
                reason: "moving".to_string(),
                created_by: "ana".to_string(),
                starts_at: Some(net.now + Duration::hours(starts)),
                expires_at: net.now + Duration::hours(ends),
                recurrence: None,
            };
        let silenced = |overview: &Overview| {
            let entities = overview.entities.iter().filter(|e| e.silenced);
            let mut ids: Vec<String> = entities.map(|e| e.id.clone()).collect();
            ids.sort();
            ids
        };
        store
            .create(silence(None, Some("core"), 1, 2))
            .await
            .unwrap();
        let overview = net.read().await;
        assert_eq!(overview.silences.len(), 0);
        assert_eq!(silenced(&overview), Vec::<String>::new());

        store
            .create(silence(Some("web"), None, -1, 2))
            .await
            .unwrap();
        assert_eq!(silenced(&net.read().await), ["web"]);
        store
            .create(silence(None, Some("core"), -1, 2))
            .await
            .unwrap();
        let overview = net.read().await;
        assert_eq!(silenced(&overview), ["db", "web"]);
        // Of one of them, only what is about it
        for (id, silences) in [("web", 2), ("db", 1), ("other", 0)] {
            let of_it = overview.clone().only(id, &net.config);
            assert_eq!(of_it.silences.len(), silences, "{id}");
        }
        // An agent has no check, and it can have an incident
        let of_an_agent = NewSilence {
            entity_type: Some("system".to_string()),
            ..silence(Some("other"), None, -1, 2)
        };
        store.create(of_an_agent).await.unwrap();
        for incidents in [0, 1] {
            let other = net.read().await.only("other", &net.config);
            let counted = (other.incidents.len(), other.silences.len());
            assert_eq!(counted, (incidents, 1));
            net.incident("other", "agent_silent").await;
        }
    }
}
