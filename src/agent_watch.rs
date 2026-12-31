//! On a central, warns when an agent stops giving signs of life (Objective 9): nothing else says
//! that a whole site is no longer watched. The `agent_watch` job opens an incident for each one,
//! which ends when the agent is back.

use crate::events::{
    EntityType, Event, EventBus, EventEvidence, EventType, Severity, ThresholdEvidence,
};
use crate::multisite::{list_agents, AgentView};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;
use std::collections::HashMap;

/// Of the `dedup_key` of the alerts.
const PREFIX: &str = "agent_silent:";

/// What the incidents know of an agent.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Known {
    /// Its alert is not over
    active: bool,
    /// The last time that it was told
    told_at: Option<DateTime<Utc>>,
}

pub struct AgentWatch {
    /// Of `collector.stale_after_seconds`. `None` if nobody listens to the agents any more
    stale_after: Option<Duration>,
    started_at: DateTime<Utc>,
}

impl AgentWatch {
    pub fn new(stale_after: Option<Duration>, now: DateTime<Utc>) -> Self {
        Self {
            stale_after,
            started_at: now,
        }
    }

    /// Announces the agents that say nothing and those that are back.
    pub async fn run(&self, pool: &SqlitePool, bus: &EventBus, now: DateTime<Utc>) -> Result<()> {
        let mut known = known(pool).await?;
        let mut events = Vec::new();
        if let Some(stale_after) = self.stale_after {
            // The one that was not there to listen may have been this one
            let just_started = now - self.started_at <= stale_after;
            for agent in list_agents(pool, now, stale_after).await? {
                let known = known.remove(&agent.agent_id).unwrap_or_default();
                let seen = agent.last_seen_at.parse()?;
                match agent.status == "online" {
                    true if known.active => events.push(back(&agent.agent_id, "it is back")),
                    // What somebody closed by hand is not told again until it has come back
                    false if !just_started && known.told_at.is_none_or(|at| at < seen) => {
                        events.push(silent(&agent, seen, stale_after, now));
                    }
                    _ => {}
                }
            }
        }
        let gone = known.iter().filter(|(_, known)| known.active);
        events.extend(gone.map(|(id, _)| back(id, "nobody listens to it any more")));
        for event in events {
            bus.emit(event).await?;
        }
        Ok(())
    }
}

fn silent(
    agent: &AgentView,
    seen: DateTime<Utc>,
    stale_after: Duration,
    now: DateTime<Utc>,
) -> Event {
    let minutes = |duration: Duration| duration.num_seconds() as f64 / 60.0;
    let evidence = ThresholdEvidence {
        metric: "minutes without a sign of life".to_string(),
        value: minutes(now - seen),
        threshold: minutes(stale_after),
        operator: ">".to_string(),
    };
    let message = format!(
        "The agent {} of the site {} has given no sign of life since {}: nobody watches what it \
         watched (it also says nothing when its database takes nothing), or it cannot reach this \
         central",
        agent.agent_id,
        agent.site_id,
        seen.format("%Y-%m-%d %H:%M UTC")
    );
    event(
        EventType::ThresholdBreached,
        &agent.agent_id,
        Severity::Warning,
        message,
        Some(evidence),
    )
    .with_metadata(
        "title".to_string(),
        format!("Agent silent: {}", agent.agent_id).into(),
    )
}

fn back(agent_id: &str, why: &str) -> Event {
    event(
        EventType::ThresholdRecovered,
        agent_id,
        Severity::Info,
        format!("{agent_id}: {why}"),
        None,
    )
}

fn event(
    event_type: EventType,
    agent_id: &str,
    severity: Severity,
    message: String,
    threshold: Option<ThresholdEvidence>,
) -> Event {
    let evidence = EventEvidence {
        threshold,
        ..Default::default()
    };
    let mut event = Event::new(
        event_type,
        agent_id.to_string(),
        EntityType::System,
        severity,
        "collector".to_string(),
        evidence,
    )
    .with_metadata("message".to_string(), message.into());
    event.dedup_key = format!("{PREFIX}{agent_id}");
    event
}

/// By agent, also after a restart. An alert that a silence holds back has been told.
async fn known(pool: &SqlitePool) -> Result<HashMap<String, Known>> {
    // As a range, which the index can use: nothing comes after the last character of Unicode
    let rows: Vec<(String, bool, String)> = sqlx::query_as(
        "SELECT dedup_key, MAX(state IN ('open', 'acknowledged')), MAX(created_at) \
         FROM incidents WHERE dedup_key >= ?1 AND dedup_key < ?1 || char(1114111) \
         GROUP BY dedup_key \
         UNION ALL \
         SELECT dedup_key, 1, deferred_at FROM deferred_alerts WHERE instr(dedup_key, ?1) = 1",
    )
    .bind(PREFIX)
    .fetch_all(pool)
    .await?;
    let mut agents: HashMap<String, Known> = HashMap::new();
    for (key, active, told_at) in rows {
        let agent = key.strip_prefix(PREFIX).unwrap_or(&key);
        let known = agents.entry(agent.to_string()).or_default();
        known.active |= active;
        known.told_at = known.told_at.max(Some(told_at.parse()?));
    }
    Ok(agents)
}

/// Whether an alert is not over: turned off, the job still has to end it.
pub async fn pending(pool: &SqlitePool) -> Result<bool> {
    Ok(known(pool).await?.values().any(|known| known.active))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incidents::{IncidentEngine, IncidentState, IncidentStore};
    use crate::silences::{NewSilence, SilenceStore};
    use crate::storage::Storage;
    use std::sync::Arc;

    const STALE: i64 = 180;

    struct Central {
        pool: SqlitePool,
        bus: EventBus,
        engine: IncidentEngine,
        store: Arc<IncidentStore>,
        now: DateTime<Utc>,
        _dir: tempfile::TempDir,
    }

    impl Central {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("t.sqlite");
            let pool = Storage::connect(path.to_str().unwrap()).await.unwrap().pool;
            let bus = EventBus::new();
            let store = Arc::new(IncidentStore::new(pool.clone()));
            Self {
                engine: IncidentEngine::new(store.clone(), bus.subscribe(), 0),
                now: Utc::now(),
                pool,
                bus,
                store,
                _dir: dir,
            }
        }

        async fn seen(&self, agent: &str, seconds_ago: i64) {
            let at = (self.now - Duration::seconds(seconds_ago)).to_rfc3339();
            sqlx::query(
                "INSERT INTO agents (agent_id, site_id, first_seen_at, registered_at, last_seen_at) \
                 VALUES (?1, 'madrid', ?2, ?2, ?2) \
                 ON CONFLICT (agent_id) DO UPDATE SET last_seen_at = ?2",
            )
            .bind(agent)
            .bind(at)
            .execute(&self.pool)
            .await
            .unwrap();
        }

        /// A look of a job that started an hour ago: what it announces, in the incidents.
        async fn look(&mut self) -> Vec<EventType> {
            let started = self.now - Duration::hours(1);
            let watch = AgentWatch::new(Some(Duration::seconds(STALE)), started);
            self.look_with(watch).await
        }

        async fn look_with(&mut self, watch: AgentWatch) -> Vec<EventType> {
            let mut told = self.bus.subscribe();
            watch.run(&self.pool, &self.bus, self.now).await.unwrap();
            let mut events = Vec::new();
            while let Ok(event) = told.try_recv() {
                events.push(event.event_type.clone());
                self.engine.process_event(event).await.unwrap();
            }
            events
        }

        async fn incidents(&self) -> Vec<(String, IncidentState)> {
            let all = self.store.list_all(10, 0).await.unwrap();
            all.into_iter().map(|i| (i.title, i.state)).collect()
        }
    }

    #[tokio::test]
    async fn an_agent_that_stops_talking_has_an_incident_until_it_is_back() {
        let mut central = Central::new().await;
        central.seen("ag-1", STALE + 60).await;
        central.seen("ag-2", 10).await;

        assert_eq!(central.look().await, [EventType::ThresholdBreached]);
        let silent = "Agent silent: ag-1".to_string();
        let open = [(silent.clone(), IncidentState::Open)];
        assert_eq!(central.incidents().await, open);
        // Once is enough
        assert_eq!(central.look().await, []);

        central.seen("ag-1", 0).await;
        assert_eq!(central.look().await, [EventType::ThresholdRecovered]);
        let over = [(silent, IncidentState::Resolved)];
        assert_eq!(central.incidents().await, over);
        assert_eq!(central.look().await, []);
    }

    #[tokio::test]
    async fn what_somebody_closed_is_not_told_again_until_it_happens_again() {
        let mut central = Central::new().await;
        central.seen("ag-1", STALE + 60).await;
        central.look().await;
        let incident = central.store.list_active().await.unwrap().remove(0);
        let store = &central.store;
        let (to, by) = (IncidentState::Resolved, "ana".to_string());
        let resolved = crate::incidents::transition(store, None, &incident.id, to, by, None);
        resolved.await.unwrap();
        assert_eq!(central.look().await, []);

        // It came back, and it has gone again
        central.now += Duration::hours(2);
        central.seen("ag-1", STALE + 1).await;
        assert_eq!(central.look().await, [EventType::ThresholdBreached]);
        assert_eq!(central.incidents().await.len(), 2);
    }

    /// The incident that somebody closed is what says that the agent has been told.
    #[tokio::test]
    async fn an_agent_that_is_never_back_is_not_told_again_when_its_incident_is_old() {
        let mut central = Central::new().await;
        central.seen("ag-1", STALE + 60).await;
        central.look().await;
        let incident = central.store.list_active().await.unwrap().remove(0);
        let store = &central.store;
        let (to, by) = (IncidentState::Resolved, "ana".to_string());
        let resolved = crate::incidents::transition(store, None, &incident.id, to, by, None);
        resolved.await.unwrap();

        let prune = |central: &Central| {
            let (pool, now) = (central.pool.clone(), central.now);
            async move { crate::incidents::prune(&pool, now, 90).await.unwrap() }
        };
        central.now += Duration::days(200);
        assert_eq!(prune(&central).await, 0);
        assert_eq!(central.look().await, []);

        central.seen("ag-1", 0).await;
        assert_eq!(prune(&central).await, 1);
        assert_eq!(central.look().await, []);
    }

    #[tokio::test]
    async fn a_silenced_agent_that_comes_back_leaves_nothing_for_later() {
        let mut central = Central::new().await;
        central.seen("ag-1", STALE + 60).await;
        let silences = SilenceStore::new(central.pool.clone());
        let silence = NewSilence {
            entity_id: Some("ag-1".to_string()),
            entity_type: None,
            subnet: None,
            tag: None,
            reason: "moving".to_string(),
            created_by: "ana".to_string(),
            starts_at: None,
            expires_at: central.now + Duration::hours(1),
            recurrence: None,
        };
        silences.create(silence).await.unwrap();
        assert_eq!(central.look().await, [EventType::ThresholdBreached]);
        assert_eq!(silences.deferred().await.unwrap().len(), 1);
        // It has been announced, although nobody has been told
        assert_eq!(central.look().await, []);

        central.seen("ag-1", 0).await;
        assert_eq!(central.look().await, [EventType::ThresholdRecovered]);
        assert!(silences.deferred().await.unwrap().is_empty());
        assert_eq!(central.incidents().await, []);
        assert_eq!(central.look().await, []);
    }

    #[tokio::test]
    async fn a_central_that_has_just_started_waits_for_its_agents() {
        let mut central = Central::new().await;
        central.seen("ag-1", 86_400).await;
        let watch = |central: &Central, ago| {
            let started = central.now - Duration::seconds(ago);
            AgentWatch::new(Some(Duration::seconds(STALE)), started)
        };
        let just = watch(&central, STALE);
        assert_eq!(central.look_with(just).await, []);
        let later = watch(&central, STALE + 1);
        assert_eq!(
            central.look_with(later).await,
            [EventType::ThresholdBreached]
        );
    }

    #[tokio::test]
    async fn a_central_that_is_not_one_any_more_ends_what_it_announced() {
        let mut central = Central::new().await;
        assert!(!pending(&central.pool).await.unwrap());
        central.seen("ag-1", STALE + 60).await;
        central.look().await;
        assert!(pending(&central.pool).await.unwrap());

        let off = AgentWatch::new(None, central.now);
        assert_eq!(
            central.look_with(off).await,
            [EventType::ThresholdRecovered]
        );
        assert!(!pending(&central.pool).await.unwrap());
        assert_eq!(central.incidents().await[0].1, IncidentState::Resolved);
    }
}
