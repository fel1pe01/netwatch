//! Warns before a certificate expires (Objective 13). A `tls` check reads its date each time it
//! runs. With `expiry_warning_days`, an alert opens when it has less than the greatest of them left,
//! gets worse with each of the others, and ends once it has been renewed. The check goes on passing:
//! what makes it fail is `check_expiry_days`.

use crate::config::SyntheticCheck;
use crate::events::{
    EntityType, Event, EventBus, EventEvidence, EventType, Severity, ThresholdEvidence,
};
use crate::storage::alert_announced;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;
use std::sync::Arc;

/// Of the `dedup_key` of the alerts, before the id of the check.
pub(crate) const PREFIX: &str = "cert_expiry:";
/// What was told ends when nothing as bad has been seen in this time. A name may have several
/// servers, that are not all renewed at once, and each run of the check reaches one of them.
const SETTLES: Duration = Duration::minutes(15);

/// Looks at the certificate of a check.
pub struct ExpiryWatch {
    check_id: String,
    target: String,
    /// Days left and how serious it is, from the fewest
    steps: Vec<(i64, Severity)>,
    bus: Arc<EventBus>,
    told: Option<Severity>,
    /// Since when it is better than what was told
    better_since: Option<DateTime<Utc>>,
}

impl ExpiryWatch {
    /// `None` if the check has no warnings.
    pub async fn new(
        check: &SyntheticCheck,
        pool: &SqlitePool,
        bus: Arc<EventBus>,
    ) -> Result<Option<Self>> {
        // An incident that is open is only told again when it is more serious
        let severities: &[Severity] = match check.expiry_warning_days.len() {
            0 => return Ok(None),
            1 => &[Severity::Warning],
            _ => &[Severity::Critical, Severity::Warning, Severity::Info],
        };
        let mut days = check.expiry_warning_days.clone();
        days.sort_unstable();
        let days = days.into_iter().map(i64::from);
        let announced = alert_announced(pool, &key(&check.id)).await?;
        Ok(Some(Self {
            check_id: check.id.clone(),
            target: check.target.clone(),
            steps: days.zip(severities.iter().cloned()).collect(),
            bus,
            // The least that it can be: of what is told again, the incident takes what is worse
            told: announced.then_some(Severity::Info),
            better_since: None,
        }))
    }

    /// Tells what there is to tell about the date that the check has just read.
    pub async fn look(&mut self, valid_until: DateTime<Utc>, now: DateTime<Utc>) -> Result<()> {
        let left = valid_until - now;
        let mut steps = self.steps.iter();
        let step = steps.find(|(days, _)| left < Duration::days(*days));
        let step = step.cloned();
        let severity = step.as_ref().map(|(_, severity)| severity.clone());
        if severity < self.told {
            if now - *self.better_since.get_or_insert(now) < SETTLES {
                return Ok(());
            }
            let renewed = self.event(EventType::ThresholdRecovered, Severity::Info, valid_until);
            self.bus.emit(renewed).await?;
            self.told = None;
        }
        self.better_since = None;
        if let Some((days, severity)) = step.filter(|_| severity > self.told) {
            let kind = EventType::ThresholdBreached;
            let mut expires = self.event(kind, severity.clone(), valid_until);
            expires.evidence.threshold = Some(ThresholdEvidence {
                metric: "days until the certificate expires".to_string(),
                value: left.num_days() as f64,
                threshold: days as f64,
                operator: "<".to_string(),
            });
            self.bus.emit(expires).await?;
            self.told = Some(severity);
        }
        Ok(())
    }

    fn event(&self, kind: EventType, severity: Severity, valid_until: DateTime<Utc>) -> Event {
        let id = &self.check_id;
        let title = format!(
            "Certificate expires on {}: {id}",
            valid_until.format("%Y-%m-%d")
        );
        let message = format!(
            "The certificate of {} is valid until {}",
            self.target,
            valid_until.format("%Y-%m-%d %H:%M UTC")
        );
        let mut event = Event::new(
            kind,
            id.clone(),
            EntityType::Service,
            severity,
            "monitoring".to_string(),
            EventEvidence::default(),
        )
        .with_metadata("title".to_string(), title.into())
        .with_metadata("message".to_string(), message.into());
        event.dedup_key = key(id);
        event
    }
}

fn key(check_id: &str) -> String {
    format!("{PREFIX}{check_id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incidents::{Incident, IncidentEngine, IncidentSeverity, IncidentStore};
    use crate::storage::Storage;

    struct Shop {
        pool: SqlitePool,
        bus: Arc<EventBus>,
        engine: IncidentEngine,
        store: Arc<IncidentStore>,
        now: DateTime<Utc>,
        _dir: tempfile::TempDir,
    }

    impl Shop {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("t.sqlite");
            let pool = Storage::connect(path.to_str().unwrap()).await.unwrap().pool;
            let bus = Arc::new(EventBus::new());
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

        /// The one of the check when the server starts.
        async fn watch(&self, days: &[u32]) -> ExpiryWatch {
            let check = SyntheticCheck {
                id: "shop".to_string(),
                target: "shop.example".to_string(),
                expiry_warning_days: days.to_vec(),
                ..Default::default()
            };
            let watch = ExpiryWatch::new(&check, &self.pool, self.bus.clone());
            watch.await.unwrap().unwrap()
        }

        /// What is told when the certificate that the check reads has these days left.
        async fn read(&mut self, watch: &mut ExpiryWatch, days_left: i64) -> Vec<Severity> {
            let mut told = self.bus.subscribe();
            let valid_until = self.now + Duration::days(days_left) + Duration::hours(1);
            watch.look(valid_until, self.now).await.unwrap();
            let mut severities = Vec::new();
            while let Ok(event) = told.try_recv() {
                severities.push(event.severity.clone());
                self.engine.process_event(event).await.unwrap();
            }
            severities
        }

        async fn active(&self) -> Vec<Incident> {
            self.store.list_active().await.unwrap()
        }
    }

    use Severity::{Critical, Info, Warning};

    #[tokio::test]
    async fn each_step_is_more_serious_until_it_is_renewed() {
        let mut shop = Shop::new().await;
        let mut watch = shop.watch(&[7, 30, 14]).await;
        assert_eq!(shop.read(&mut watch, 30).await, []);
        assert_eq!(shop.read(&mut watch, 29).await, [Info]);
        assert_eq!(shop.read(&mut watch, 14).await, []);
        assert_eq!(shop.read(&mut watch, 13).await, [Warning]);
        assert_eq!(shop.read(&mut watch, 6).await, [Critical]);
        assert_eq!(shop.read(&mut watch, 0).await, []);

        // It is the same incident, and it says until when
        let active = shop.active().await;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].severity, IncidentSeverity::Critical);
        let until = shop.now + Duration::days(6) + Duration::hours(1);
        let title = until.format("Certificate expires on %Y-%m-%d: shop");
        assert_eq!(active[0].title, title.to_string());
        let about =
            until.format("The certificate of shop.example is valid until %Y-%m-%d %H:%M UTC");
        assert_eq!(active[0].description, Some(about.to_string()));

        // One of its servers has another one, and the next run of the check may reach the others
        for (minutes, days_left) in [(0, 89), (14, 89), (1, 0), (1, 89), (14, 89)] {
            shop.now += Duration::minutes(minutes);
            assert_eq!(shop.read(&mut watch, days_left).await, [], "{minutes}");
        }
        shop.now += Duration::minutes(1);
        assert_eq!(shop.read(&mut watch, 89).await, [Info]);
        assert!(shop.active().await.is_empty());
        assert_eq!(shop.read(&mut watch, 89).await, []);

        // And the next one
        assert_eq!(shop.read(&mut watch, 13).await, [Warning]);
        assert_eq!(shop.active().await.len(), 1);
    }

    #[tokio::test]
    async fn one_that_expires_later_is_told_in_the_place_of_the_first() {
        let mut shop = Shop::new().await;
        let mut watch = shop.watch(&[30, 7]).await;
        assert_eq!(shop.read(&mut watch, 6).await, [Critical]);
        assert_eq!(shop.read(&mut watch, 20).await, []);
        shop.now += SETTLES;
        assert_eq!(shop.read(&mut watch, 20).await, [Info, Warning]);
        let active = shop.active().await;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].severity, IncidentSeverity::Warning);
    }

    #[tokio::test]
    async fn a_restart_neither_tells_it_twice_nor_leaves_it_open() {
        let mut shop = Shop::new().await;
        let mut watch = shop.watch(&[30]).await;
        assert_eq!(shop.read(&mut watch, 5).await, [Warning]);
        let before = shop.active().await;

        // The incident knows that it is not worse
        let mut watch = shop.watch(&[30]).await;
        shop.read(&mut watch, 4).await;
        let after = shop.active().await;
        assert_eq!(after.len(), 1);
        assert_eq!(
            (&after[0].id, &after[0].title),
            (&before[0].id, &before[0].title)
        );

        // It has been renewed while the server was stopped
        let mut watch = shop.watch(&[30]).await;
        shop.read(&mut watch, 89).await;
        shop.now += SETTLES;
        shop.read(&mut watch, 89).await;
        assert!(shop.active().await.is_empty());
        let mut watch = shop.watch(&[30]).await;
        assert_eq!(shop.read(&mut watch, 89).await, []);
    }
}
