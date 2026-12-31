//! Tells when the database takes nothing: the disk is full, its permissions have changed, another
//! program holds it. Nothing else would. Every job waits for it, and an incident is a row that
//! cannot be written either.

use crate::notifications::NotificationManager;
use crate::storage::{try_to_write, Storage, Trouble};
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{interval, timeout, Instant, MissedTickBehavior};

/// How long it can go without writing before anybody is told: what lasts less ends by itself, and
/// loses nothing.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// Looks at it until it is dropped, four times for each `patience`. The chat is told when it
/// stops and when it is back; meanwhile, [`Storage::trouble`] says why.
pub async fn watch(
    storage: Arc<Storage>,
    notifications: Arc<NotificationManager>,
    patience: Duration,
) {
    let every = patience / 4;
    let mut ticker = interval(every);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut failing: Option<(Instant, Trouble)> = None;
    loop {
        ticker.tick().await;
        let error = match timeout(every, try_to_write(&storage.pool)).await {
            Ok(Ok(())) => {
                failing = None;
                if let Some(trouble) = storage.set_trouble(None) {
                    tracing::info!("The database takes what is written again");
                    notifications.tell_storage(&trouble, Some(Utc::now()));
                }
                continue;
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "it does not answer".to_string(),
        };
        let (began, trouble) = failing.get_or_insert_with(|| {
            let since = Utc::now();
            (Instant::now(), Trouble::new(since))
        });
        trouble.error = error;
        if began.elapsed() < patience {
            continue;
        }
        if storage.set_trouble(Some(trouble.clone())).is_none() {
            let (since, error) = (trouble.since, &trouble.error);
            tracing::error!("Nothing can be stored since {since}: {error}");
            notifications.tell_storage(trouble, None);
        }
    }
}
