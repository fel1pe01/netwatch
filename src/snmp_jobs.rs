//! Scheduler jobs that poll the configured SNMP targets, persist the results and feed the
//! normal check pipeline (hysteresis, events, incidents, SLO) with protocol `snmp`.

use crate::check_recorder::{CheckOutcome, CheckRecorder};
use crate::config::Config;
use crate::events::{CheckEvidence, EntityType, EventBus};
use crate::monitoring::metrics::{
    HEALTH_CHECK_FAILURES_TOTAL, HEALTH_CHECK_LATENCY_SECONDS, HEALTH_CHECK_TOTAL,
};
use crate::scheduler::{Job, Scheduler};
use crate::snmp::{Counter, RateCalculator, SnmpCollector, SnmpTarget};
use crate::snmp_store::{self, InterfaceSample};
use crate::ssrf::SsrfPolicy;
use crate::state_tracker::StateTrackerConfig;
use crate::storage::{CheckResultMessage, Storage};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex};

/// How often interface traffic history is written and for how long it is kept.
#[derive(Debug, Clone, Copy)]
pub struct HistoryConfig {
    /// Zero disables history
    pub interval: Duration,
    pub retention_days: u32,
}

const PRUNE_EVERY: chrono::Duration = chrono::Duration::hours(1);
const ENTITY_TYPE: EntityType = EntityType::Device;
const PROTOCOL: &str = "snmp";

/// Polls targets one at a time and keeps the cross-poll state (rates, reboots, hysteresis).
pub struct SnmpPoller {
    collector: Arc<SnmpCollector>,
    pool: SqlitePool,
    recorder: CheckRecorder,
    policy: Arc<SsrfPolicy>,
    rates: Mutex<RateCalculator>,
    last_uptime: Mutex<HashMap<String, u64>>,
    history: HistoryConfig,
    last_history: Mutex<HashMap<String, chrono::DateTime<Utc>>>,
    last_prune: Mutex<Option<chrono::DateTime<Utc>>>,
}

impl SnmpPoller {
    pub fn new(
        collector: Arc<SnmpCollector>,
        pool: SqlitePool,
        event_bus: Arc<EventBus>,
        check_result_tx: mpsc::Sender<CheckResultMessage>,
        policy: Arc<SsrfPolicy>,
        tracker_config: StateTrackerConfig,
        history: HistoryConfig,
    ) -> Self {
        Self {
            collector,
            pool,
            recorder: CheckRecorder::new(tracker_config, check_result_tx, event_bus),
            policy,
            rates: Mutex::new(RateCalculator::new()),
            last_uptime: Mutex::new(HashMap::new()),
            history,
            last_history: Mutex::new(HashMap::new()),
            last_prune: Mutex::new(None),
        }
    }

    /// Writes a history point (interfaces, and CPU/memory of the device) if `history.interval`
    /// elapsed since the last one for this target, and prunes old history about once an hour.
    async fn maybe_record_history(
        &self,
        target_id: &str,
        samples: &[InterfaceSample],
        host: &crate::snmp::HostResources,
        now: chrono::DateTime<Utc>,
    ) {
        if self.history.interval.is_zero() {
            return;
        }
        let interval = chrono::Duration::from_std(self.history.interval).unwrap_or(PRUNE_EVERY);
        {
            let mut last = self.last_history.lock().await;
            if last.get(target_id).is_some_and(|t| now - *t < interval) {
                return;
            }
            last.insert(target_id.to_string(), now);
        }
        if let Err(e) = snmp_store::record_history(&self.pool, target_id, samples, now).await {
            tracing::error!("Failed to store SNMP history for {}: {}", target_id, e);
        }
        if let Err(e) = snmp_store::record_device_history(&self.pool, target_id, host, now).await {
            tracing::error!(
                "Failed to store SNMP device history for {}: {}",
                target_id,
                e
            );
        }
        let mut last_prune = self.last_prune.lock().await;
        if last_prune.is_none_or(|t| now - t >= PRUNE_EVERY) {
            *last_prune = Some(now);
            let retention = self.history.retention_days;
            if let Err(e) = snmp_store::prune_history(&self.pool, retention, now).await {
                tracing::error!("Failed to prune SNMP history: {}", e);
            }
            if let Err(e) = snmp_store::prune_device_history(&self.pool, retention, now).await {
                tracing::error!("Failed to prune SNMP device history: {}", e);
            }
        }
    }

    /// Restores hysteresis state so a restart does not re-announce a known outage.
    pub async fn load_initial_state(&self, target_id: &str) -> Result<()> {
        self.recorder
            .restore(&self.pool, target_id, &ENTITY_TYPE)
            .await
    }

    /// One poll of one target: SSRF check, collection, persistence, check result and event. That
    /// the device does not answer is a result; an error is that the poll could not be stored.
    pub async fn poll_target(&self, target: &SnmpTarget) -> Result<()> {
        let started = Instant::now();
        let observed_at = Utc::now();
        let address = format!("{}:{}", target.address, target.port);

        let outcome = if !self.policy.is_ip_allowed(target.address)
            || !self.policy.is_port_allowed(target.port)
        {
            Err(anyhow!(
                "SSRF validation failed: {} is blocked by the SSRF policy",
                address
            ))
        } else {
            self.collector.poll(target).await
        };
        let latency_ms = started.elapsed().as_millis();

        let (error, stored) = match outcome {
            Ok(poll) => {
                let samples = self.compute_rates(target, &poll, observed_at).await;
                let stored = snmp_store::record_success(
                    &self.pool,
                    target,
                    &address,
                    &poll,
                    &samples,
                    observed_at,
                )
                .await;
                if stored.is_ok() {
                    self.maybe_record_history(&target.id, &samples, &poll.host, observed_at)
                        .await;
                }
                (None, stored)
            }
            Err(e) => {
                let message = e.to_string();
                let stored = snmp_store::record_failure(
                    &self.pool,
                    &target.id,
                    &address,
                    &message,
                    observed_at,
                )
                .await;
                (Some(message), stored)
            }
        };

        self.record_check(target, &address, latency_ms, error, observed_at)
            .await;
        stored.with_context(|| format!("storing the SNMP data of {}", target.id))
    }

    async fn compute_rates(
        &self,
        target: &SnmpTarget,
        poll: &crate::snmp::SnmpPoll,
        now: chrono::DateTime<Utc>,
    ) -> Vec<InterfaceSample> {
        let prefix = format!("{}:", target.id);
        let mut rates = self.rates.lock().await;
        let mut uptimes = self.last_uptime.lock().await;
        // A reboot resets the counters: drop old samples instead of reporting a bogus rate
        if let Some(previous) = uptimes.insert(target.id.clone(), poll.system.sys_up_time) {
            if poll.system.sys_up_time < previous {
                rates.clear_prefix(&prefix);
            }
        }
        poll.interfaces
            .iter()
            .map(|m| {
                let speed = m.speed_bps();
                let fastest = (speed > 0).then_some(speed as f64 / 8.0);
                let mut bps = |dir: &str, value: u64| {
                    let key = format!("{}{}:{}", prefix, m.if_index, dir);
                    let bits = m.counter_bits;
                    rates
                        .rate(key, Counter { value, bits }, now, fastest)
                        .map(|r| r * 8.0)
                };
                let in_bps = bps("in", m.if_in_octets);
                let out_bps = bps("out", m.if_out_octets);
                InterfaceSample {
                    metrics: m.clone(),
                    in_bps,
                    out_bps,
                }
            })
            .collect()
    }

    async fn record_check(
        &self,
        target: &SnmpTarget,
        address: &str,
        latency_ms: u128,
        error: Option<String>,
        observed_at: chrono::DateTime<Utc>,
    ) {
        let success = error.is_none();
        HEALTH_CHECK_TOTAL.with_label_values(&[PROTOCOL]).inc();
        if !success {
            HEALTH_CHECK_FAILURES_TOTAL
                .with_label_values(&[PROTOCOL])
                .inc();
        } else {
            HEALTH_CHECK_LATENCY_SECONDS
                .with_label_values(&[PROTOCOL])
                .observe(latency_ms as f64 / 1000.0);
        }

        let evidence = CheckEvidence {
            target: address.to_string(),
            protocol: PROTOCOL.to_string(),
            success,
            latency_ms: success.then_some(latency_ms),
            error: error.clone(),
        };
        self.recorder
            .record(
                &target.id,
                &ENTITY_TYPE,
                CheckOutcome::new(evidence, observed_at),
            )
            .await;
    }
}

/// How long after a trap-directed poll of a target another link trap is ignored.
pub const TRAP_POLL_DEBOUNCE: Duration = Duration::from_secs(10);

/// Polls a target as soon as it reports a link change (linkDown/linkUp trap) instead of waiting
/// for its next interval: `link_changes` carries target ids. A target is polled this way at
/// most once per [`TRAP_POLL_DEBOUNCE`], so a flapping port cannot turn traps into a poll storm.
pub fn spawn_trap_directed_polls(
    poller: Arc<SnmpPoller>,
    targets: Vec<SnmpTarget>,
    mut link_changes: mpsc::Receiver<String>,
    shutdown: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let targets: HashMap<String, Arc<SnmpTarget>> = targets
            .into_iter()
            .map(|t| (t.id.clone(), Arc::new(t)))
            .collect();
        let mut last_poll: HashMap<String, Instant> = HashMap::new();
        loop {
            let id = tokio::select! {
                _ = shutdown.cancelled() => break,
                id = link_changes.recv() => match id {
                    Some(id) => id,
                    None => break,
                },
            };
            let Some(target) = targets.get(&id).cloned() else {
                continue;
            };
            if last_poll
                .get(&id)
                .is_some_and(|t| t.elapsed() < TRAP_POLL_DEBOUNCE)
            {
                continue;
            }
            last_poll.insert(id, Instant::now());
            let poller = poller.clone();
            tokio::spawn(async move {
                if let Err(e) = poller.poll_target(&target).await {
                    tracing::warn!("Trap-directed SNMP poll of {} failed: {}", target.id, e);
                }
            });
        }
    })
}

/// Registers one scheduler job per configured target and returns the poller they share
/// (`None` when SNMP polling is off).
pub async fn register_snmp_jobs(
    scheduler: &mut Scheduler,
    storage: Arc<Storage>,
    event_bus: Arc<EventBus>,
    check_result_tx: mpsc::Sender<CheckResultMessage>,
    config: &Config,
    policy: Arc<SsrfPolicy>,
) -> Result<Option<Arc<SnmpPoller>>> {
    let ids: Vec<String> = config.snmp.targets.iter().map(|t| t.id.clone()).collect();
    snmp_store::prune_unknown_targets(&storage.pool, &ids).await?;
    if !config.snmp.enabled || config.snmp.targets.is_empty() || config.snmp.interval == 0 {
        return Ok(None);
    }

    let collector = Arc::new(
        SnmpCollector::new(config.scheduler.concurrency, 100)
            .with_max_interfaces(config.snmp.max_interfaces),
    );
    let poller = Arc::new(SnmpPoller::new(
        collector,
        storage.pool.clone(),
        event_bus,
        check_result_tx,
        policy.clone(),
        (&config.scheduler).into(),
        HistoryConfig {
            interval: Duration::from_secs(config.snmp.history_interval_seconds),
            retention_days: config.snmp.history_retention_days,
        },
    ));

    for target in &config.snmp.targets {
        if !policy.is_ip_allowed(target.address) || !policy.is_port_allowed(target.port) {
            tracing::warn!(
                "SNMP target {} ({}:{}) is blocked by the SSRF policy; add its network to ssrf.allowed_cidrs",
                target.id,
                target.address,
                target.port
            );
        }
        poller.load_initial_state(&target.id).await?;
        let poller = poller.clone();
        let target = Arc::new(target.clone());
        scheduler.add_job(Job {
            name: format!("snmp_poll_{}", target.id),
            interval: Duration::from_secs(config.snmp.interval),
            task: Arc::new({
                let target = target.clone();
                move || {
                    let poller = poller.clone();
                    let target = target.clone();
                    Box::pin(async move { poller.poll_target(&target).await })
                }
            }),
        });
    }
    Ok(Some(poller))
}
