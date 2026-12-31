use crate::events::{
    CollectorErrorEvidence, EntityType, Event, EventBus, EventEvidence, EventType, Severity,
};
use crate::monitoring::metrics::{
    NETWATCH_SCHEDULER_ERRORS_TOTAL, NETWATCH_SCHEDULER_JOBS_TOTAL,
    NETWATCH_SCHEDULER_SKIPPED_TOTAL,
};
use anyhow::{anyhow, Result};
use futures::future::BoxFuture;
use futures::FutureExt;
use std::collections::HashSet;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::{task, time};

#[derive(Clone)]
pub struct Job {
    pub name: String,
    pub interval: Duration,
    pub task: Arc<dyn Fn() -> BoxFuture<'static, Result<()>> + Send + Sync>,
}

pub struct Scheduler {
    jobs: Vec<Job>,
    max_workers: usize,
    shutdown: Arc<tokio::sync::Notify>,
    failures: Option<Arc<FailureEvents>>,
}

/// What is known about the runs of a job.
#[derive(Default)]
struct JobState {
    /// One run is queued or executing.
    busy: AtomicBool,
    /// Failed runs since the last one that ended well.
    failures: AtomicU32,
    /// The log says that it does not keep up with its interval.
    told: AtomicBool,
}

/// Clears a job's "busy" flag when its run ends.
struct BusyGuard(Arc<JobState>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

/// Dedup key of the events about a job, which is also that of its incident.
pub const JOB_FAILING: &str = "collector_error:";

/// Announces the jobs that stop working, and when they work again: a network whose checks are
/// not running looks healthy.
struct FailureEvents {
    event_bus: Arc<EventBus>,
    /// Failed runs in a row that make a failing job.
    threshold: u32,
    /// Jobs already announced as failing before the start.
    announced: HashSet<String>,
}

impl FailureEvents {
    async fn record(&self, job: &str, state: &JobState, result: &Result<()>) {
        let Err(e) = result else {
            if state.failures.swap(0, Ordering::Relaxed) >= self.threshold {
                self.recovered(job, "works again").await;
            }
            return;
        };
        let failures = state.failures.load(Ordering::Relaxed).saturating_add(1);
        state.failures.store(failures, Ordering::Relaxed);
        if failures == self.threshold {
            let evidence = EventEvidence {
                collector_error: Some(CollectorErrorEvidence {
                    collector_name: job.to_string(),
                    error: format!("{e:#}"),
                    target: None,
                }),
                ..Default::default()
            };
            let message = format!("{job} failed {failures} times in a row: {e:#}");
            self.emit(
                EventType::CollectorError,
                job,
                Severity::Warning,
                evidence,
                message,
            )
            .await;
        }
    }

    async fn recovered(&self, job: &str, how: &str) {
        self.emit(
            EventType::CollectorRecovered,
            job,
            Severity::Info,
            EventEvidence::default(),
            format!("{job} {how}"),
        )
        .await;
    }

    async fn emit(
        &self,
        event_type: EventType,
        job: &str,
        severity: Severity,
        evidence: EventEvidence,
        message: String,
    ) {
        let mut event = Event::new(
            event_type,
            job.to_string(),
            EntityType::Collector,
            severity,
            "scheduler".to_string(),
            evidence,
        )
        .with_metadata("message".to_string(), serde_json::json!(message));
        event.dedup_key = format!("{JOB_FAILING}{job}");
        if let Err(e) = self.event_bus.emit(event).await {
            tracing::warn!("The state of job '{job}' was not published: {e}");
        }
    }
}

/// The result of a job made of independent parts: the error has those of all that failed.
pub fn all_of(parts: impl IntoIterator<Item = Result<()>>) -> Result<()> {
    let errors: Vec<String> = parts
        .into_iter()
        .filter_map(Result::err)
        .map(|e| format!("{e:#}"))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(anyhow!(errors.join("; ")))
    }
}

/// Runs a job once. A panic is a failure like any other.
async fn run_once(job: &Job) -> Result<()> {
    AssertUnwindSafe(async { (job.task)().await })
        .catch_unwind()
        .await
        .unwrap_or_else(|panic| {
            let text = panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned());
            Err(anyhow!("panicked: {}", text.unwrap_or_default()))
        })
}

impl Scheduler {
    pub fn new(max_workers: usize) -> Self {
        Self {
            jobs: Vec::new(),
            max_workers,
            shutdown: Arc::new(tokio::sync::Notify::new()),
            failures: None,
        }
    }

    /// Emits `CollectorError` when a job fails `threshold` times in a row and
    /// `CollectorRecovered` when it works again. `announced`: the jobs that were already
    /// known to be failing when the process stopped.
    pub fn with_failure_events(
        mut self,
        event_bus: Arc<EventBus>,
        threshold: u32,
        announced: HashSet<String>,
    ) -> Self {
        self.failures = Some(Arc::new(FailureEvents {
            event_bus,
            threshold: threshold.max(1),
            announced,
        }));
        self
    }

    pub fn add_job(&mut self, job: Job) {
        self.jobs.push(job);
    }

    /// Names of the registered jobs, in registration order.
    pub fn job_names(&self) -> Vec<&str> {
        self.jobs.iter().map(|job| job.name.as_str()).collect()
    }

    /// Runs every job at its interval with at most `max_workers` runs at a time.
    ///
    /// A job never overlaps with itself: while one run is queued or executing, its
    /// next ticks are skipped (`netwatch_scheduler_skipped_total`). Without this a
    /// slow job, or every job while the database is unavailable and producers wait
    /// on the writer, piled up runs in memory and replayed them in a burst.
    pub async fn run(&self) -> Result<()> {
        if let Some(failures) = &self.failures {
            let scheduled: HashSet<&String> = self.jobs.iter().map(|job| &job.name).collect();
            for job in failures.announced.iter().filter(|j| !scheduled.contains(j)) {
                failures.recovered(job, "is no longer scheduled").await;
            }
        }

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Job, Arc<JobState>)>();
        for job in &self.jobs {
            // From zero, or the first round that it skips would not be an increase
            NETWATCH_SCHEDULER_SKIPPED_TOTAL.with_label_values(&[&job.name]);
            let tx = tx.clone();
            let job = job.clone();
            let shutdown = self.shutdown.clone();
            let state = Arc::new(JobState::default());
            if let Some(failures) = &self.failures {
                if failures.announced.contains(&job.name) {
                    state.failures.store(failures.threshold, Ordering::Relaxed);
                }
            }
            task::spawn(async move {
                let mut ticker = time::interval(job.interval);
                ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            if state.busy.swap(true, Ordering::AcqRel) {
                                NETWATCH_SCHEDULER_SKIPPED_TOTAL
                                    .with_label_values(&[&job.name])
                                    .inc();
                                if !state.told.swap(true, Ordering::Relaxed) {
                                    tracing::warn!(
                                        "Job '{}' was still running, or waiting for its turn, {:?} \
                                         after it began: it skips rounds",
                                        job.name,
                                        job.interval
                                    );
                                }
                                continue;
                            }
                            if tx.send((job.clone(), state.clone())).is_err() {
                                break;
                            }
                        }
                        _ = shutdown.notified() => {
                            break;
                        }
                    }
                }
            });
        }
        drop(tx);

        // worker pool
        let pool = Arc::new(tokio::sync::Semaphore::new(self.max_workers.max(1)));
        while let Some((job, state)) = rx.recv().await {
            let guard = BusyGuard(state.clone());
            let Ok(permit) = pool.clone().acquire_owned().await else {
                break; // the semaphore is never closed; stop if it ever is
            };
            let failures = self.failures.clone();
            task::spawn(async move {
                let _guard = guard;
                // Increment jobs started counter
                NETWATCH_SCHEDULER_JOBS_TOTAL
                    .with_label_values(&[&job.name])
                    .inc();

                let result = run_once(&job).await;
                drop(permit);
                if let Err(e) = &result {
                    // Increment errors counter
                    NETWATCH_SCHEDULER_ERRORS_TOTAL
                        .with_label_values(&[&job.name])
                        .inc();
                    tracing::error!("Scheduler job '{}' failed: {:#}", job.name, e);
                }
                if let Some(failures) = failures {
                    failures.record(&job.name, &state, &result).await;
                }
            });
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.shutdown.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    // With a clock of their own, which goes on when there is nothing else to do: these tests say the
    // same in a computer that is busy
    #[tokio::test(start_paused = true)]
    async fn a_slow_job_never_overlaps_with_itself() {
        let running = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let runs = Arc::new(AtomicUsize::new(0));
        let mut scheduler = Scheduler::new(8);
        let (r, m, n) = (running.clone(), max_seen.clone(), runs.clone());
        scheduler.add_job(Job {
            name: "slow".to_string(),
            interval: Duration::from_millis(10),
            task: Arc::new(move || {
                let (r, m, n) = (r.clone(), m.clone(), n.clone());
                Box::pin(async move {
                    let now = r.fetch_add(1, Ordering::SeqCst) + 1;
                    m.fetch_max(now, Ordering::SeqCst);
                    n.fetch_add(1, Ordering::SeqCst);
                    time::sleep(Duration::from_millis(100)).await;
                    r.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                })
            }),
        });
        scheduler.add_job(Job {
            name: "keeps-up".to_string(),
            interval: Duration::from_millis(100),
            task: Arc::new(|| Box::pin(async { Ok(()) })),
        });
        let handle = tokio::spawn(async move { scheduler.run().await });
        time::sleep(Duration::from_millis(450)).await;
        handle.abort();
        let families = prometheus::gather();
        let skipped = |job: &str| {
            let name = "netwatch_scheduler_skipped_total";
            let family = families.iter().find(|f| f.name() == name).unwrap();
            let of_job = family.metric.iter().find(|m| m.label[0].value() == job);
            of_job.map(|m| m.get_counter().value())
        };
        assert!(skipped("slow").is_some_and(|rounds| rounds > 20.0));
        // There from the start: the first one that it skips will be an increase
        assert_eq!(skipped("keeps-up"), Some(0.0));
        assert_eq!(max_seen.load(Ordering::SeqCst), 1, "runs overlapped");
        // ~45 ticks in 450 ms but each run takes 100 ms: about 4-5 runs, not 45.
        let total = runs.load(Ordering::SeqCst);
        assert!(
            (2..=6).contains(&total),
            "unexpected number of runs: {total}"
        );
    }

    /// Runs a job every 10 ms whose n-th run fails if `fails(n)`; returns the events.
    async fn events_of(
        fails: fn(usize) -> bool,
        announced: &[&str],
        time_ms: u64,
    ) -> Vec<(EventType, String)> {
        let bus = Arc::new(EventBus::new());
        let mut events = bus.subscribe();
        let runs = Arc::new(AtomicUsize::new(0));
        let mut scheduler = Scheduler::new(2).with_failure_events(
            bus,
            3,
            announced.iter().map(|job| job.to_string()).collect(),
        );
        scheduler.add_job(Job {
            name: "polls".to_string(),
            interval: Duration::from_millis(10),
            task: Arc::new(move || {
                let run = runs.fetch_add(1, Ordering::SeqCst);
                if fails(run) && run % 2 == 1 {
                    panic!("run {run}");
                }
                Box::pin(async move {
                    if fails(run) {
                        Err(anyhow!("no answer").context(format!("run {run}")))
                    } else {
                        Ok(())
                    }
                })
            }),
        });
        let handle = tokio::spawn(async move { scheduler.run().await });
        time::sleep(Duration::from_millis(time_ms)).await;
        handle.abort();
        let mut seen = Vec::new();
        while let Ok(event) = events.try_recv() {
            assert_eq!(
                event.dedup_key,
                format!("collector_error:{}", event.entity_id)
            );
            assert_eq!(event.entity_type, EntityType::Collector);
            let message = event.metadata["message"].as_str().unwrap().to_string();
            seen.push((event.event_type, message));
        }
        seen
    }

    #[tokio::test(start_paused = true)]
    async fn a_job_that_fails_again_and_again_is_announced_once_and_so_is_its_recovery() {
        let error = |text: &str| (EventType::CollectorError, text.to_string());
        let recovered = (
            EventType::CollectorRecovered,
            "polls works again".to_string(),
        );
        // Two failures in a row happen; the third one is a job that does not work. The runs
        // that fail alternate an error (even) and a panic (odd).
        assert_eq!(events_of(|run| run % 3 != 2, &[], 300).await, vec![]);
        assert_eq!(
            events_of(|run| (4..14).contains(&run), &[], 400).await,
            vec![
                error("polls failed 3 times in a row: run 6: no answer"),
                recovered.clone()
            ]
        );
        // Announced before a restart, and not in the configuration any more
        assert_eq!(
            events_of(|run| run < 5, &["gone"], 300).await,
            vec![
                (
                    EventType::CollectorRecovered,
                    "gone is no longer scheduled".to_string()
                ),
                error("polls failed 3 times in a row: run 2: no answer"),
                recovered.clone()
            ]
        );
        // Announced before a restart: only the recovery is news
        assert_eq!(
            events_of(|run| run < 5, &["polls"], 300).await,
            vec![recovered]
        );
        assert_eq!(events_of(|_| true, &["polls"], 200).await, vec![]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_panicking_run_does_not_block_the_job() {
        let runs = Arc::new(AtomicUsize::new(0));
        let mut scheduler = Scheduler::new(2);
        let n = runs.clone();
        scheduler.add_job(Job {
            name: "panics".to_string(),
            interval: Duration::from_millis(20),
            task: Arc::new(move || {
                let n = n.clone();
                Box::pin(async move {
                    if n.fetch_add(1, Ordering::SeqCst) < usize::MAX {
                        panic!("job bug");
                    }
                    Ok(())
                })
            }),
        });
        let handle = tokio::spawn(async move { scheduler.run().await });
        time::sleep(Duration::from_millis(200)).await;
        handle.abort();
        assert!(
            runs.load(Ordering::SeqCst) >= 3,
            "the job stopped after a panic"
        );
    }
}
