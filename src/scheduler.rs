use crate::events::{
    CollectorErrorEvidence, EntityType, Event, EventBus, EventEvidence, EventType, Severity,
};
use crate::monitoring::metrics::{
    NETWATCH_SCHEDULER_ERRORS_TOTAL, NETWATCH_SCHEDULER_JOBS_TOTAL,
    NETWATCH_SCHEDULER_SKIPPED_TOTAL,
};
use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use futures::FutureExt;
use std::collections::{HashMap, HashSet};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, OwnedSemaphorePermit};
use tokio::{task, time};

#[derive(Clone)]
pub struct Job {
    pub name: String,
    pub interval: Duration,
    pub task: Arc<dyn Fn() -> BoxFuture<'static, Result<()>> + Send + Sync>,
}

/// The checks begin one after another during this time, or during their interval if it is shorter,
/// and stay as far apart. All at once, at the start and whenever their intervals met again, they
/// competed for the processor and for the disk, and the latencies that they measured were more of
/// this computer than of the network.
const SPREAD: Duration = Duration::from_secs(10);
/// The first one begins this long after the other jobs, which are not spread.
const PAUSE: Duration = Duration::from_millis(500);

pub struct Scheduler {
    jobs: Vec<(Job, Arc<JobState>)>,
    max_workers: usize,
    shutdown: Arc<tokio::sync::Notify>,
    failures: Option<Arc<FailureEvents>>,
}

/// What is known about the runs of a job.
#[derive(Default)]
struct JobState {
    /// It measures: it begins apart from the others ([`SPREAD`]).
    check: bool,
    runs: watch::Sender<Runs>,
    /// Failed runs since the last one that ended well.
    failures: AtomicU32,
    /// The log says that it does not keep up with its interval.
    told: AtomicBool,
}

/// How far the runs of a job have got: one begins when the one before has ended.
#[derive(Debug, Default)]
struct Runs {
    /// The turn of one has come, and it waits for a worker.
    queued: bool,
    begun: u64,
    ended: u64,
    /// Somebody waits for the end of this one, which had not begun when it was asked for.
    wanted: u64,
    /// The last one that began did it because somebody asked.
    on_request: bool,
    /// And did it then.
    began_at: DateTime<Utc>,
    last: Option<Ended>,
}

/// A run of a job that has ended.
#[derive(Debug, Clone, Copy)]
pub struct Ended {
    /// What it has found is not older.
    pub began_at: DateTime<Utc>,
    pub failed: bool,
}

impl Runs {
    fn is_running(&self) -> bool {
        self.begun > self.ended
    }

    /// The one that is running is not that of its turn.
    fn is_on_request(&self) -> bool {
        self.is_running() && self.on_request
    }

    /// Somebody has asked for a run, and it can begin.
    fn is_wanted(&self) -> bool {
        self.wanted > self.begun && !self.is_running()
    }

    fn begin(&mut self, on_request: bool) {
        self.queued = false;
        self.begun += 1;
        self.on_request = on_request;
        self.began_at = Utc::now();
    }
}

impl JobState {
    /// Its turn has come. `false` if the run before has not ended, or not even begun.
    fn queue(&self) -> bool {
        self.runs.send_if_modified(|runs| {
            let free = !runs.queued && !runs.is_running();
            runs.queued |= free;
            free
        })
    }

    /// Begins the run that waited for a worker, if it still does.
    fn begin_queued(self: &Arc<Self>) -> Option<Running> {
        self.begin(false, |runs| runs.queued)
    }

    /// Begins the run that somebody has asked for, if there is none.
    fn begin_wanted(self: &Arc<Self>) -> Option<Running> {
        self.begin(true, Runs::is_wanted)
    }

    fn begin(self: &Arc<Self>, on_request: bool, can: fn(&Runs) -> bool) -> Option<Running> {
        let begun = self.runs.send_if_modified(|runs| {
            let can = can(runs);
            if can {
                runs.begin(on_request);
            }
            can
        });
        begun.then(|| Running {
            job: self.clone(),
            failed: true, // unless it gets to its end
        })
    }
}

/// A run of a job, which ends when this is dropped.
struct Running {
    job: Arc<JobState>,
    failed: bool,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.job.runs.send_modify(|runs| {
            runs.ended = runs.begun;
            runs.last = Some(Ended {
                began_at: runs.began_at,
                failed: self.failed,
            });
        });
    }
}

/// Asks for runs of the jobs of a scheduler without waiting for their turn.
#[derive(Clone)]
pub struct OnRequest(HashMap<String, Arc<JobState>>);

impl OnRequest {
    /// Asks for a run of the job that begins from now on: at once or, if there is one already,
    /// when it ends, because it may have looked before. Those who ask meanwhile share it. `false`
    /// if there is no such job.
    pub fn ask(&self, job: &str) -> bool {
        self.next(job).is_some()
    }

    /// The same, and waits for its end. `None` if there is no such job. It has no limit of time: a
    /// scheduler that has stopped runs nothing.
    pub async fn run(&self, job: &str) -> Option<Ended> {
        let (mut runs, next) = self.next(job)?;
        let runs = runs.wait_for(|runs| runs.ended >= next).await.ok()?;
        runs.last
    }

    /// Asks for a run, and says which one it is.
    fn next(&self, job: &str) -> Option<(watch::Receiver<Runs>, u64)> {
        let runs = &self.0.get(job)?.runs;
        let mut next = 0;
        runs.send_modify(|runs| {
            next = runs.begun + 1;
            runs.wanted = next;
        });
        Some((runs.subscribe(), next))
    }
}

/// Waits until somebody has asked for a run and it can begin.
async fn wanted(runs: &mut watch::Receiver<Runs>) {
    // What `wait_for` returns keeps them locked
    let _ = runs.wait_for(Runs::is_wanted).await;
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

/// One run of a job. The ones that somebody has asked for have no worker to give back.
async fn execute(
    job: Job,
    mut run: Running,
    failures: Option<Arc<FailureEvents>>,
    worker: Option<OwnedSemaphorePermit>,
) {
    // Increment jobs started counter
    NETWATCH_SCHEDULER_JOBS_TOTAL
        .with_label_values(&[&job.name])
        .inc();

    let result = run_once(&job).await;
    drop(worker);
    if let Err(e) = &result {
        // Increment errors counter
        NETWATCH_SCHEDULER_ERRORS_TOTAL
            .with_label_values(&[&job.name])
            .inc();
        tracing::error!("Scheduler job '{}' failed: {:#}", job.name, e);
    }
    if let Some(failures) = failures {
        failures.record(&job.name, &run.job, &result).await;
    }
    run.failed = result.is_err();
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
        self.jobs.push((job, Arc::default()));
    }

    /// Adds a job that measures something of the network.
    pub fn add_check(&mut self, job: Job) {
        let state = JobState {
            check: true,
            ..JobState::default()
        };
        self.jobs.push((job, Arc::new(state)));
    }

    /// Names of the registered jobs, in registration order.
    pub fn job_names(&self) -> Vec<&str> {
        let names = self.jobs.iter().map(|(job, _)| job.name.as_str());
        names.collect()
    }

    /// Names of those that measure.
    pub fn check_names(&self) -> Vec<&str> {
        let checks = self.jobs.iter().filter(|(_, state)| state.check);
        checks.map(|(job, _)| job.name.as_str()).collect()
    }

    /// To ask for runs of the jobs registered so far.
    pub fn on_request(&self) -> OnRequest {
        let jobs = self.jobs.iter();
        OnRequest(
            jobs.map(|(job, state)| (job.name.clone(), state.clone()))
                .collect(),
        )
    }

    /// Runs every job at its interval with at most `max_workers` runs at a time. All begin at
    /// once but the checks, which go one after another ([`SPREAD`]).
    ///
    /// A job never overlaps with itself: while one run is queued or executing, its
    /// next ticks are skipped (`netwatch_scheduler_skipped_total`). Without this a
    /// slow job, or every job while the database is unavailable and producers wait
    /// on the writer, piled up runs in memory and replayed them in a burst.
    ///
    /// One that somebody asks for ([`OnRequest`]) takes the place of the one that is queued, and
    /// needs no worker: when many checks fail they are all busy, and that is when somebody asks.
    pub async fn run(&self) -> Result<()> {
        if let Some(failures) = &self.failures {
            let scheduled: HashSet<&String> = self.jobs.iter().map(|(job, _)| &job.name).collect();
            for job in failures.announced.iter().filter(|j| !scheduled.contains(j)) {
                failures.recovered(job, "is no longer scheduled").await;
            }
        }

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Job, Arc<JobState>)>();
        let start = time::Instant::now();
        let checks = self.jobs.iter().filter(|(_, state)| state.check).count();
        let mut turn = 0;
        for (job, state) in &self.jobs {
            let mut first = start;
            if state.check {
                let share = f64::from(turn) / checks as f64;
                first += PAUSE + job.interval.min(SPREAD).mul_f64(share);
                turn += 1;
            }
            // From zero, or the first round that it skips would not be an increase
            NETWATCH_SCHEDULER_SKIPPED_TOTAL.with_label_values(&[&job.name]);
            let tx = tx.clone();
            let (job, state) = (job.clone(), state.clone());
            let shutdown = self.shutdown.clone();
            let failures = self.failures.clone();
            if let Some(failures) = &failures {
                if failures.announced.contains(&job.name) {
                    state.failures.store(failures.threshold, Ordering::Relaxed);
                }
            }
            task::spawn(async move {
                let mut ticker = time::interval_at(first, job.interval);
                // After a pause of the process (`docker pause`, a computer that sleeps) all those
                // whose turn went by begin together. Then each one goes back to its own moment:
                // with `Delay` they would have stayed together
                ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
                let mut runs = state.runs.subscribe();
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            if state.queue() {
                                if tx.send((job.clone(), state.clone())).is_err() {
                                    break;
                                }
                                continue;
                            }
                            if state.runs.borrow().is_on_request() {
                                continue; // as good as the one whose turn has come
                            }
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
                        }
                        _ = wanted(&mut runs) => {
                            if let Some(run) = state.begin_wanted() {
                                task::spawn(execute(job.clone(), run, failures.clone(), None));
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
            let Ok(worker) = pool.clone().acquire_owned().await else {
                break; // the semaphore is never closed; stop if it ever is
            };
            let Some(run) = state.begin_queued() else {
                continue; // somebody has asked for it, and it did not wait
            };
            task::spawn(execute(job, run, self.failures.clone(), Some(worker)));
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

    /// A job that takes `takes`, and what it has done.
    struct Work {
        begun: Arc<std::sync::Mutex<Vec<Duration>>>,
        since: time::Instant,
        job: Job,
    }

    impl Work {
        fn new(name: &str, interval: Duration, takes: Duration) -> Self {
            let (begun, since) = (
                Arc::<std::sync::Mutex<Vec<_>>>::default(),
                time::Instant::now(),
            );
            let (runs, busy) = (begun.clone(), Arc::new(AtomicBool::new(false)));
            let task: Arc<dyn Fn() -> BoxFuture<'static, Result<()>> + Send + Sync> =
                Arc::new(move || {
                    let (runs, busy) = (runs.clone(), busy.clone());
                    Box::pin(async move {
                        assert!(
                            !busy.swap(true, Ordering::SeqCst),
                            "it overlaps with itself"
                        );
                        runs.lock().unwrap().push(since.elapsed());
                        time::sleep(takes).await;
                        busy.store(false, Ordering::SeqCst);
                        Ok(())
                    })
                });
            let name = name.to_string();
            let job = Job {
                name,
                interval,
                task,
            };
            Self { begun, since, job }
        }

        /// In what second each run has begun.
        fn begun(&self) -> Vec<u64> {
            let begun = self.begun.lock().unwrap();
            begun.iter().map(Duration::as_secs).collect()
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    #[tokio::test(start_paused = true)]
    async fn the_checks_begin_one_after_another_and_stay_apart() {
        let work = |name, interval| Work::new(name, seconds(interval), Duration::ZERO);
        let metrics = work("metrics", 60);
        let checks = [("web", 60), ("dns", 60), ("snmp", 4), ("ping", 3600)];
        let checks = checks.map(|(name, interval)| work(name, interval));
        let mut scheduler = Scheduler::new(4);
        for check in &checks {
            scheduler.add_check(check.job.clone());
        }
        scheduler.add_job(metrics.job.clone());
        let handle = tokio::spawn(async move { scheduler.run().await });
        time::sleep(seconds(110)).await;
        // The process is paused when the turn of all of them comes, and goes on later
        time::advance(seconds(30)).await;
        time::sleep(seconds(60)).await;
        handle.abort();

        let begun = |work: &Work| {
            let begun = work.begun.lock().unwrap();
            begun.iter().map(Duration::as_millis).collect::<Vec<_>>()
        };
        assert_eq!(begun(&metrics), [0, 60_000, 140_000, 180_000]);
        // Half a second later, and from there each one a quarter of ten seconds after the one
        // before, or of its interval
        let [web, dns, snmp, ping] = checks.each_ref().map(begun);
        assert_eq!(web, [500, 60_500, 140_000, 180_500]);
        assert_eq!(dns, [3_000, 63_000, 140_000, 183_000]);
        assert_eq!(snmp[..3], [2_500, 6_500, 10_500]);
        assert_eq!(snmp.last(), Some(&198_500));
        assert_eq!(ping, [8_000]);
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_asks_does_not_wait_for_the_turn_of_the_job() {
        let web = Work::new("web", HOUR, seconds(3));
        let mut scheduler = Scheduler::new(4);
        scheduler.add_job(web.job.clone());
        let on_request = scheduler.on_request();
        let handle = tokio::spawn(async move { scheduler.run().await });

        // The run of the start began before it was asked for: it may have looked before the repair
        time::sleep(seconds(1)).await;
        let ended = on_request.run("web").await.unwrap();
        assert!(!ended.failed);
        assert_eq!(
            (web.begun(), web.since.elapsed().as_secs()),
            (vec![0, 3], 6)
        );

        // With nothing in its way. Those who ask while there is one share the next
        time::sleep(seconds(94)).await;
        let late = async |after: u64| {
            time::sleep(seconds(after)).await;
            on_request.run("web").await;
            web.since.elapsed().as_secs()
        };
        let ended = tokio::join!(late(0), late(1), late(2));
        assert_eq!(
            (web.begun(), ended),
            (vec![0, 3, 100, 103], (103, 106, 106))
        );

        // Its turn comes as if nobody had asked
        time::sleep(HOUR).await;
        assert_eq!(web.begun(), [0, 3, 100, 103, 3600]);
        assert!(on_request.run("other").await.is_none());

        // And without waiting for its end
        assert!(on_request.ask("web") && !on_request.ask("other"));
        time::sleep(seconds(1)).await;
        assert_eq!(web.begun().len(), 6);
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_asks_does_not_wait_for_a_worker_either() {
        let slow = Work::new("slow", HOUR, seconds(500));
        let web = Work::new("web", HOUR, seconds(1));
        let mut scheduler = Scheduler::new(1);
        scheduler.add_job(slow.job.clone());
        scheduler.add_job(web.job.clone());
        let on_request = scheduler.on_request();
        let handle = tokio::spawn(async move { scheduler.run().await });
        time::sleep(seconds(10)).await;
        assert_eq!((slow.begun(), web.begun()), (vec![0], vec![]));
        assert!(on_request.run("web").await.is_some());
        assert_eq!(web.begun(), [10]);
        time::sleep(seconds(1000)).await;
        assert_eq!(
            web.begun().len(),
            1,
            "and when there is a worker it is not run again"
        );
        assert_eq!(slow.begun().len(), 1);
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn the_round_whose_place_a_request_takes_is_not_a_round_that_is_skipped() {
        let web = Work::new("on-request", seconds(60), seconds(20));
        let mut scheduler = Scheduler::new(1);
        scheduler.add_job(web.job.clone());
        let on_request = scheduler.on_request();
        let handle = tokio::spawn(async move { scheduler.run().await });
        time::sleep(seconds(50)).await;
        assert!(on_request.run("on-request").await.is_some());
        time::sleep(seconds(60)).await;
        assert_eq!(web.begun(), [0, 50, 120]);
        let skipped = NETWATCH_SCHEDULER_SKIPPED_TOTAL.with_label_values(&["on-request"]);
        assert_eq!(skipped.get(), 0.0);
        handle.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_asks_is_told_when_its_run_began_and_whether_it_failed() {
        let (runs, began) = (Arc::new(AtomicUsize::new(0)), watch::channel(Utc::now()).0);
        let (n, tell) = (runs.clone(), began.clone());
        let mut scheduler = Scheduler::new(1);
        scheduler.add_job(Job {
            name: "fails".to_string(),
            interval: HOUR,
            task: Arc::new(move || {
                let run = n.fetch_add(1, Ordering::SeqCst);
                tell.send_replace(Utc::now());
                Box::pin(async move {
                    time::sleep(seconds(1)).await;
                    match run {
                        1 => Err(anyhow!("no answer")),
                        2 => panic!("job bug"),
                        _ => Ok(()),
                    }
                })
            }),
        });
        let on_request = scheduler.on_request();
        let handle = tokio::spawn(async move { scheduler.run().await });
        time::sleep(Duration::from_millis(500)).await;
        for failed in [true, true, false] {
            // Later than what the run before has found, which was not over when it was asked for
            let before = *began.borrow();
            let ended = on_request.run("fails").await.unwrap();
            assert_eq!(ended.failed, failed);
            assert!((before..=*began.borrow()).contains(&ended.began_at));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 4);
        handle.abort();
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
