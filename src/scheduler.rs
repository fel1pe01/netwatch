use crate::monitoring::metrics::{
    NETWATCH_SCHEDULER_ERRORS_TOTAL, NETWATCH_SCHEDULER_JOBS_TOTAL,
    NETWATCH_SCHEDULER_SKIPPED_TOTAL,
};
use anyhow::Result;
use futures::future::BoxFuture;
use std::sync::atomic::{AtomicBool, Ordering};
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
}

/// Clears a job's "busy" flag when its run ends, also if the run panics.
struct BusyGuard(Arc<AtomicBool>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Scheduler {
    pub fn new(max_workers: usize) -> Self {
        Self {
            jobs: Vec::new(),
            max_workers,
            shutdown: Arc::new(tokio::sync::Notify::new()),
        }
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
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Job, Arc<AtomicBool>)>();
        for job in &self.jobs {
            let tx = tx.clone();
            let job = job.clone();
            let shutdown = self.shutdown.clone();
            let busy = Arc::new(AtomicBool::new(false));
            task::spawn(async move {
                let mut ticker = time::interval(job.interval);
                ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            if busy.swap(true, Ordering::AcqRel) {
                                NETWATCH_SCHEDULER_SKIPPED_TOTAL
                                    .with_label_values(&[&job.name])
                                    .inc();
                                continue;
                            }
                            if tx.send((job.clone(), busy.clone())).is_err() {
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
        while let Some((job, busy)) = rx.recv().await {
            let guard = BusyGuard(busy);
            let Ok(permit) = pool.clone().acquire_owned().await else {
                break; // the semaphore is never closed; stop if it ever is
            };
            let job_name = job.name.clone();
            let fut = (job.task)();
            task::spawn(async move {
                let _guard = guard;
                // Increment jobs started counter
                NETWATCH_SCHEDULER_JOBS_TOTAL
                    .with_label_values(&[&job_name])
                    .inc();

                if let Err(e) = fut.await {
                    // Increment errors counter
                    NETWATCH_SCHEDULER_ERRORS_TOTAL
                        .with_label_values(&[&job_name])
                        .inc();
                    tracing::error!("Scheduler job '{}' failed: {}", job_name, e);
                }
                drop(permit);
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

    #[tokio::test]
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
        let handle = tokio::spawn(async move { scheduler.run().await });
        time::sleep(Duration::from_millis(450)).await;
        handle.abort();
        assert_eq!(max_seen.load(Ordering::SeqCst), 1, "runs overlapped");
        // ~45 ticks in 450 ms but each run takes 100 ms: about 4-5 runs, not 45.
        let total = runs.load(Ordering::SeqCst);
        assert!(
            (2..=6).contains(&total),
            "unexpected number of runs: {total}"
        );
    }

    #[tokio::test]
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
