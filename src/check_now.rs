//! Checks something when somebody asks: whoever has just repaired it wants to know whether it works
//! without waiting for its turn. It is one more run of the jobs that check it, so what they find
//! counts, is stored and ends its incident like any other result.

use crate::scheduler::OnRequest;
use crate::storage::{get_check_results, CheckResult, CheckResultMessage, CheckResultsFilter};
use crate::unwatched::Checked;
use anyhow::{ensure, Context, Result};
use futures::future::join_all;
use sqlx::SqlitePool;
use tokio::sync::{mpsc, oneshot};

pub struct CheckNow {
    jobs: OnRequest,
    checked: Checked,
    writer: mpsc::Sender<CheckResultMessage>,
    pool: SqlitePool,
}

impl CheckNow {
    /// `writer` stores the results of the `jobs`, in the database of `pool`.
    pub fn new(
        jobs: OnRequest,
        checked: Checked,
        writer: mpsc::Sender<CheckResultMessage>,
        pool: SqlitePool,
    ) -> Self {
        Self {
            jobs,
            checked,
            writer,
            pool,
        }
    }

    /// Whether anything here checks it.
    pub fn can(&self, entity_id: &str) -> bool {
        self.checked.has(entity_id, None)
    }

    /// Runs all that checks an entity and, when it is stored, returns what each check has found.
    /// Nothing of a gateway that has never answered a ping; it is an error that a check has not
    /// got to find anything. It has no limit of time, and what has begun ends although nobody
    /// waits for it.
    pub async fn run(&self, entity_id: &str) -> Result<Vec<CheckResult>> {
        let jobs = self.checked.jobs(entity_id);
        let runs = join_all(jobs.iter().map(|(job, _)| self.jobs.run(job))).await;

        let (tell, written) = oneshot::channel();
        let tell = CheckResultMessage::Written(tell);
        let stopped = "the writer of the results has stopped";
        self.writer.send(tell).await.ok().context(stopped)?;
        written.await.context(stopped)?;

        let mut results = Vec::new();
        for ((job, protocol), run) in jobs.iter().zip(runs) {
            let run = run.with_context(|| format!("nobody runs {job}"))?;
            let filter = CheckResultsFilter {
                entity_id: Some(entity_id.to_string()),
                protocol: Some(protocol.to_string()),
                // Not what the run before has found, which may have looked before the repair
                since: Some(run.began_at),
                limit: 1,
                ..Default::default()
            };
            let found = get_check_results(&self.pool, filter).await?.items;
            ensure!(!(run.failed && found.is_empty()), "{job} has failed");
            results.extend(found);
        }
        Ok(results)
    }
}
