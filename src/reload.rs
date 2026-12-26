//! A new configuration without a restart. On SIGHUP netwatch reads its file again and takes from
//! it what can change while it runs: the level of the log, who can enter, the rate limit and the
//! TLS certificate. The rest was wired at the start, and waits for the next one.

use crate::auth::AuthState;
use crate::config::{Config, ConfigFile};
use crate::logging::LogLevel;
use crate::rate_limit::RateLimiter;
use crate::server::TlsReloader;
use anyhow::{Context, Result};
use once_cell::sync::Lazy;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(unix)]
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::watch;
use yaml_serde::Value;

/// Times the configuration was read again. An `error` means that nothing changed.
pub static CONFIG_RELOADS_TOTAL: Lazy<prometheus::IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_config_reloads_total",
        "Times the configuration was read again on SIGHUP, by result (ok, error)",
        &["result"]
    )
    .expect("failed to create counter")
});

/// Exports every series from the start.
pub fn init_metrics() {
    for result in ["ok", "error"] {
        CONFIG_RELOADS_TOTAL.with_label_values(&[result]);
    }
}

/// The parts of the running server that take a new configuration.
pub struct Running {
    pub log: LogLevel,
    pub auth: Arc<AuthState>,
    pub rate_limiter: Arc<RateLimiter>,
    /// `None` without `tls.enabled`
    pub tls: Option<TlsReloader>,
    /// What an agent tells its central about its configuration (`upstream::config_hash`)
    pub config_hash: watch::Sender<String>,
}

/// What came out of reading the configuration again.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Sections in force from now on. `tls` is always among them, with TLS: the files of the
    /// certificate may have changed although their names have not
    pub applied: Vec<&'static str>,
    /// Sections of the file that are not those netwatch started with
    pub waiting: Vec<String>,
}

pub struct Reloader {
    path: PathBuf,
    /// The configuration in force
    config: Config,
    /// The file as it was at the start
    file: Value,
    running: Running,
}

impl Reloader {
    /// `config` is what netwatch started with, and `file` what the file in `path` had then
    /// ([`crate::config::ConfigFile::content`]).
    pub fn new(path: PathBuf, file: Value, config: Config, running: Running) -> Self {
        Self {
            path,
            config,
            file,
            running,
        }
    }

    /// Takes what can change from the file. If anything in it is wrong, nothing changes.
    pub async fn reload(&mut self) -> Result<Outcome> {
        let read = Config::read(&self.path)?;
        let warnings = read.warnings();
        let outcome = self.take(read).await;
        // After it, for the level of the log is one of the things that change
        for warning in warnings {
            tracing::warn!("Configuration: {warning}");
        }
        outcome
    }

    async fn take(&mut self, read: ConfigFile) -> Result<Outcome> {
        let (new, file) = (read.config, read.content);
        // Nor would netwatch start with it
        new.validate()?;
        let certificate_changes = new.tls.enabled == self.config.tls.enabled;
        let mut next = self.config.clone();
        next.logging = new.logging;
        next.auth = new.auth;
        next.rate_limit = new.rate_limit;
        if certificate_changes {
            next.tls = new.tls;
        }
        // Packet captures, for one, go on as they are and need the authentication
        next.validate()
            .context("not without a restart, because of what is running")?;
        let certificate = next
            .tls
            .load_server_config()
            .context("Failed to load TLS configuration")?;

        let mut applied = Vec::new();
        if differ(&self.config.logging, &next.logging) {
            self.running.log.set(&next.logging.level);
            applied.push("logging");
        }
        if differ(&self.config.auth, &next.auth) {
            self.running.auth.replace(next.auth.clone()).await;
            applied.push("auth");
        }
        if differ(&self.config.rate_limit, &next.rate_limit) {
            self.running.rate_limiter.reload(next.rate_limit.clone());
            applied.push("rate_limit");
        }
        if let (Some(tls), Some(certificate)) = (&self.running.tls, certificate) {
            tls.replace(certificate);
            applied.push("tls");
        }
        let hash = crate::upstream::config_hash(&next);
        self.running.config_hash.send_replace(hash);
        self.config = next;

        let waiting = changed_sections(&self.file, &file)
            .into_iter()
            .filter(|name| match name.as_str() {
                "logging" | "auth" | "rate_limit" => false,
                "tls" => !certificate_changes,
                _ => true,
            })
            .collect();
        Ok(Outcome { applied, waiting })
    }
}

fn differ<T: Serialize>(a: &T, b: &T) -> bool {
    serde_json::to_value(a).ok() != serde_json::to_value(b).ok()
}

/// Top-level sections that are not the same in both files.
fn changed_sections(before: &Value, now: &Value) -> Vec<String> {
    let names: BTreeSet<&str> = [before, now]
        .into_iter()
        .filter_map(Value::as_mapping)
        .flat_map(|sections| sections.keys())
        .filter_map(Value::as_str)
        .collect();
    names
        .into_iter()
        .filter(|name| before.get(*name) != now.get(*name))
        .map(String::from)
        .collect()
}

/// Windows has no SIGHUP: a new configuration waits there for a restart.
#[cfg(not(unix))]
pub struct Hangups;

#[cfg(not(unix))]
impl Hangups {
    pub fn listen() -> std::io::Result<Self> {
        Ok(Self)
    }

    pub async fn reload(self, _: Option<Reloader>) {
        std::future::pending().await
    }
}

/// SIGHUP, which ends whoever does not listen for it. One that arrives during the start waits
/// for [`Hangups::reload`].
#[cfg(unix)]
pub struct Hangups {
    signals: Signal,
    /// The other use of the signal: the terminal netwatch was started in has closed
    ends_with_terminal: bool,
}

#[cfg(unix)]
impl Hangups {
    pub fn listen() -> std::io::Result<Self> {
        Ok(Self {
            // With nohup, the terminal is left alone: on macOS, to ask about it from the background
            // stops whoever has `stty tostop`
            ends_with_terminal: !crate::command::hangup_is_ignored() && has_terminal(),
            signals: signal(SignalKind::hangup())?,
        })
    }

    /// Reads the configuration again every time. Returns when the terminal has closed: then
    /// netwatch has to end, as it always has.
    pub async fn reload(mut self, mut reloader: Option<Reloader>) {
        while self.signals.recv().await.is_some() {
            if self.ends_with_terminal && !has_terminal() {
                return;
            }
            match &mut reloader {
                Some(reloader) => report(reloader.reload().await),
                None => tracing::warn!("SIGHUP ignored: without --config there is no file to read"),
            }
        }
        std::future::pending().await
    }
}

#[cfg(unix)]
fn report(result: Result<Outcome>) {
    let label = if result.is_ok() { "ok" } else { "error" };
    CONFIG_RELOADS_TOTAL.with_label_values(&[label]).inc();
    match result {
        Ok(outcome) if outcome == Outcome::default() => {
            tracing::info!("Configuration read again: nothing has changed");
        }
        Ok(Outcome { applied, waiting }) => {
            if !applied.is_empty() {
                tracing::warn!("Configuration read again, in force: {}", applied.join(", "));
            }
            if !waiting.is_empty() {
                tracing::warn!(
                    "Changed in the configuration, but netwatch has to restart to take it: {}",
                    waiting.join(", ")
                );
            }
        }
        Err(e) => tracing::error!("The configuration stays as it was: {e:#}"),
    }
}

/// Whether there is a terminal that can close. After it has closed, there is none.
#[cfg(target_os = "linux")]
fn has_terminal() -> bool {
    std::fs::File::open("/dev/tty").is_ok()
}

/// macOS opens it also after it has closed, for as long as the program that it was given to goes on.
/// What fails then is to write in it, even nothing.
#[cfg(all(unix, not(target_os = "linux")))]
fn has_terminal() -> bool {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    /// The same in every BSD. Without it, the first to open one that has closed waits for it to
    /// come back
    const O_NONBLOCK: i32 = 4;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).custom_flags(O_NONBLOCK);
    let terminal = options.open("/dev/tty");
    terminal
        .and_then(|mut terminal| terminal.write(&[]))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_that_changed_are_named() {
        let yaml = |text| yaml_serde::from_str::<Value>(text).unwrap();
        let before = yaml("snmp: {interval: 60}\nflows: {enabled: true}\nhealth: {interval: 15}\n");
        // One changed, one gone, one new; the order and the comments do not matter
        let now =
            yaml("health: {interval: 15} # same\nsnmp:\n  interval: 30\nslo: {interval: 9}\n");
        assert_eq!(changed_sections(&before, &now), ["flows", "slo", "snmp"]);
        assert!(changed_sections(&now, &now).is_empty());
        assert!(changed_sections(&Value::Null, &Value::Null).is_empty());
    }
}
