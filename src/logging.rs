//! The log of the process.

use std::fmt::Debug;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Event, Level, Metadata};
use tracing_subscriber::layer::{Context, Filter};
use tracing_subscriber::prelude::*;
use tracing_subscriber::{reload, Registry};

/// The level of the log, which can change while netwatch runs.
pub struct LogLevel(reload::Handle<LevelFilter, Registry>);

/// Installs the global tracing subscriber. Fails if one is already installed.
pub fn init_logging(level: &str) -> Result<LogLevel, tracing_subscriber::util::TryInitError> {
    let (filter, handle) = reload::Layer::new(parse_level(level).unwrap_or(LevelFilter::INFO));
    let mut output = tracing_subscriber::fmt::layer();
    if cfg!(windows) {
        // The console may show the codes of the colours instead of the colours
        output.set_ansi(false);
    }
    let output = output.with_filter(SnmpLines::default());
    tracing_subscriber::registry()
        .with(filter)
        .with(output)
        .try_init()?;
    Ok(LogLevel(handle))
}

impl LogLevel {
    /// As at the start, a level that does not exist is `info`.
    pub fn set(&self, level: &str) {
        let known = parse_level(level).unwrap_or(LevelFilter::INFO);
        if let Err(e) = self.0.reload(known) {
            tracing::error!("The level of the log stays as it was: {e}");
        }
    }
}

/// What to tell of a level that does not exist.
pub fn unknown_level(level: &str) -> Option<String> {
    let known = parse_level(level).is_some();
    (!known).then(|| {
        format!("logging.level: {level:?} is not trace, debug, info, warn or error: using info")
    })
}

fn parse_level(level: &str) -> Option<LevelFilter> {
    Some(match level.to_lowercase().as_str() {
        "trace" => LevelFilter::TRACE,
        "debug" => LevelFilter::DEBUG,
        "info" => LevelFilter::INFO,
        "warn" => LevelFilter::WARN,
        "error" => LevelFilter::ERROR,
        _ => return None,
    })
}

/// The SNMP library warns about every datagram it refuses, and anybody who reaches the port of
/// `snmp.traps` can send them: only so many lines per minute, or the log would fill up. The
/// metrics count all of them.
struct SnmpLines {
    /// When this minute began, and the lines there have been in it
    minute: Mutex<(Instant, u32)>,
}

const SNMP_LINES_PER_MINUTE: u32 = 20;

impl Default for SnmpLines {
    fn default() -> Self {
        Self {
            minute: Mutex::new((Instant::now(), 0)),
        }
    }
}

impl SnmpLines {
    fn has_room(&self) -> bool {
        let mut minute = self.minute.lock().unwrap_or_else(PoisonError::into_inner);
        if minute.0.elapsed() >= Duration::from_secs(60) {
            *minute = (Instant::now(), 0);
        }
        minute.1 += 1;
        minute.1 <= SNMP_LINES_PER_MINUTE
    }
}

impl<S> Filter<S> for SnmpLines {
    fn enabled(&self, _: &Metadata<'_>, _: &Context<'_, S>) -> bool {
        true
    }

    fn event_enabled(&self, event: &Event<'_>, _: &Context<'_, S>) -> bool {
        let metadata = event.metadata();
        // With debug, all of it is wanted
        if !metadata.target().starts_with("async_snmp") || *metadata.level() > Level::INFO {
            return true;
        }
        let mut discovery = Discovery(false);
        event.record(&mut discovery);
        !discovery.0 && self.has_room()
    }
}

/// Whether an event is about a sender of informs that asks for the engine id. That is how every
/// SNMPv3 inform begins, but the library calls it a failure.
struct Discovery(bool);

impl Visit for Discovery {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.0 |= field.name() == "snmp.failure" && format!("{value:?}") == "UnknownEngineIds";
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Write for Output {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_level_changes_while_running() {
        let output = Output::default();
        let writer = output.clone();
        let (filter, handle) = reload::Layer::new(LevelFilter::WARN);
        let subscriber = tracing_subscriber::registry().with(filter).with(
            tracing_subscriber::fmt::layer()
                .with_writer(move || writer.clone())
                .with_filter(SnmpLines::default()),
        );
        let level = LogLevel(handle);
        tracing::subscriber::with_default(subscriber, || {
            let write = |line| tracing::info!("{line}");
            write("before");
            level.set("info");
            write("after");
            level.set("error");
            write("quiet");
            level.set("loud"); // does not exist: info
            write("again");
        });
        let log = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(!log.contains("before") && !log.contains("quiet"), "{log}");
        assert!(log.contains("after") && log.contains("again"), "{log}");
    }

    #[test]
    fn levels_are_the_documented_ones() {
        assert_eq!(parse_level("trace"), Some(LevelFilter::TRACE));
        assert_eq!(parse_level("WARN"), Some(LevelFilter::WARN));
        assert_eq!(parse_level("verbose"), None);
        assert_eq!(parse_level(""), None);
        assert_eq!(unknown_level("Info"), None);
        let told = unknown_level("loud").unwrap();
        assert!(told.contains("\"loud\" is not trace"), "{told}");
    }

    #[test]
    fn datagrams_of_others_do_not_fill_the_log() {
        #[derive(Debug)]
        enum Failure {
            WrongDigests,
            UnknownEngineIds,
        }
        let output = Output::default();
        let writer = output.clone();
        let layer = tracing_subscriber::fmt::layer()
            .with_writer(move || writer.clone())
            .with_filter(SnmpLines::default());
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..100 {
                let failure = Failure::UnknownEngineIds;
                tracing::warn!(target: "async_snmp::notification", { snmp.failure = ?failure }, "refused");
            }
            for _ in 0..100 {
                let failure = Failure::WrongDigests;
                tracing::warn!(target: "async_snmp::notification", { snmp.failure = ?failure }, "refused");
                tracing::debug!(target: "async_snmp::v3", "details");
                tracing::warn!("ours");
            }
        });
        let bytes = output.0.lock().unwrap().clone();
        let log = String::from_utf8(bytes).unwrap();
        let lines = |text: &str| log.lines().filter(|l| l.contains(text)).count();
        assert_eq!(lines("UnknownEngineIds"), 0);
        assert_eq!(lines("WrongDigests"), SNMP_LINES_PER_MINUTE as usize);
        assert_eq!((lines("details"), lines("ours")), (100, 100));
    }
}
