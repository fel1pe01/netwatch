//! Deterministic detectors over flow records (Objective 6): host scans, port scans and
//! sources that open more flows or send more than they usually do.
//!
//! Every minute, each rule of `flows.rules` counts one thing per source and compares it with
//! its threshold. A finding carries the rule, what was measured, the threshold, the usual
//! rate when there is one and some of the flows it is based on; it stays active until the
//! condition has been quiet for `resolve_after_seconds`.
//!
//! What a rule cannot see: scans slower than its threshold per minute, and flows the
//! exporters do not report (sampling, filters).

use crate::events::Severity;
use crate::flows::{protocol_label, Conversation, Totals, Window};
use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Rules per configuration.
const MAX_RULES: usize = 32;
/// Pairs (source, destination) remembered by `new_destinations`; the oldest go first.
const MAX_KNOWN: usize = 200_000;
/// Sources with a usual rate, per rule.
const MAX_USUAL: usize = 10_000;
/// Findings started per minute: forged sources must not flood the incidents.
const MAX_STARTED: usize = 50;
/// Flows kept as evidence of a finding.
pub const MAX_EVIDENCE: usize = 10;
/// Minutes the usual rate of a source stands for.
const USUAL_MINUTES: f64 = 60.0;
/// Without history, nothing can be new or unusual: rules that compare with the past wait.
const LEARNING: Duration = Duration::minutes(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// A source reaches many destinations it had not contacted lately (host scan)
    NewDestinations,
    /// A source tries many ports of one destination
    PortScan,
    /// A source opens many more flows than it usually does
    ConnectionRate,
    /// A source sends many more bytes than it usually does
    Volume,
}

impl RuleKind {
    pub const ALL: [Self; 4] = [
        Self::NewDestinations,
        Self::PortScan,
        Self::ConnectionRate,
        Self::Volume,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewDestinations => "new_destinations",
            Self::PortScan => "port_scan",
            Self::ConnectionRate => "connection_rate",
            Self::Volume => "volume",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// What the threshold and the value of a finding count.
    pub fn metric(self) -> &'static str {
        match self {
            Self::NewDestinations => "new_destinations_per_minute",
            Self::PortScan => "ports_per_minute",
            Self::ConnectionRate => "flows_per_minute",
            Self::Volume => "bytes_per_minute",
        }
    }

    /// Whether the value is also compared with the usual rate of the source.
    fn has_usual_rate(self) -> bool {
        matches!(self, Self::ConnectionRate | Self::Volume)
    }
}

fn yes() -> bool {
    true
}

fn default_factor() -> f64 {
    5.0
}

fn default_memory_hours() -> u32 {
    24
}

fn default_severity() -> Severity {
    Severity::Warning
}

fn default_resolve_after() -> u64 {
    600
}

/// One entry of `flows.rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowRule {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: RuleKind,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Per minute and source; see [`RuleKind::metric`]
    pub threshold: u64,
    /// `connection_rate` and `volume`: also this many times the usual rate of the source
    #[serde(default = "default_factor")]
    pub factor: f64,
    /// `new_destinations`: new means not contacted during these hours
    #[serde(default = "default_memory_hours")]
    pub memory_hours: u32,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    /// The finding ends (and its incident is resolved) after this long without repeating
    #[serde(default = "default_resolve_after")]
    pub resolve_after_seconds: u64,
    /// IPs or CIDRs the rule watches (empty: every source)
    #[serde(default)]
    pub sources: Vec<String>,
    /// Known noise: IPs or CIDRs and service ports the rule does not count
    #[serde(default)]
    pub ignore_sources: Vec<String>,
    #[serde(default)]
    pub ignore_destinations: Vec<String>,
    #[serde(default)]
    pub ignore_ports: Vec<u16>,
}

impl FlowRule {
    fn new(id: &str, kind: RuleKind, threshold: u64) -> Self {
        Self {
            id: id.to_string(),
            kind,
            enabled: true,
            threshold,
            factor: default_factor(),
            memory_hours: default_memory_hours(),
            severity: default_severity(),
            resolve_after_seconds: default_resolve_after(),
            sources: Vec::new(),
            ignore_sources: Vec::new(),
            ignore_destinations: Vec::new(),
            ignore_ports: Vec::new(),
        }
    }

    fn compile(&self) -> Result<Compiled, String> {
        let err = |what: String| format!("flows.rules {:?}: {what}", self.id);
        if !crate::multisite::valid_ident(&self.id) {
            return Err(err(
                "the id must be 1-64 characters out of A-Z a-z 0-9 . _ -".into(),
            ));
        }
        if self.threshold == 0 {
            return Err(err("threshold must be at least 1".into()));
        }
        if !(1.0..=1000.0).contains(&self.factor) {
            return Err(err("factor must be between 1 and 1000".into()));
        }
        if !(1..=720).contains(&self.memory_hours) {
            return Err(err("memory_hours must be between 1 and 720".into()));
        }
        if !(1..=86_400).contains(&self.resolve_after_seconds) {
            return Err(err(
                "resolve_after_seconds must be between 1 and 86400".into()
            ));
        }
        let nets = |list: &[String]| {
            list.iter()
                .map(|s| {
                    crate::ssrf::parse_net(s).map_err(|_| err(format!("invalid IP or CIDR {s:?}")))
                })
                .collect::<Result<Vec<IpNet>, String>>()
        };
        Ok(Compiled {
            sources: nets(&self.sources)?,
            ignore_sources: nets(&self.ignore_sources)?,
            ignore_destinations: nets(&self.ignore_destinations)?,
            rule: self.clone(),
        })
    }
}

/// The rules of a configuration without `flows.rules`.
pub fn default_rules() -> Vec<FlowRule> {
    vec![
        FlowRule::new("flow-host-scan", RuleKind::NewDestinations, 100),
        FlowRule::new("flow-port-scan", RuleKind::PortScan, 50),
        FlowRule::new("flow-connection-rate", RuleKind::ConnectionRate, 600),
        FlowRule::new("flow-volume", RuleKind::Volume, 500_000_000),
    ]
}

pub fn validate(rules: &[FlowRule]) -> Result<(), String> {
    if rules.len() > MAX_RULES {
        return Err(format!("flows.rules: at most {MAX_RULES} rules"));
    }
    let mut ids = HashSet::new();
    for rule in rules {
        rule.compile()?;
        if !ids.insert(&rule.id) {
            return Err(format!("flows.rules: duplicate id {:?}", rule.id));
        }
    }
    Ok(())
}

/// A rule with its networks parsed.
struct Compiled {
    rule: FlowRule,
    sources: Vec<IpNet>,
    ignore_sources: Vec<IpNet>,
    ignore_destinations: Vec<IpNet>,
}

impl Compiled {
    /// Whether the rule looks at this traffic at all.
    fn watches(&self, c: &Conversation) -> bool {
        let within = |nets: &[IpNet], ip: &IpAddr| nets.iter().any(|n| n.contains(ip));
        (self.sources.is_empty() || within(&self.sources, &c.src))
            && !within(&self.ignore_sources, &c.src)
            && !within(&self.ignore_destinations, &c.dst)
            && !self.rule.ignore_ports.contains(&c.port)
            // Answers do not make a server look like a scanner
            && (c.from_client || self.rule.kind == RuleKind::Volume)
    }
}

/// Some of the traffic behind a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowEvidence {
    pub exporter: String,
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub port: u16,
    pub flows: u64,
    pub packets: u64,
    pub bytes: u64,
}

impl FlowEvidence {
    fn of(c: &Conversation, t: &Totals) -> Self {
        Self {
            exporter: c.exporter.to_string(),
            src: c.src.to_string(),
            dst: c.dst.to_string(),
            protocol: protocol_label(c.protocol),
            port: c.port,
            flows: t.flows,
            packets: t.packets,
            bytes: t.bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    #[serde(rename = "type")]
    pub kind: RuleKind,
    /// Address the flows came from
    pub source: String,
    /// The destination, for port scans
    pub target: Option<String>,
    pub severity: Severity,
    /// What `value` and `threshold` count
    pub metric: &'static str,
    /// Highest value of any minute
    pub value: f64,
    pub threshold: f64,
    /// Usual rate of the source when it started, for the rules that compare with it
    pub usual: Option<f64>,
    pub started_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub evidence: Vec<FlowEvidence>,
}

impl Finding {
    /// Shared by the event that opens the incident and the one that resolves it.
    pub fn dedup_key(&self) -> String {
        match &self.target {
            Some(target) => format!("flow:{}:{}:{target}", self.rule_id, self.source),
            None => format!("flow:{}:{}", self.rule_id, self.source),
        }
    }

    /// One sentence for the incident.
    pub fn description(&self) -> String {
        let (source, value, threshold) = (&self.source, self.value, self.threshold);
        let usual = self.usual.unwrap_or(0.0);
        match self.kind {
            RuleKind::NewDestinations => format!(
                "{source} contacted {value} new destinations in a minute (threshold {threshold})"
            ),
            RuleKind::PortScan => format!(
                "{source} tried {value} ports of {} in a minute (threshold {threshold})",
                self.target.as_deref().unwrap_or("one destination")
            ),
            RuleKind::ConnectionRate => format!(
                "{source} opened {value} flows in a minute (usually {usual:.0}, threshold {threshold})"
            ),
            RuleKind::Volume => format!(
                "{source} sent {value} bytes in a minute (usually {usual:.0}, threshold {threshold})"
            ),
        }
    }
}

/// What a minute changed.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Started(Finding),
    /// Still happening: `last_seen_at` and maybe `value` changed
    Continued(Finding),
    Ended(Finding),
}

/// Average per minute over the last [`USUAL_MINUTES`], or over the known history if shorter.
#[derive(Debug, Clone, Copy)]
struct Usual {
    mean: f64,
    minutes: f64,
}

impl Usual {
    fn add(&mut self, value: f64) {
        self.mean += (value - self.mean) / (self.minutes + 1.0);
        self.minutes = (self.minutes + 1.0).min(USUAL_MINUTES);
    }
}

/// A source, and the destination for port scans.
type Subject = (IpAddr, Option<IpAddr>);

/// The rules and what they remember between minutes.
pub struct Detectors {
    rules: Vec<Compiled>,
    /// When a client last contacted a destination (unix seconds)
    known: HashMap<(IpAddr, IpAddr), i64>,
    /// Since when `known` has history
    known_since: Option<DateTime<Utc>>,
    /// Since when the usual rates have history: they start over with the process
    started_at: Option<DateTime<Utc>>,
    /// Per rule: only sources that reached the threshold divided by the factor. For the rest
    /// the threshold alone decides, so there is nothing to remember
    usual: Vec<HashMap<IpAddr, Usual>>,
    active: HashMap<String, Finding>,
}

impl Detectors {
    pub fn new(rules: &[FlowRule]) -> Result<Self, String> {
        validate(rules)?;
        let rules = rules
            .iter()
            .filter(|r| r.enabled)
            .map(FlowRule::compile)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            usual: rules.iter().map(|_| HashMap::new()).collect(),
            rules,
            known: HashMap::new(),
            known_since: None,
            started_at: None,
            active: HashMap::new(),
        })
    }

    /// Contacts and unfinished findings of a previous run, from the database.
    pub fn resume(
        &mut self,
        contacts: impl IntoIterator<Item = (IpAddr, IpAddr, DateTime<Utc>)>,
        active: impl IntoIterator<Item = Finding>,
    ) {
        for (src, dst, at) in contacts {
            let seen = self.known.entry((src, dst)).or_insert(at.timestamp());
            *seen = (*seen).max(at.timestamp());
            self.known_since = Some(self.known_since.map_or(at, |since| since.min(at)));
        }
        self.active
            .extend(active.into_iter().map(|f| (f.dedup_key(), f)));
    }

    /// How far back the rules look for known destinations; `None` if no rule does.
    pub fn memory(&self) -> Option<Duration> {
        self.rules
            .iter()
            .filter(|r| r.rule.kind == RuleKind::NewDestinations)
            .map(|r| Duration::hours(i64::from(r.rule.memory_hours)))
            .max()
    }

    /// Findings that have not ended.
    pub fn active(&self) -> usize {
        self.active.len()
    }

    /// Judges the minute in `window`.
    pub fn evaluate(&mut self, window: &Window) -> Vec<Change> {
        let now = window.ended_at;
        let started_at = *self.started_at.get_or_insert(window.started_at);
        let known_since = *self.known_since.get_or_insert(window.started_at);
        let mut changes = Vec::new();
        let mut scanning = HashSet::new();
        let (mut started, mut suppressed) = (0, 0);

        for index in 0..self.rules.len() {
            let compiled = &self.rules[index];
            let rule = &compiled.rule;
            let values = self.measure(compiled, window, now);
            let learned = match rule.kind {
                RuleKind::NewDestinations => now - known_since >= LEARNING,
                RuleKind::PortScan => true,
                RuleKind::ConnectionRate | RuleKind::Volume => now - started_at >= LEARNING,
            };
            let mut firing: Vec<(Subject, u64, Option<f64>)> = values
                .iter()
                .filter(|(_, value)| learned && **value >= rule.threshold)
                .map(|(subject, value)| {
                    let usual = rule.kind.has_usual_rate().then(|| {
                        self.usual[index]
                            .get(&subject.0)
                            .map_or(0.0, |usual| usual.mean)
                    });
                    (*subject, *value, usual)
                })
                .filter(|(_, value, usual)| {
                    usual.is_none_or(|usual| *value as f64 >= usual * rule.factor)
                })
                .collect();
            // The worst first, in case there are too many
            firing.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

            for ((source, target), value, usual) in firing {
                if rule.kind == RuleKind::NewDestinations {
                    scanning.insert(source);
                }
                let finding = Finding {
                    id: uuid::Uuid::new_v4().to_string(),
                    rule_id: rule.id.clone(),
                    kind: rule.kind,
                    source: source.to_string(),
                    target: target.map(|t| t.to_string()),
                    severity: rule.severity.clone(),
                    metric: rule.kind.metric(),
                    value: value as f64,
                    threshold: rule.threshold as f64,
                    usual,
                    started_at: window.started_at,
                    last_seen_at: now,
                    ended_at: None,
                    evidence: Vec::new(),
                };
                let key = finding.dedup_key();
                if let Some(active) = self.active.get_mut(&key) {
                    active.last_seen_at = now;
                    active.value = active.value.max(finding.value);
                    changes.push(Change::Continued(active.clone()));
                } else if started < MAX_STARTED {
                    started += 1;
                    let finding = Finding {
                        evidence: self.evidence(compiled, window, now, source, target),
                        ..finding
                    };
                    self.active.insert(key, finding.clone());
                    changes.push(Change::Started(finding));
                } else {
                    suppressed += 1;
                }
            }
            if rule.kind.has_usual_rate() {
                let history = minutes(now - started_at) - 1.0;
                let floor = rule.threshold as f64 / rule.factor;
                learn_usual(&mut self.usual[index], &values, history, floor);
            }
        }
        if suppressed > 0 {
            tracing::warn!(
                "{suppressed} more traffic findings in a minute than the {MAX_STARTED} recorded"
            );
        }
        self.end_quiet(now, &mut changes);
        self.remember(window, now, &scanning);
        changes
    }

    /// Whether a rule counts a conversation of the minute that ends `now`.
    fn counts(&self, compiled: &Compiled, c: &Conversation, now: DateTime<Utc>) -> bool {
        let rule = &compiled.rule;
        compiled.watches(c)
            && match rule.kind {
                RuleKind::NewDestinations => {
                    let memory = i64::from(rule.memory_hours) * 3600;
                    let seen = self.known.get(&(c.src, c.dst));
                    seen.is_none_or(|at| now.timestamp() - at > memory)
                }
                // Not every protocol has ports
                RuleKind::PortScan => c.port != 0,
                RuleKind::ConnectionRate | RuleKind::Volume => true,
            }
    }

    /// The value of a rule for each source (and destination) of the minute.
    fn measure(
        &self,
        compiled: &Compiled,
        window: &Window,
        now: DateTime<Utc>,
    ) -> HashMap<Subject, u64> {
        let counted = window
            .conversations
            .iter()
            .filter(|(c, _)| self.counts(compiled, c, now));
        let distinct = |sets: HashMap<Subject, HashSet<(IpAddr, u8, u16)>>| {
            sets.into_iter()
                .map(|(subject, set)| (subject, set.len() as u64))
                .collect()
        };
        match compiled.rule.kind {
            RuleKind::NewDestinations => {
                let mut sets: HashMap<Subject, HashSet<_>> = HashMap::new();
                for (c, _) in counted {
                    sets.entry((c.src, None)).or_default().insert((c.dst, 0, 0));
                }
                distinct(sets)
            }
            RuleKind::PortScan => {
                let mut sets: HashMap<Subject, HashSet<_>> = HashMap::new();
                for (c, _) in counted {
                    sets.entry((c.src, Some(c.dst)))
                        .or_default()
                        .insert((c.dst, c.protocol, c.port));
                }
                distinct(sets)
            }
            RuleKind::ConnectionRate | RuleKind::Volume => {
                let mut sums: HashMap<Subject, u64> = HashMap::new();
                for (c, t) in counted {
                    let value = match compiled.rule.kind {
                        RuleKind::Volume => t.bytes,
                        _ => t.flows,
                    };
                    let sum = sums.entry((c.src, None)).or_default();
                    *sum = sum.saturating_add(value);
                }
                sums
            }
        }
    }

    /// The busiest of the conversations a finding counts.
    fn evidence(
        &self,
        compiled: &Compiled,
        window: &Window,
        now: DateTime<Utc>,
        source: IpAddr,
        target: Option<IpAddr>,
    ) -> Vec<FlowEvidence> {
        let mut flows: Vec<(&Conversation, &Totals)> = window
            .conversations
            .iter()
            .filter(|(c, _)| c.src == source && target.is_none_or(|t| c.dst == t))
            .filter(|(c, _)| self.counts(compiled, c, now))
            .collect();
        flows.sort_by(|(a, x), (b, y)| {
            let by_size = match compiled.rule.kind {
                RuleKind::Volume => y.bytes.cmp(&x.bytes),
                _ => y.flows.cmp(&x.flows),
            };
            by_size.then_with(|| (a.dst, a.port, a.exporter).cmp(&(b.dst, b.port, b.exporter)))
        });
        flows
            .into_iter()
            .take(MAX_EVIDENCE)
            .map(|(c, t)| FlowEvidence::of(c, t))
            .collect()
    }

    /// Ends the findings that have been quiet, or whose rule no longer exists.
    fn end_quiet(&mut self, now: DateTime<Utc>, changes: &mut Vec<Change>) {
        let rules = &self.rules;
        self.active.retain(|_, finding| {
            let rule = rules.iter().find(|r| r.rule.id == finding.rule_id);
            let quiet = (now - finding.last_seen_at).num_seconds();
            let ended = rule.is_none_or(|r| quiet >= r.rule.resolve_after_seconds as i64);
            if ended {
                finding.ended_at = Some(now);
                changes.push(Change::Ended(finding.clone()));
            }
            !ended
        });
    }

    /// Learns who talks to whom. What a scan touched stays new: the next one must count too.
    fn remember(&mut self, window: &Window, now: DateTime<Utc>, scanning: &HashSet<IpAddr>) {
        let Some(memory) = self.memory() else { return };
        let (now, memory) = (now.timestamp(), memory.num_seconds());
        self.known.retain(|_, at| now - *at <= memory);
        for c in window.conversations.keys() {
            if c.from_client && !scanning.contains(&c.src) {
                self.known.insert((c.src, c.dst), now);
            }
        }
        if self.known.len() > MAX_KNOWN {
            // Down to 90 %, so this does not happen every minute
            let excess = self.known.len() - MAX_KNOWN * 9 / 10;
            let mut times: Vec<i64> = self.known.values().copied().collect();
            let (oldest, cut, _) = times.select_nth_unstable(excess);
            let cut = *cut;
            // Everything older than the cut goes, and as many of its minute as needed
            let mut same_minute = oldest.iter().filter(|at| **at == cut).count();
            self.known.retain(|_, at| {
                let forget = *at < cut || (*at == cut && same_minute > 0);
                same_minute -= usize::from(forget && *at == cut);
                !forget
            });
        }
    }
}

fn minutes(d: Duration) -> f64 {
    (d.num_seconds() as f64 / 60.0).max(0.0)
}

/// Adds the minute to the usual rates. A source not seen before counts as idle during the
/// `history` before it.
fn learn_usual(
    usual: &mut HashMap<IpAddr, Usual>,
    values: &HashMap<Subject, u64>,
    history: f64,
    floor: f64,
) {
    for (source, rate) in usual.iter_mut() {
        let value = values.get(&(*source, None)).copied().unwrap_or(0);
        rate.add(value as f64);
    }
    // Below this it says the same as not knowing the source
    usual.retain(|_, rate| rate.mean >= floor / 100.0);
    for ((source, _), value) in values {
        if *value as f64 >= floor && !usual.contains_key(source) && usual.len() < MAX_USUAL {
            let mut rate = Usual {
                mean: 0.0,
                minutes: history.clamp(0.0, USUAL_MINUTES),
            };
            rate.add(*value as f64);
            usual.insert(*source, rate);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netflow::TCP;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn at(minute: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + minute * 60, 0).unwrap()
    }

    /// The given minute with conversations `(src, dst, port, flows, bytes)`.
    fn window(minute: i64, flows: &[(&str, &str, u16, u64, u64)]) -> Window {
        let mut window = Window::new(at(minute));
        for (src, dst, port, flows, bytes) in flows {
            let conversation = Conversation {
                exporter: ip("192.0.2.1"),
                src: ip(src),
                dst: ip(dst),
                protocol: TCP,
                port: *port,
                input_if: 0,
                output_if: 0,
                from_client: true,
            };
            let totals = Totals {
                flows: *flows,
                packets: *flows,
                bytes: *bytes,
            };
            window.conversations.insert(conversation, totals);
        }
        window.ended_at = at(minute + 1);
        window
    }

    fn scan(minute: i64, src: &str, hosts: std::ops::Range<u32>) -> Window {
        let hosts: Vec<String> = hosts
            .map(|h| format!("198.51.{}.{}", 100 + h / 250, h % 250))
            .collect();
        let flows: Vec<_> = hosts.iter().map(|h| (src, h.as_str(), 22, 1, 40)).collect();
        window(minute, &flows)
    }

    fn rule(kind: RuleKind, threshold: u64) -> FlowRule {
        FlowRule::new("r", kind, threshold)
    }

    fn started(changes: &[Change]) -> Vec<&Finding> {
        changes
            .iter()
            .filter_map(|c| match c {
                Change::Started(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    /// Detectors that have already seen `minutes` of nothing.
    fn detectors(rules: &[FlowRule], minutes: i64) -> Detectors {
        let mut detectors = Detectors::new(rules).unwrap();
        for minute in 0..minutes {
            assert_eq!(detectors.evaluate(&window(minute, &[])), vec![]);
        }
        detectors
    }

    #[test]
    fn a_host_scan_is_found_with_its_evidence_and_ends_when_quiet() {
        let mut d = detectors(&[rule(RuleKind::NewDestinations, 100)], 20);
        assert_eq!(d.evaluate(&scan(20, "192.0.2.66", 0..99)), vec![]);
        let changes = d.evaluate(&scan(21, "192.0.2.66", 200..320));
        let [finding] = started(&changes)[..] else {
            panic!("{changes:?}")
        };
        assert_eq!(finding.source, "192.0.2.66");
        assert_eq!((finding.value, finding.threshold), (120.0, 100.0));
        assert_eq!(finding.metric, "new_destinations_per_minute");
        assert_eq!(finding.evidence.len(), MAX_EVIDENCE);
        assert_eq!(finding.evidence[0].port, 22);
        assert_eq!(finding.evidence[0].protocol, "tcp");
        assert_eq!(finding.dedup_key(), "flow:r:192.0.2.66");
        assert!(finding.description().contains("120 new destinations"));

        // The same addresses again are still a scan: a finding does not make them familiar
        let changes = d.evaluate(&scan(22, "192.0.2.66", 200..340));
        assert!(matches!(&changes[..], [Change::Continued(f)] if f.value == 140.0));
        for minute in 23..32 {
            assert_eq!(d.evaluate(&window(minute, &[])), vec![], "{minute}");
        }
        let changes = d.evaluate(&window(32, &[]));
        assert!(matches!(&changes[..], [Change::Ended(f)] if f.ended_at == Some(at(33))));
        assert_eq!(d.active(), 0);
    }

    #[test]
    fn familiar_destinations_and_the_first_minutes_do_not_count() {
        let mut d = detectors(&[rule(RuleKind::NewDestinations, 100)], 0);
        // A proxy that always talks to the same 150 servers: learned at the start
        for minute in 0..30 {
            assert_eq!(d.evaluate(&scan(minute, "192.0.2.5", 0..150)), vec![]);
        }
        // Not contacted for longer than the memory: new again
        let later = d.evaluate(&scan(30 + 25 * 60, "192.0.2.5", 0..150));
        assert_eq!(started(&later).len(), 1);

        // A restart with the contacts of the previous run needs no learning
        let mut d = Detectors::new(&[rule(RuleKind::NewDestinations, 100)]).unwrap();
        d.resume([(ip("192.0.2.5"), ip("198.51.100.0"), at(-60))], []);
        assert_eq!(
            started(&d.evaluate(&scan(0, "192.0.2.66", 0..150))).len(),
            1
        );
    }

    #[test]
    fn a_port_scan_needs_many_ports_of_one_destination() {
        let mut d = detectors(&[rule(RuleKind::PortScan, 50)], 0);
        let ports = |src: &'static str, dst: &'static str, n: u16| {
            (1..=n)
                .map(|p| (src, dst, p, 1, 40))
                .collect::<Vec<(&str, &str, u16, u64, u64)>>()
        };
        let mut flows = ports("192.0.2.66", "192.0.2.80", 60);
        // 40 ports on each of two hosts are not a port scan of either
        flows.extend(ports("192.0.2.7", "192.0.2.80", 40));
        flows.extend(ports("192.0.2.7", "192.0.2.81", 40));
        let changes = d.evaluate(&window(0, &flows));
        let [finding] = started(&changes)[..] else {
            panic!("{changes:?}")
        };
        assert_eq!(finding.target.as_deref(), Some("192.0.2.80"));
        assert_eq!(finding.value, 60.0);
        assert_eq!(finding.dedup_key(), "flow:r:192.0.2.66:192.0.2.80");

        // What the scanned host answers is not a scan of the scanner
        let mut answers = window(1, &ports("192.0.2.80", "192.0.2.66", 60));
        answers.conversations = answers
            .conversations
            .into_iter()
            .map(|(c, t)| {
                let from_client = false;
                (Conversation { from_client, ..c }, t)
            })
            .collect();
        assert_eq!(started(&d.evaluate(&answers)).len(), 0);
    }

    #[test]
    fn rates_are_compared_with_what_the_source_usually_does() {
        let mut d = detectors(&[rule(RuleKind::ConnectionRate, 600)], 0);
        // A busy resolver from the first minute and a quiet desktop
        let usual = |minute| {
            window(
                minute,
                &[
                    ("192.0.2.53", "198.51.100.1", 53, 1000, 0),
                    ("192.0.2.10", "198.51.100.2", 443, 20, 0),
                ],
            )
        };
        for minute in 0..30 {
            assert_eq!(d.evaluate(&usual(minute)), vec![], "{minute}");
        }
        let mut busy = usual(30);
        for totals in busy.conversations.values_mut() {
            totals.flows *= 40; // resolver 40000 (40 times), desktop 800
        }
        let changes = d.evaluate(&busy);
        let found: Vec<(&str, f64, Option<f64>)> = started(&changes)
            .iter()
            .map(|f| (f.source.as_str(), f.value, f.usual))
            .collect();
        assert_eq!(
            found,
            [
                ("192.0.2.53", 40_000.0, Some(1000.0)),
                ("192.0.2.10", 800.0, Some(0.0)) // below the floor it is not tracked
            ]
        );
    }

    #[test]
    fn a_new_steady_level_becomes_the_usual_one() {
        let mut d = detectors(&[rule(RuleKind::Volume, 1000)], 60);
        let steady = |m| window(m, &[("192.0.2.9", "198.51.100.2", 873, 1, 5000)]);
        let mut minutes_active = 0;
        for minute in 60..120 {
            d.evaluate(&steady(minute));
            minutes_active += d.active();
        }
        // It is reported when it starts and stops being news in less than half an hour
        assert!((10..30).contains(&minutes_active), "{minutes_active}");
        assert_eq!(d.active(), 0);
    }

    #[test]
    fn noise_can_be_tuned_out() {
        let base = rule(RuleKind::NewDestinations, 100);
        let quiet = [
            FlowRule {
                ignore_sources: vec!["192.0.2.64/28".into()],
                ..base.clone()
            },
            FlowRule {
                ignore_destinations: vec!["198.51.0.0/16".into()],
                ..base.clone()
            },
            FlowRule {
                ignore_ports: vec![22],
                ..base.clone()
            },
            FlowRule {
                sources: vec!["203.0.113.0/24".into()],
                ..base.clone()
            },
            FlowRule {
                enabled: false,
                ..base.clone()
            },
            FlowRule {
                threshold: 151,
                ..base.clone()
            },
        ];
        for rule in quiet {
            let mut d = detectors(std::slice::from_ref(&rule), 20);
            let changes = d.evaluate(&scan(20, "192.0.2.66", 0..150));
            assert_eq!(changes, vec![], "{rule:?}");
        }
        let mut d = detectors(&[base], 20);
        assert_eq!(
            started(&d.evaluate(&scan(20, "192.0.2.66", 0..150))).len(),
            1
        );
    }

    #[test]
    fn findings_survive_a_restart_and_end_with_their_rule() {
        let mut d = detectors(&[rule(RuleKind::PortScan, 1)], 0);
        let flows = [("192.0.2.66", "192.0.2.80", 22, 1, 40)];
        let changes = d.evaluate(&window(0, &flows));
        let finding = started(&changes)[0].clone();

        let mut again = Detectors::new(&[rule(RuleKind::PortScan, 1)]).unwrap();
        again.resume([], [finding.clone()]);
        let changes = again.evaluate(&window(1, &flows));
        assert!(matches!(&changes[..], [Change::Continued(f)] if f.id == finding.id));

        let mut without_rule = Detectors::new(&[]).unwrap();
        without_rule.resume([], [finding]);
        let changes = without_rule.evaluate(&window(1, &flows));
        assert!(matches!(&changes[..], [Change::Ended(_)]));
    }

    #[test]
    fn memory_and_findings_are_bounded() {
        let mut d = detectors(&[rule(RuleKind::PortScan, 1)], 0);
        let sources: Vec<String> = (0..200).map(|i| format!("203.0.113.{i}")).collect();
        let flows: Vec<_> = sources
            .iter()
            .map(|s| (s.as_str(), "192.0.2.80", 22, 1, 40))
            .collect();
        assert_eq!(started(&d.evaluate(&window(0, &flows))).len(), MAX_STARTED);

        let mut d = detectors(&[rule(RuleKind::NewDestinations, 100)], 0);
        let contact = |i: u32| {
            (
                ip("192.0.2.5"),
                IpAddr::from((0x0a00_0000 + i).to_be_bytes()),
            )
        };
        d.resume(
            (0..MAX_KNOWN as u32 + 5).map(|i| {
                let (src, dst) = contact(i);
                (src, dst, at(-600) + Duration::seconds(i64::from(i / 1000)))
            }),
            [],
        );
        d.evaluate(&window(0, &[]));
        assert_eq!(d.known.len(), MAX_KNOWN * 9 / 10);
        // The oldest contacts are the ones forgotten
        assert!(!d.known.contains_key(&contact(0)));
        assert!(d.known.contains_key(&contact(MAX_KNOWN as u32)));
    }

    #[test]
    fn rules_are_validated() {
        validate(&default_rules()).unwrap();
        let ok = rule(RuleKind::Volume, 10);
        validate(std::slice::from_ref(&ok)).unwrap();
        for bad in [
            FlowRule {
                id: "with space".into(),
                ..ok.clone()
            },
            FlowRule {
                threshold: 0,
                ..ok.clone()
            },
            FlowRule {
                factor: f64::NAN,
                ..ok.clone()
            },
            FlowRule {
                factor: 0.5,
                ..ok.clone()
            },
            FlowRule {
                memory_hours: 0,
                ..ok.clone()
            },
            FlowRule {
                resolve_after_seconds: 0,
                ..ok.clone()
            },
            FlowRule {
                ignore_sources: vec!["10.0.0.0/33".into()],
                ..ok.clone()
            },
        ] {
            assert!(validate(std::slice::from_ref(&bad)).is_err(), "{bad:?}");
        }
        assert!(validate(&[ok.clone(), ok]).is_err(), "duplicate ids");
        // A misspelt option is an error, not a rule with its default
        let typo = "id: a\ntype: volume\nthreshold: 5\nignore_source: ['10.0.0.1']";
        assert!(yaml_serde::from_str::<FlowRule>(typo).is_err());
    }
}
