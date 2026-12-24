//! Probable causes of what fails (Objective 10), worked out from the stored checks, events and
//! topology. None is a fact until an operator confirms it.
//!
//! What fails at the same time and needs the same thing is one problem, and its cause is known:
//!
//! 1. `observed`: that thing fails its own checks too, and nothing that needs it worked
//!    meanwhile. What fails with no such thing behind it is its own cause.
//! 2. `correlated`: several of the things that need it failed at once and none of the others
//!    worked meanwhile, but nobody checks it, or its own checks are not enough to say that it was
//!    down. If they say that it worked, the problem is beyond it: the line of the provider, seen
//!    from the gateway.
//! 3. `change`: the network changed around the time when an incident began.
//!
//! The confidence of each kind has a range of its own ([`Basis::confidence`]), so what was seen
//! always comes before what was deduced.

use crate::incidents::{name_some, Incident, IncidentStore, SIMULTANEOUS};
use crate::mac;
use crate::timeline::{changes_between, Change};
use crate::topology::{Dependencies, TopologyEdge, TopologyNode, TopologyNodeType};
use crate::topology_store::TopologyStore;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Outages looked at: first those that still last, and then the nearest in time to what is asked
/// about.
const MAX_OUTAGES: usize = 1000;
/// What has not been checked for this long is not known to be still down.
const FORGOTTEN: Duration = Duration::hours(1);
/// Changes that may have to do with an incident: the ones recorded this long before it began...
const CHANGED_BEFORE: Duration = Duration::minutes(15);
/// ...or after, because discovery only looks every few minutes.
const CHANGED_AFTER: Duration = Duration::minutes(10);
/// Changes given as a possible cause of an incident, at most, and those they are chosen from.
const MAX_CHANGES: usize = 3;
const CHANGES_READ: i64 = 200;
/// Checks of different entities take this long to tell the same.
const SKEW: Duration = Duration::seconds(10);

/// What a hypothesis is based on.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    Observed,
    Correlated,
    Change,
}

impl Basis {
    /// From the lowest confidence of this basis to the highest, as `strength` goes from 0 to 1.
    fn confidence(self, strength: f64) -> f64 {
        let (lowest, highest) = match self {
            Basis::Observed => (0.6, 0.95),
            Basis::Correlated => (0.3, 0.55),
            Basis::Change => (0.1, 0.25),
        };
        let confidence = lowest + (highest - lowest) * strength.clamp(0.0, 1.0);
        (confidence * 100.0).round() / 100.0
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Basis::Observed => "observed",
            Basis::Correlated => "correlated",
            Basis::Change => "change",
        }
    }
}

/// What probably caused one or more outages.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Hypothesis {
    /// The same for the same cause and moment, however many times it is worked out
    pub id: String,
    pub basis: Basis,
    pub entity_id: String,
    pub entity_type: String,
    pub entity_label: String,
    pub summary: String,
    pub confidence: f64,
    pub evidence: Vec<HypothesisEvidence>,
    /// Everything it explains
    pub symptoms: Vec<Symptom>,
    pub started_at: DateTime<Utc>,
    /// `None` while it lasts
    pub ended_at: Option<DateTime<Utc>>,
    /// What an operator decided about it: `confirmed_by` is set and `confirmed` is not when it
    /// was rejected
    pub confirmed: bool,
    pub confirmed_by: Option<String>,
    pub confirmed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HypothesisEvidence {
    /// `own_check`, `dependents`, `order`, `dependencies` or `change`
    pub kind: String,
    pub detail: String,
    pub timestamp: DateTime<Utc>,
}

/// Something that failed because of the cause.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Symptom {
    pub entity_id: String,
    /// `None` when it is not a failed check (an anomaly, a threshold)
    pub protocol: Option<String>,
    pub error: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    /// How it depends on the cause
    pub dependency_path: Vec<DependencyLink>,
}

/// `from_entity_id` needs `to_entity_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DependencyLink {
    pub from_entity_id: String,
    pub to_entity_id: String,
    pub relationship: String,
    pub provenance: String,
    pub confidence: f64,
}

/// What probably caused the outages of a period.
#[derive(Debug, Clone, PartialEq)]
pub struct Analysis {
    /// First those of what still fails, and of those the surest
    pub hypotheses: Vec<Hypothesis>,
    /// There were more outages than can be looked at together ([`MAX_OUTAGES`])
    pub truncated: bool,
}

/// What probably caused an incident.
#[derive(Debug, Clone, PartialEq)]
pub struct IncidentAnalysis {
    /// When the entity began to fail, or when the incident was opened if no check of it failed
    pub began: DateTime<Utc>,
    /// Those that an operator confirmed, the others with the surest first, and the rejected ones
    pub hypotheses: Vec<Hypothesis>,
}

/// The causes of what failed between `from` and `to`, with the current topology.
pub async fn analyze(
    pool: &SqlitePool,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Analysis> {
    let (outages, truncated) = read_outages(pool, from, to, to).await?;
    let graph = TopologyStore::new(pool.clone()).graph().await?;
    let scene = Scene::new(pool, outages, graph, to);
    let problems = scene.problems().await?;
    let mut hypotheses: Vec<Hypothesis> = problems.iter().map(|p| scene.hypothesis(p)).collect();
    let ids: Vec<&str> = hypotheses.iter().map(|h| h.id.as_str()).collect();
    let decisions = IncidentStore::new(pool.clone())
        .decisions_about(&ids)
        .await?;
    for decision in decisions {
        if let Some(hypothesis) = hypotheses.iter_mut().find(|h| h.id == decision.id) {
            hypothesis.confirmed = decision.confirmed;
            hypothesis.confirmed_by = decision.confirmed_by;
            hypothesis.confirmed_at = decision.confirmed_at;
        }
    }
    surest_first(&mut hypotheses);
    hypotheses.sort_by_key(|h| h.ended_at.is_some());
    Ok(Analysis {
        hypotheses,
        truncated,
    })
}

/// The probable causes of an incident, with the topology of when it began. Those that an
/// operator confirmed or rejected are as they were then.
pub async fn of_incident(
    pool: &SqlitePool,
    incident: &Incident,
    now: DateTime<Utc>,
) -> Result<IncidentAnalysis> {
    let (entity, opened) = (&incident.entity_id, incident.created_at);
    let until = incident.resolved_at.or(incident.closed_at).unwrap_or(now);
    let (outages, _) = read_outages(pool, opened - CHANGED_BEFORE, until, opened).await?;
    // It takes several failures to open an incident, and a silence or the outage of something
    // else can hold it back for hours
    let failed = outages.iter().find(|o| o.is_of(entity, opened));
    let began = failed.map_or(opened, |outage| outage.started_at);
    let graph = TopologyStore::new(pool.clone()).graph_at(began).await?;
    let scene = Scene::new(pool, outages, graph, until);
    let mut hypotheses = scene.causes_of(entity, opened).await?;
    hypotheses.extend(scene.changes(entity, began).await?);
    surest_first(&mut hypotheses);

    let store = IncidentStore::new(pool.clone());
    let decisions = store.decisions(&incident.id).await?;
    hypotheses.retain(|h| decisions.iter().all(|decided| decided.id != h.id));
    let (confirmed, rejected): (Vec<_>, Vec<_>) = decisions.into_iter().partition(|d| d.confirmed);
    Ok(IncidentAnalysis {
        began,
        hypotheses: [confirmed, hypotheses, rejected].concat(),
    })
}

fn surest_first(hypotheses: &mut [Hypothesis]) {
    hypotheses.sort_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| b.started_at.cmp(&a.started_at))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// A period in which an entity was down, as its checks saw it.
#[derive(Debug, Clone)]
struct Outage {
    entity_id: String,
    entity_type: String,
    protocol: String,
    target: String,
    error: Option<String>,
    /// The last check that passed before it: it began at some moment between both
    last_ok_at: Option<DateTime<Utc>>,
    /// The first check that failed
    started_at: DateTime<Utc>,
    last_failed_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
}

impl Outage {
    /// Whether `entity` was down at some moment because of this outage.
    fn is_of(&self, entity: &str, at: DateTime<Utc>) -> bool {
        self.entity_id == entity
            && self.started_at <= at + SIMULTANEOUS
            && self.ended_at.is_none_or(|ended| ended + SIMULTANEOUS >= at)
    }

    /// Whether it may have begun before `other` did, and lasted until then.
    fn may_precede(&self, other: &Outage) -> bool {
        self.last_ok_at
            .is_none_or(|ok| ok <= other.started_at + SIMULTANEOUS)
            && self
                .ended_at
                .is_none_or(|ended| ended + SIMULTANEOUS >= other.started_at)
    }

    fn failure(&self) -> String {
        format!(
            "{} {}: {}",
            self.protocol,
            self.target,
            self.error.as_deref().unwrap_or("check failed")
        )
    }
}

/// What several outages have in common.
struct Problem {
    cause: Cause,
    /// Positions in [`Scene::outages`], the first to begin first
    symptoms: Vec<usize>,
}

enum Cause {
    /// A position in [`Scene::outages`]
    Outage(usize),
    /// Something that several of them need, or what is beyond it if its own checks say that it
    /// worked
    Shared(String, OwnChecks),
}

/// What the checks of something say about a moment when what needs it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnChecks {
    None,
    Passed,
    /// Some failed, of those that there were, and it was not confirmed as down
    Failed(i64, i64),
}

/// The outages of a period and what depends on what.
struct Scene<'a> {
    pool: &'a SqlitePool,
    until: DateTime<Utc>,
    outages: Vec<Outage>,
    nodes: HashMap<String, TopologyNode>,
    dependencies: Dependencies,
}

impl<'a> Scene<'a> {
    fn new(
        pool: &'a SqlitePool,
        outages: Vec<Outage>,
        (nodes, edges): (Vec<TopologyNode>, Vec<TopologyEdge>),
        until: DateTime<Utc>,
    ) -> Self {
        Self {
            pool,
            until,
            outages,
            nodes: nodes.into_iter().map(|n| (n.id.clone(), n)).collect(),
            dependencies: Dependencies::new(edges),
        }
    }

    /// For each outage, the outages that may have caused it, the nearest first.
    async fn causes(&self) -> Result<Vec<Vec<usize>>> {
        let mut of_entity: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, outage) in self.outages.iter().enumerate() {
            of_entity.entry(&outage.entity_id).or_default().push(i);
        }
        let mut harmless: HashMap<usize, bool> = HashMap::new();
        let mut causes = Vec::with_capacity(self.outages.len());
        for outage in &self.outages {
            let mut found = Vec::new();
            for id in self.dependencies.upstream(&outage.entity_id) {
                for &i in of_entity.get(id.as_str()).into_iter().flatten() {
                    let other = &self.outages[i];
                    if !other.may_precede(outage) {
                        continue;
                    }
                    let known = harmless.get(&i).copied();
                    let is_harmless = match known {
                        Some(known) => known,
                        None => self.harmless(i).await?,
                    };
                    harmless.insert(i, is_harmless);
                    if !is_harmless {
                        found.push(i);
                    }
                }
            }
            causes.push(found);
        }
        Ok(causes)
    }

    /// Whether something that needs what failed worked meanwhile. That is how a router that does
    /// not answer pings looks from behind it.
    async fn harmless(&self, outage: usize) -> Result<bool> {
        let outage = &self.outages[outage];
        let behind = self.dependencies.downstream(&outage.entity_id);
        self.worked(&behind, outage.started_at, outage.last_failed_at)
            .await
    }

    /// Whether any of these entities worked between the first and the last failure of an outage:
    /// it passed a check well after the first one, or it passed one and failed none.
    async fn worked(
        &self,
        entities: &[String],
        began: DateTime<Utc>,
        ended: DateTime<Utc>,
    ) -> Result<bool> {
        let passed = "SELECT 1 FROM check_results WHERE entity_id = d.value AND success = 1 \
                      AND observed_at > ? AND observed_at < ?";
        let failed = "SELECT 1 FROM check_results WHERE entity_id = d.value AND success = 0 \
                      AND observed_at > ? AND observed_at < ?";
        let sql = format!(
            "SELECT EXISTS (SELECT 1 FROM json_each(?) d \
                            WHERE EXISTS ({passed}) \
                               OR (EXISTS ({passed}) AND NOT EXISTS ({failed})))"
        );
        // Built from the constants above; values are bound
        Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(serde_json::to_string(entities)?)
            .bind((began + SIMULTANEOUS).to_rfc3339())
            .bind((ended - SKEW).to_rfc3339())
            .bind((began + SKEW).to_rfc3339())
            .bind((ended - SKEW).to_rfc3339())
            .bind((began - SIMULTANEOUS).to_rfc3339())
            .bind((ended + SIMULTANEOUS).to_rfc3339())
            .fetch_one(self.pool)
            .await?)
    }

    /// Groups the outages by what caused them. Every outage is in one problem.
    async fn problems(&self) -> Result<Vec<Problem>> {
        let causes = self.causes().await?;
        let mut explained: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for i in 0..self.outages.len() {
            let root = self.root(i, &causes);
            let symptoms = explained.entry(root).or_default();
            if root != i {
                symptoms.push(i);
            }
        }
        // What seems to fail on its own may share something, and then what each of them
        // explained comes from there too
        let mut problems = self.shared(explained.keys().copied()).await?;
        for problem in &mut problems {
            for i in problem.symptoms.clone() {
                problem
                    .symptoms
                    .extend(explained.remove(&i).into_iter().flatten());
            }
        }
        problems.extend(explained.into_iter().map(|(i, symptoms)| Problem {
            cause: Cause::Outage(i),
            symptoms,
        }));
        for problem in &mut problems {
            problem
                .symptoms
                .sort_by_key(|i| self.outages[*i].started_at);
        }
        Ok(problems)
    }

    /// Follows the causes of an outage up to one that has none.
    fn root(&self, outage: usize, causes: &[Vec<usize>]) -> usize {
        let mut at = outage;
        let mut seen = HashSet::from([outage]);
        while let Some(next) = causes[at]
            .iter()
            .copied()
            .filter(|i| !seen.contains(i))
            .min_by_key(|i| (!causes[*i].is_empty(), self.outages[*i].started_at))
        {
            seen.insert(next);
            at = next;
        }
        at
    }

    /// What the checks of `id` say about the time when what needs it failed.
    async fn own_checks(
        &self,
        id: &str,
        began: DateTime<Utc>,
        ended: DateTime<Utc>,
    ) -> Result<OwnChecks> {
        // How it was at first is enough
        let ended = ended.min(began + FORGOTTEN);
        let (passed_meanwhile, failed, all): (i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE success = 1 AND observed_at > ?2 AND observed_at < ?3), \
                    COUNT(*) FILTER (WHERE success = 0), COUNT(*) \
             FROM check_results WHERE entity_id = ?1 AND observed_at > ?4 AND observed_at < ?5",
        )
        .bind(id)
        .bind((began + SKEW).to_rfc3339())
        .bind((ended - SKEW).to_rfc3339())
        .bind((began - SIMULTANEOUS).to_rfc3339())
        .bind((ended + SIMULTANEOUS).to_rfc3339())
        .fetch_one(self.pool)
        .await?;
        Ok(match (failed, passed_meanwhile) {
            (0, 0) => OwnChecks::None,
            (0, _) => OwnChecks::Passed,
            _ => OwnChecks::Failed(failed, all),
        })
    }

    /// The groups of two or more of these outages that began at once and need the same thing,
    /// when that thing is not confirmed as down and nothing behind it worked meanwhile.
    async fn shared(&self, outages: impl Iterator<Item = usize>) -> Result<Vec<Problem>> {
        let mut behind: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for i in outages {
            for id in self.dependencies.upstream(&self.outages[i].entity_id) {
                behind.entry(id).or_default().push(i);
            }
        }
        behind.retain(|_, outages| outages.len() > 1);

        let mut candidates = Vec::new();
        for (id, mut outages) in behind {
            outages.sort_by_key(|i| self.outages[*i].started_at);
            for group in self.at_once(&outages) {
                let of = |i: &usize| &self.outages[*i];
                let entities: HashSet<&str> =
                    group.iter().map(|i| of(i).entity_id.as_str()).collect();
                // If it is the cause, it was down from the first failure until all had failed,
                // and at least for as long as all of them did
                let starts = group.iter().map(|i| of(i).started_at);
                let recovers = group.iter().map(|i| of(i).last_failed_at).min();
                let (Some(began), Some(ended)) = (starts.clone().min(), recovers.max(starts.max()))
                else {
                    continue;
                };
                let confirmed = self.outages.iter().any(|o| {
                    o.entity_id == id
                        && o.started_at <= ended + SIMULTANEOUS
                        && o.ended_at.is_none_or(|e| e + SIMULTANEOUS >= began)
                });
                if entities.len() < 2 || confirmed {
                    continue;
                }
                let own = self.own_checks(&id, began, ended).await?;
                let works = own == OwnChecks::Passed;
                let mut others = self.dependencies.downstream(&id);
                if works {
                    // On the way to it, what works says that the problem is farther
                    let needs = |entity: &&str| self.dependencies.upstream(entity);
                    let way: HashSet<String> = entities.iter().flat_map(needs).collect();
                    others.retain(|other| !way.contains(other));
                }
                if self.worked(&others, began, ended).await? {
                    continue;
                }
                let distance: usize = group
                    .iter()
                    .filter_map(|i| self.dependencies.path(&of(i).entity_id, &id))
                    .map(|path| path.len())
                    .sum();
                // The one that explains the most. Then, what may be down before what works: of
                // the former, the nearest, and of the latter, the farthest
                let (near, far) = if works { (0, distance) } else { (distance, 0) };
                let rank = (Reverse(group.len()), works, near, Reverse(far), id.clone());
                candidates.push((rank, own, group));
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let mut taken = HashSet::new();
        let mut problems = Vec::new();
        for ((.., id), own, group) in candidates {
            if group.iter().any(|i| taken.contains(i)) {
                continue;
            }
            taken.extend(group.iter().copied());
            problems.push(Problem {
                cause: Cause::Shared(id, own),
                symptoms: group,
            });
        }
        Ok(problems)
    }

    /// Splits outages, the first to begin first, into those that may have begun at the same time.
    fn at_once(&self, outages: &[usize]) -> Vec<Vec<usize>> {
        let mut groups: Vec<Vec<usize>> = Vec::new();
        for &i in outages {
            // The earliest moment at which it is known to have begun
            let outage = &self.outages[i];
            let earliest = outage.last_ok_at.unwrap_or(outage.started_at);
            let first = groups.last().and_then(|group| group.first());
            let together = first.is_some_and(|first| {
                let first = &self.outages[*first];
                earliest <= first.started_at + SIMULTANEOUS
                    && outage.started_at <= first.last_failed_at + SIMULTANEOUS
            });
            match groups.last_mut().filter(|_| together) {
                Some(group) => group.push(i),
                None => groups.push(vec![i]),
            }
        }
        groups
    }

    /// The problem behind an incident of `entity` opened at some moment.
    async fn causes_of(&self, entity: &str, opened: DateTime<Utc>) -> Result<Vec<Hypothesis>> {
        let problems = self.problems().await?;
        let failed = |id: &str| self.outages.iter().position(|o| o.is_of(id, opened));
        let about = |outage: usize| {
            problems.iter().find(|p| {
                p.symptoms.contains(&outage) || matches!(p.cause, Cause::Outage(i) if i == outage)
            })
        };
        if let Some(problem) = failed(entity).and_then(about) {
            return Ok(vec![self.hypothesis(problem)]);
        }
        // It has no failed check: an anomaly, a threshold. Was something it needs down?
        for id in self.dependencies.upstream(entity) {
            let Some(outage) = failed(&id) else {
                continue;
            };
            let Some(problem) = about(outage) else {
                continue;
            };
            if self.harmless(outage).await? {
                continue;
            }
            let mut hypothesis = self.hypothesis(problem);
            if hypothesis.symptoms.iter().all(|s| s.entity_id != entity) {
                hypothesis.symptoms.push(Symptom {
                    entity_id: entity.to_string(),
                    protocol: None,
                    error: None,
                    started_at: opened,
                    ended_at: None,
                    dependency_path: self.path(entity, &hypothesis.entity_id),
                });
            }
            return Ok(vec![hypothesis]);
        }
        Ok(Vec::new())
    }

    fn path(&self, from: &str, to: &str) -> Vec<DependencyLink> {
        let edges = self.dependencies.path(from, to).unwrap_or_default();
        edges
            .into_iter()
            .filter_map(|edge| {
                let (dependent, dependency) = edge.dependency()?;
                Some(DependencyLink {
                    from_entity_id: dependent.to_string(),
                    to_entity_id: dependency.to_string(),
                    relationship: edge.edge_type.to_string(),
                    provenance: edge.provenance.to_string(),
                    confidence: edge.confidence,
                })
            })
            .collect()
    }

    fn hypothesis(&self, problem: &Problem) -> Hypothesis {
        let cause = match &problem.cause {
            Cause::Outage(i) => self.outages[*i].entity_id.as_str(),
            Cause::Shared(id, _) => id.as_str(),
        };
        let symptoms: Vec<Symptom> = problem
            .symptoms
            .iter()
            .map(|i| &self.outages[*i])
            .map(|outage| Symptom {
                entity_id: outage.entity_id.clone(),
                protocol: Some(outage.protocol.clone()),
                error: outage.error.clone(),
                started_at: outage.started_at,
                ended_at: outage.ended_at,
                dependency_path: self.path(&outage.entity_id, cause),
            })
            .collect();
        match &problem.cause {
            Cause::Outage(i) => self.seen(&self.outages[*i], symptoms),
            Cause::Shared(_, own) => self.deduced(cause, *own, symptoms),
        }
    }

    /// The cause fails its own checks.
    fn seen(&self, outage: &Outage, symptoms: Vec<Symptom>) -> Hypothesis {
        let cause = &outage.entity_id;
        let names = distinct(&symptoms);
        let evidence = |kind: &str, detail: String, timestamp| HypothesisEvidence {
            kind: kind.to_string(),
            detail,
            timestamp,
        };
        let mut found = vec![evidence("own_check", outage.failure(), outage.started_at)];
        let mut strength = 0.7 * support(&symptoms);
        if let Some(first) = symptoms.iter().map(|s| s.started_at).min() {
            let detail = format!(
                "What needs it failed too, and nothing that needs it passed a check meanwhile: {}",
                name_some(&names)
            );
            found.push(evidence("dependents", detail, first));
            if outage.started_at <= first {
                strength += 0.15;
                let before = (first - outage.started_at).num_seconds();
                let detail = format!("It failed first, {before} s before the others");
                found.push(evidence("order", detail, outage.started_at));
            }
        }
        let needs = self.dependencies.upstream(cause);
        if !needs.is_empty() {
            strength += 0.15;
            let failed = |id: &&String| {
                let mut outages = self.outages.iter();
                outages.any(|o| &&o.entity_id == id && o.may_precede(outage))
            };
            let failed: Vec<&String> = needs.iter().filter(failed).collect();
            let detail = match failed.is_empty() {
                true => format!(
                    "Nothing it needs is known to have failed before: {}",
                    name_some(&needs)
                ),
                false => format!(
                    "Something behind what it needs worked, although its checks failed: {}",
                    name_some(&failed)
                ),
            };
            found.push(evidence("dependencies", detail, outage.started_at));
        }
        let summary = match (names.as_slice(), needs.is_empty()) {
            ([], true) => format!("{cause} fails, and what it needs is not known"),
            ([], false) => format!("{cause} fails on its own"),
            ([one], _) => format!("{cause} is down, and so is what needs it: {one}"),
            (many, _) => format!(
                "{cause} is down, and so are the {} that need it",
                many.len()
            ),
        };
        let when = (outage.started_at, outage.ended_at);
        self.build(
            Basis::Observed,
            cause,
            summary,
            strength,
            found,
            symptoms,
            when,
        )
    }

    /// What needs the cause fails, and the cause is not confirmed as down.
    fn deduced(&self, cause: &str, own: OwnChecks, symptoms: Vec<Symptom>) -> Hypothesis {
        let started_at = symptoms.iter().map(|s| s.started_at).min();
        let started_at = started_at.unwrap_or(self.until);
        let lasts = symptoms.iter().any(|s| s.ended_at.is_none());
        let ended_at = symptoms.iter().filter_map(|s| s.ended_at).max();
        let names = distinct(&symptoms);
        let (many, some) = (names.len(), name_some(&names));
        let works = own == OwnChecks::Passed;
        let summary = match works {
            true => format!(
                "What is beyond {cause} may be down: it works, and the {many} that need it \
                 failed at once"
            ),
            false => format!("{cause} may be down: the {many} that need it failed at once"),
        };
        let own = match own {
            OwnChecks::None => "It has no check that says how it was".to_string(),
            OwnChecks::Passed => "It passed its own checks meanwhile".to_string(),
            OwnChecks::Failed(failed, all) => format!(
                "It failed {failed} of its own {all} checks around then, which is not enough to \
                 say that it was down"
            ),
        };
        let evidence = |kind: &str, detail: String| HypothesisEvidence {
            kind: kind.to_string(),
            detail,
            timestamp: started_at,
        };
        let evidence = vec![
            evidence("own_check", own),
            evidence(
                "dependents",
                format!("They failed at once, and nothing that needs it passed a check meanwhile: {some}"),
            ),
        ];
        let strength = support(&symptoms) * if works { 0.7 } else { 1.0 };
        let when = (started_at, ended_at.filter(|_| !lasts));
        self.build(
            Basis::Correlated,
            cause,
            summary,
            strength,
            evidence,
            symptoms,
            when,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        &self,
        basis: Basis,
        entity: &str,
        summary: String,
        strength: f64,
        evidence: Vec<HypothesisEvidence>,
        symptoms: Vec<Symptom>,
        (started_at, ended_at): (DateTime<Utc>, Option<DateTime<Utc>>),
    ) -> Hypothesis {
        let node = self.nodes.get(entity);
        let checked = self.outages.iter().find(|o| o.entity_id == entity);
        // Viewers read it. The address of an IPv6 gateway is what its checks are called by
        let label = node
            .filter(|n| n.node_type == TopologyNodeType::Gateway || !mac::reveals_mac(&n.label))
            .map_or(entity, |n| &n.label);
        Hypothesis {
            id: identifier(&[basis.as_str(), entity, &started_at.to_rfc3339()]),
            basis,
            entity_id: entity.to_string(),
            entity_type: match (node, checked) {
                (Some(node), _) => node.node_type.to_string(),
                (None, Some(outage)) => outage.entity_type.to_lowercase(),
                (None, None) => "unknown".to_string(),
            },
            entity_label: label.to_string(),
            summary,
            confidence: basis.confidence(strength),
            evidence,
            symptoms,
            started_at,
            ended_at,
            confirmed: false,
            confirmed_by: None,
            confirmed_at: None,
        }
    }

    /// The changes of the network around the moment when an incident of `entity` began, first
    /// the ones that name it or something it needs.
    async fn changes(&self, entity: &str, began: DateTime<Utc>) -> Result<Vec<Hypothesis>> {
        let (from, to) = (began - CHANGED_BEFORE, began + CHANGED_AFTER);
        let mut names = vec![entity.to_string()];
        names.extend(self.dependencies.upstream(entity));
        let labels: Vec<String> = names
            .iter()
            .filter_map(|id| Some(self.nodes.get(id)?.label.clone()))
            .collect();
        names.extend(labels);
        names.sort();
        names.dedup();

        let mut found: Vec<(bool, Duration, Change)> = Vec::new();
        for change in changes_between(self.pool, from, to, CHANGES_READ).await? {
            let related = names.iter().any(|name| change.mentions(name));
            // Visitors come and go all the time
            if related || !change.minor {
                found.push((!related, (change.at - began).abs(), change));
            }
        }
        found.sort_by_key(|(unrelated, distance, _)| (*unrelated, *distance));
        Ok(found
            .into_iter()
            .take(MAX_CHANGES)
            .map(|(unrelated, distance, change)| {
                let minutes = distance.num_minutes();
                let when = match change.at <= began {
                    true => format!("{minutes} min before"),
                    false => format!("{minutes} min after, when discovery looked"),
                };
                let near =
                    1.0 - distance.num_seconds() as f64 / CHANGED_BEFORE.num_seconds() as f64;
                let strength = 0.4 * near.max(0.0) + if unrelated { 0.0 } else { 0.6 };
                let evidence = vec![HypothesisEvidence {
                    kind: "change".to_string(),
                    detail: change.detail.clone(),
                    timestamp: change.at,
                }];
                let summary = format!("The network changed ({}) {when}", change.event_type);
                Hypothesis {
                    id: identifier(&[Basis::Change.as_str(), &change.event_id]),
                    ..self.build(
                        Basis::Change,
                        &change.entity_id,
                        summary,
                        strength,
                        evidence,
                        Vec::new(),
                        (change.at, Some(change.at)),
                    )
                }
            })
            .collect())
    }
}

/// Each entity once, the first to fail first.
fn distinct(symptoms: &[Symptom]) -> Vec<&str> {
    let mut seen = HashSet::new();
    let ids = symptoms.iter().map(|s| s.entity_id.as_str());
    ids.filter(|id| seen.insert(*id)).collect()
}

/// How much what failed behind a cause says about it, from 0 to 1. Each entity halves the doubt,
/// or less if it is not certain that it depends on the cause.
fn support(symptoms: &[Symptom]) -> f64 {
    let mut seen = HashSet::new();
    let doubt: f64 = symptoms
        .iter()
        .filter(|s| seen.insert(s.entity_id.as_str()))
        .map(|s| {
            let links = s.dependency_path.iter().map(|link| link.confidence);
            1.0 - 0.5 * links.product::<f64>().clamp(0.0, 1.0)
        })
        .product();
    1.0 - doubt
}

fn identifier(parts: &[&str]) -> String {
    let digest = Sha256::digest(parts.join("|"));
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// The confirmed outages of a period, also those that began before it, the last ones first. If
/// there are more than [`MAX_OUTAGES`], which it also says, those that are farther from `about`
/// and are over are left out.
async fn read_outages(
    pool: &SqlitePool,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    about: DateTime<Utc>,
) -> Result<(Vec<Outage>, bool)> {
    #[derive(sqlx::FromRow)]
    struct Row {
        entity_id: String,
        entity_type: String,
        protocol: String,
        target: String,
        error: Option<String>,
        confirmed_at: String,
        last_ok_at: Option<String>,
        recovery: Option<String>,
        last_check_at: String,
    }
    let forgotten = until - FORGOTTEN;
    // The state changes of the period, and the one that was in force when it began
    let mut rows: Vec<Row> = sqlx::query_as(
        "WITH found AS ( \
             SELECT d.entity_id, d.entity_type, d.protocol, d.target, d.error, \
                    d.observed_at AS confirmed_at, \
                    (SELECT MIN(observed_at) FROM check_results \
                     WHERE entity_id = d.entity_id AND last_state_change = 1 AND success = 1 \
                       AND observed_at > d.observed_at AND observed_at <= ?2) AS recovery, \
                    (SELECT MAX(observed_at) FROM check_results \
                     WHERE entity_id = d.entity_id AND observed_at <= ?2) AS last_check_at \
             FROM check_results d INDEXED BY idx_check_results_state_changes \
             WHERE d.last_state_change = 1 AND d.success = 0 AND d.observed_at <= ?2 \
               AND d.observed_at >= COALESCE((SELECT MAX(observed_at) FROM check_results \
                                              WHERE entity_id = d.entity_id \
                                                AND last_state_change = 1 \
                                                AND observed_at < ?1), ?1) \
             ORDER BY recovery IS NULL AND last_check_at >= ?3 DESC, \
                      ABS(julianday(d.observed_at) - julianday(?4)) LIMIT ?5) \
         SELECT found.*, \
                (SELECT observed_at FROM check_results \
                 WHERE entity_id = found.entity_id AND success = 1 \
                   AND observed_at < found.confirmed_at \
                 ORDER BY observed_at DESC LIMIT 1) AS last_ok_at \
         FROM found",
    )
    .bind(from.to_rfc3339())
    .bind(until.to_rfc3339())
    .bind(forgotten.to_rfc3339())
    .bind(about.to_rfc3339())
    .bind(MAX_OUTAGES as i64 + 1)
    .fetch_all(pool)
    .await?;
    let truncated = rows.len() > MAX_OUTAGES;
    rows.truncate(MAX_OUTAGES);
    let mut outages = Vec::with_capacity(rows.len());
    for row in rows {
        // The rest of its period: the first and the last failure
        let failure = "FROM check_results WHERE entity_id = ?1 AND success = 0 \
                       AND observed_at > ?2 AND observed_at <= ?3";
        let sql = format!(
            "SELECT (SELECT MIN(observed_at) {failure}), (SELECT MAX(observed_at) {failure})"
        );
        // Built from the constant above; values are bound
        let (started_at, last_failed_at): (Option<String>, Option<String>) =
            sqlx::query_as(sqlx::AssertSqlSafe(sql))
                .bind(&row.entity_id)
                .bind(row.last_ok_at.as_deref().unwrap_or_default())
                .bind(row.recovery.as_ref().unwrap_or(&row.last_check_at))
                .fetch_one(pool)
                .await?;
        let last_failed_at: DateTime<Utc> = last_failed_at
            .as_ref()
            .unwrap_or(&row.confirmed_at)
            .parse()?;
        let ended_at = match &row.recovery {
            Some(recovery) => Some(recovery.parse()?),
            // It stopped being checked: nobody knows how it is
            None if last_failed_at < forgotten => Some(last_failed_at),
            None => None,
        };
        if ended_at.is_some_and(|ended: DateTime<Utc>| ended < from) {
            continue;
        }
        outages.push(Outage {
            entity_id: row.entity_id,
            entity_type: row.entity_type,
            protocol: row.protocol,
            target: row.target,
            error: row.error,
            last_ok_at: row.last_ok_at.map(|at| at.parse()).transpose()?,
            started_at: started_at.as_ref().unwrap_or(&row.confirmed_at).parse()?,
            last_failed_at,
            ended_at,
        });
    }
    outages.sort_by_key(|outage| Reverse(outage.started_at));
    Ok((outages, truncated))
}
