//! What the bot shows: how everything is, the incidents, what is checked and what has happened.
//! The other lists are in `reports.rs`, and what it does in `actions.rs`.

use super::buttons::{About, Action, Ask, Key};
use super::reports::LastCapacity;
use crate::config::Config;
use crate::incidents::{Incident, IncidentState, IncidentStore};
use crate::mac::reveals_mac;
use crate::metrics::AppMetrics;
use crate::notifications::NotificationManager;
use crate::overview::{EntityStatus, Health, Overview};
use crate::root_cause::{self, Basis, Hypothesis};
use crate::silences::{EntityLabels, Silence};
use crate::slo::{compute_slo, SloQuery, SloReport};
use crate::storage::Storage;
use crate::telegram_api::{Button, Keyboard, Message};
use crate::telegram_text::{
    actor_name, clip, count, escape, field, lasted, number, percent, severity_icon, severity_name,
    state_name, type_name, Clock, Page,
};
use crate::timeline::{self, Period, Timeline, TimelineEntry};
use crate::topology::{Dependencies, NodeState, TopologyEdge, TopologyNode};
use crate::topology_store::TopologyStore;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::ops::Range;
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Things of a list in one message: what a phone shows without getting lost.
const PER_PAGE: usize = 8;
/// Entries of the history in one message.
const HISTORY_PER_PAGE: usize = 12;
/// Entries of each kind that are read for the history.
const HISTORY_LIMIT: i64 = 200;
/// Names in a line. Of the others it says how many there are.
const NAMES: usize = 6;

/// What to answer: a message, a notice over the chat, or both.
#[derive(Debug, Default)]
pub(super) struct Reply {
    pub(super) message: Option<Message>,
    /// Plain text, of up to 200 characters
    pub(super) notice: Option<String>,
}

impl Reply {
    pub(super) fn notice(text: impl Into<String>) -> Self {
        Self {
            message: None,
            notice: Some(text.into()),
        }
    }

    pub(super) fn with_notice(mut self, text: impl Into<String>) -> Self {
        self.notice = Some(text.into());
        self
    }
}

/// Which part of a list goes in a message.
pub(super) struct Paging {
    page: usize,
    pages: usize,
    per_page: usize,
    total: usize,
}

impl Paging {
    pub(super) fn new(page: u16, per_page: usize, total: usize) -> Self {
        let pages = total.div_ceil(per_page).max(1);
        Self {
            // The list can be shorter than when the button was made
            page: usize::from(page).min(pages - 1),
            pages,
            per_page,
            total,
        }
    }

    pub(super) fn range(&self) -> Range<usize> {
        let start = self.page * self.per_page;
        start..(start + self.per_page).min(self.total)
    }

    /// The page it is, for a button that writes it again.
    pub(super) fn number(&self) -> u16 {
        u16::try_from(self.page).unwrap_or(u16::MAX)
    }

    /// `◀️ 2/5 ▶️`, if there is more than one page.
    pub(super) fn row(&self, ask: impl Fn(u16) -> Ask) -> Vec<Button> {
        if self.pages == 1 {
            return Vec::new();
        }
        let ask = |page: usize| ask(u16::try_from(page).unwrap_or(u16::MAX));
        let mut row = Vec::new();
        if self.page > 0 {
            row.push(ask(self.page - 1).button("◀️"));
        }
        row.push(ask(self.page).button(format!("{}/{}", self.page + 1, self.pages)));
        if self.page + 1 < self.pages {
            row.push(ask(self.page + 1).button("▶️"));
        }
        row
    }
}

/// Buttons in rows of two.
pub(super) fn in_pairs(buttons: Vec<Button>) -> Keyboard {
    buttons.chunks(2).map(<[Button]>::to_vec).collect()
}

/// Something that somebody can ask about: what is checked, what has given trouble and what is in
/// the topology.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Subject {
    pub(super) id: String,
    pub(super) entity_type: String,
    /// What it is called, if it is not its id
    name: Option<String>,
    /// Where its check goes
    target: Option<String>,
}

impl Subject {
    pub(super) fn called(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }
}

/// What the configuration calls something, or its id.
pub(super) fn called(entity: &EntityStatus) -> &str {
    entity.name.as_deref().unwrap_or(&entity.id)
}

pub(super) fn health_icon(health: Health) -> &'static str {
    match health {
        Health::Down => "🔴",
        Health::Failing => "🟠",
        Health::Recovering | Health::Degraded => "🟡",
        Health::Unknown => "⚪",
        Health::Up => "🟢",
    }
}

pub(super) fn health_name(health: Health) -> &'static str {
    match health {
        Health::Down => "caído",
        Health::Failing => "está fallando",
        Health::Recovering => "se está recuperando",
        Health::Degraded => "responde, con una incidencia abierta",
        Health::Unknown => "sin datos recientes",
        Health::Up => "bien",
    }
}

/// What there is and what depends on what, as `TopologyStore` returns it.
type Graph = (Vec<TopologyNode>, Vec<TopologyEdge>);

/// How everything is and how it is connected.
pub(super) struct Scene {
    pub(super) overview: Overview,
    pub(super) graph: Graph,
}

impl Scene {
    fn node(&self, id: &str) -> Option<&TopologyNode> {
        self.graph.0.iter().find(|node| node.id == id)
    }

    /// Everything that can be asked about, what is checked first.
    pub(super) fn subjects(&self) -> Vec<Subject> {
        let checked = self.overview.entities.iter().map(|entity| Subject {
            id: entity.id.clone(),
            entity_type: entity.entity_type.clone(),
            name: entity.name.clone(),
            target: Some(entity.target.clone()),
        });
        let plain = |id: &str, entity_type: &str| Subject {
            id: id.to_string(),
            entity_type: entity_type.to_string(),
            name: None,
            target: None,
        };
        let incidents = self.overview.incidents.iter();
        let troubled = incidents.map(|i| plain(&i.entity_id, &i.entity_type));
        let anomalies = self.overview.anomalies.iter();
        let unusual = anomalies.map(|a| plain(&a.entity_id, &a.entity_type));
        let nodes = self.graph.0.iter().map(|node| Subject {
            // The label can be what a device says of itself
            name: Some(node.label.clone()).filter(|l| *l != node.id && !reveals_mac(l)),
            ..plain(&node.id, &node.node_type.to_string())
        });
        let mut seen = HashSet::new();
        let all = checked.chain(troubled).chain(unusual).chain(nodes);
        all.filter(|subject| seen.insert(subject.id.clone()))
            .collect()
    }

    /// What an entity is called, with how it is if it is checked.
    fn told(&self, id: &str) -> String {
        match (self.overview.entity(id), self.node(id)) {
            (Some(entity), _) => {
                let icon = health_icon(entity.health);
                format!("{icon} {}", field(called(entity), 60))
            }
            (None, Some(node)) if !reveals_mac(&node.label) => field(&node.label, 60),
            _ => field(id, 60),
        }
    }

    /// The first ones and how many more there are.
    fn told_all(&self, ids: &[String]) -> String {
        let mut told: Vec<String> = ids.iter().take(NAMES).map(|id| self.told(id)).collect();
        if ids.len() > NAMES {
            told.push(format!("y {} más", ids.len() - NAMES));
        }
        told.join(", ")
    }
}

/// The names of something, in lower case.
fn known_as(subject: &Subject) -> Vec<String> {
    let names = [Some(&subject.id), subject.name.as_ref()];
    let names = names.into_iter().flatten();
    names.map(|name| name.to_lowercase()).collect()
}

/// What is called like a text, or else what has it in its name or in its address.
fn called_like<'a>(subjects: &'a [Subject], text: &str) -> Vec<&'a Subject> {
    let text = text.trim().to_lowercase();
    if text.is_empty() {
        return Vec::new();
    }
    let equal = subjects.iter().filter(|s| known_as(s).contains(&text));
    let equal: Vec<&Subject> = equal.collect();
    if !equal.is_empty() {
        return equal;
    }
    let inside = subjects.iter().filter(|s| {
        let target = s.target.as_ref().map(|target| target.to_lowercase());
        let mut known = known_as(s).into_iter().chain(target);
        known.any(|name| name.contains(&text))
    });
    inside.collect()
}

/// What a sentence names.
pub(super) fn mentioned<'a>(subjects: &'a [Subject], text: &str) -> Vec<&'a Subject> {
    let text = text.to_lowercase();
    let named = |s: &&Subject| known_as(s).iter().any(|name| names(&text, name));
    subjects.iter().filter(named).collect()
}

/// What a text is about: what is called like it, or else what it names.
fn find<'a>(subjects: &'a [Subject], text: &str) -> Vec<&'a Subject> {
    let called = called_like(subjects, text);
    match called.is_empty() {
        true => mentioned(subjects, text),
        false => called,
    }
}

/// Whether a sentence has a name as a word of its own.
fn names(sentence: &str, name: &str) -> bool {
    let part_of_name = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_');
    // One letter says nothing: `a` is in any sentence
    name.chars().count() > 1
        && sentence.match_indices(name).any(|(at, found)| {
            let before = sentence[..at].chars().next_back();
            let after = sentence[at + found.len()..].chars().next();
            !before.is_some_and(part_of_name) && !after.is_some_and(part_of_name)
        })
}

/// Who reads what the screens say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reader {
    /// The chat, which can have a model to ask (`assistant`)
    Chat { asks: bool },
    /// The model: what somebody did matters, and not who
    Model,
}

pub(super) struct Screens {
    pub(super) config: Arc<Config>,
    pub(super) storage: Arc<Storage>,
    pub(super) metrics: Arc<AppMetrics>,
    pub(super) notifications: Arc<NotificationManager>,
    pub(super) clock: Clock,
    pub(super) labels: EntityLabels,
    /// Held while something is silenced, not to do it twice
    pub(super) silencing: Mutex<()>,
    /// The same one for all who read the same database
    pub(super) last_capacity: LastCapacity,
    pub(super) reader: Reader,
}

impl Screens {
    pub(super) fn new(
        config: Arc<Config>,
        storage: Arc<Storage>,
        metrics: Arc<AppMetrics>,
        notifications: Arc<NotificationManager>,
        reader: Reader,
    ) -> Self {
        Self {
            reader,
            clock: config.telegram.clock(),
            labels: EntityLabels::from_config(&config),
            silencing: Mutex::default(),
            last_capacity: LastCapacity::default(),
            config,
            storage,
            metrics,
            notifications,
        }
    }

    /// The same screens for another reader.
    pub(super) fn read_by(&self, reader: Reader) -> Self {
        let other = Self::new(
            self.config.clone(),
            self.storage.clone(),
            self.metrics.clone(),
            self.notifications.clone(),
            reader,
        );
        Self {
            last_capacity: self.last_capacity.clone(),
            ..other
        }
    }

    pub(super) fn pool(&self) -> &SqlitePool {
        &self.storage.pool
    }

    pub(super) fn can_act(&self) -> bool {
        self.config.telegram_bot.actions_enabled
    }

    /// `actor` is who asks, for what is going to have their name.
    pub(super) async fn answer(&self, ask: Ask, actor: &str) -> Result<Reply> {
        match ask {
            Ask::Summary => self.summary().await,
            Ask::Incidents { all, page } => self.incidents(all, page).await,
            Ask::Incident(id) => self.incident(id).await,
            Ask::Causes(id) => self.causes(id).await,
            Ask::Elements { all, page } => self.elements(all, page).await,
            Ask::Element(key) => self.element(&key).await,
            Ask::History(about, page) => self.history(about, page).await,
            Ask::Slo(page) => self.slo(page).await,
            Ask::Anomalies(page) => self.anomalies(page).await,
            Ask::Capacity => self.capacity().await,
            Ask::Silences(page) => self.silences(page).await,
            Ask::Sites => self.sites().await,
            Ask::Inventory(page) => self.inventory(page).await,
            Ask::Netwatch => self.netwatch().await,
            Ask::Table(table, page) => self.table(table, page, None).await,
            // It is not a screen: `Desk::consult` attends it
            Ask::Explain(_) => Ok(Reply::default()),
            Ask::Do(action) => self.act(action, actor).await,
        }
    }

    /// A message that says when it was written, with a button to write it again and another one to
    /// go back to the beginning below its own.
    pub(super) fn screen(&self, page: Page, mut rows: Keyboard, again: Ask) -> Reply {
        let (local, zone) = self.clock.local(Utc::now());
        let written = format!("{} {}", local.format("%d/%m %H:%M:%S"), escape(&zone));
        let mut last = Vec::new();
        if again != Ask::Summary {
            last.push(Ask::Summary.button("⬅️ Menú"));
        }
        last.push(again.button("🔄 Actualizar"));
        rows.push(last);
        rows.retain(|row| !row.is_empty());
        let text = page.finish_with(&format!("<i>{written}</i>"));
        Reply {
            message: Some(Message::html(text).with_keyboard(rows)),
            notice: None,
        }
    }

    /// A message that is over once a button is pressed.
    pub(super) fn question(&self, page: Page, rows: Keyboard) -> Reply {
        Reply {
            message: Some(Message::html(page.finish()).with_keyboard(rows)),
            notice: None,
        }
    }

    pub(super) async fn overview(&self, now: DateTime<Utc>) -> Result<Overview> {
        Overview::read(self.pool(), &self.config, now).await
    }

    pub(super) async fn scene(&self) -> Result<Scene> {
        Ok(Scene {
            overview: self.overview(Utc::now()).await?,
            graph: TopologyStore::new(self.pool().clone()).graph().await?,
        })
    }

    /// What a button is about, if it is still known.
    pub(super) async fn subject(&self, scene: &Scene, key: &Key) -> Result<Option<Subject>> {
        let known = scene
            .subjects()
            .into_iter()
            .find(|s| Key::of(&s.id) == *key);
        if known.is_some() {
            return Ok(known);
        }
        // It is no longer checked, but it has a past
        let past: Vec<(String, String)> =
            sqlx::query_as("SELECT DISTINCT entity_id, entity_type FROM incidents")
                .fetch_all(self.pool())
                .await?;
        let past = past.into_iter().find(|(id, _)| Key::of(id) == *key);
        Ok(past.map(|(id, entity_type)| Subject {
            id,
            entity_type,
            name: None,
            target: None,
        }))
    }

    // --- How everything is ---

    async fn summary(&self) -> Result<Reply> {
        let overview = self.overview(Utc::now()).await?;
        let mut page = Page::default();
        self.glance(&mut page, &overview);
        let troubled = overview.troubled().take(NAMES).map(|entity| {
            let icon = health_icon(entity.health);
            let text = format!("{icon} {}", clip(called(entity), 28));
            Ask::Element(Key::of(&entity.id)).button(text)
        });
        let mut rows = in_pairs(troubled.collect());
        rows.push(self.explain(None));
        rows.extend(self.menu(&overview));
        Ok(self.screen(page, rows, Ask::Summary))
    }

    /// The button to the model, if there is one.
    fn explain(&self, about: Option<About>) -> Vec<Button> {
        let explain = |about| Ask::Explain(about).button_apart("🤖 Explícamelo");
        let asks = self.reader == Reader::Chat { asks: true };
        asks.then(|| explain(about)).into_iter().collect()
    }

    /// That the database takes nothing, if it is so: whatever else is known is from before.
    pub(super) fn blind(&self, overview: &Overview) -> Option<[String; 3]> {
        let trouble = self.storage.trouble()?;
        let since = self.clock.since(trouble.since, overview.now);
        Some([
            format!("🚨 <b>No puedo guardar nada</b> {since}"),
            field(&trouble.error, 300),
            "Lo que sigue es de antes".to_string(),
        ])
    }

    /// How everything is, what has problems and what else there is to know.
    pub(super) fn glance(&self, page: &mut Page, overview: &Overview) {
        if let Some(lines) = self.blind(overview) {
            for line in lines {
                page.line(line);
            }
            page.blank();
        }
        page.line(headline(overview));
        let troubled = overview.troubled().count();
        if troubled > 0 {
            page.blank();
        }
        for entity in overview.troubled().take(PER_PAGE) {
            page.line(self.told(entity, overview.now));
        }
        if troubled > PER_PAGE {
            page.line(format!("… y {} más", troubled - PER_PAGE));
        }
        let facts = self.facts(overview);
        if !facts.is_empty() {
            page.blank();
        }
        for fact in facts {
            page.line(fact);
        }
    }

    /// What else there is to know, besides how the elements are.
    pub(super) fn facts(&self, overview: &Overview) -> Vec<String> {
        let mut facts = Vec::new();
        let incidents = &overview.incidents;
        if !incidents.is_empty() {
            let of = |wanted: IncidentState| incidents.iter().filter(move |i| i.state == wanted);
            let critical = incidents
                .iter()
                .filter(|i| severity_icon(i.severity) == "🔴");
            let open = count(
                incidents.len(),
                "incidencia abierta",
                "incidencias abiertas",
            );
            let mut fact = format!("🚨 {open}");
            let details = [
                (critical.count(), "crítica", "críticas"),
                (
                    of(IncidentState::Open).count(),
                    "sin atender",
                    "sin atender",
                ),
            ];
            let details = details.into_iter().filter(|(n, ..)| *n > 0);
            let details: Vec<String> = details.map(|(n, one, many)| count(n, one, many)).collect();
            if !details.is_empty() {
                fact.push_str(&format!(" ({})", details.join(", ")));
            }
            facts.push(fact);
        }
        if !overview.anomalies.is_empty() {
            let anomalies = count(overview.anomalies.len(), "anomalía", "anomalías");
            facts.push(format!("📈 {anomalies} en las latencias"));
        }
        if !overview.silences.is_empty() {
            let silences = count(overview.silences.len(), "silencio", "silencios");
            facts.push(format!("🔕 {silences} en vigor"));
        }
        if !overview.failing_jobs.is_empty() {
            let jobs = field(&overview.failing_jobs.join(", "), 200);
            facts.push(format!("⚙️ Fallan trabajos de Netwatch: {jobs}"));
        }
        let silent = overview.silent_agents().map(|agent| agent.site_id.as_str());
        let silent: Vec<&str> = silent.collect();
        if !silent.is_empty() {
            let sites = field(&silent.join(", "), 200);
            facts.push(format!("🛰️ Sin noticias de otros sitios: {sites}"));
        }
        facts
    }

    /// The buttons to everything else.
    fn menu(&self, overview: &Overview) -> Keyboard {
        let counted = |text: &str, n: usize| match n {
            0 => text.to_string(),
            n => format!("{text} ({n})"),
        };
        let incidents = counted("🚨 Incidencias", overview.incidents.len());
        let elements = counted("🖥️ Elementos", overview.entities.len());
        let anomalies = counted("📈 Anomalías", overview.anomalies.len());
        let silences = counted("🔕 Silencios", overview.silences.len());
        let page = 0;
        let mut buttons = vec![
            Ask::Incidents { all: false, page }.button(incidents),
            Ask::Elements { all: true, page }.button(elements),
            Ask::History(None, page).button("🕓 Historial"),
            Ask::Slo(page).button("🎯 SLO"),
            Ask::Anomalies(page).button(anomalies),
            Ask::Silences(page).button(silences),
            Ask::Capacity.button("📊 Capacidad"),
            Ask::Inventory(page).button("🧾 Inventario"),
            Ask::Netwatch.button("⚙️ Netwatch"),
        ];
        if self.config.collector.enabled {
            buttons.push(Ask::Sites.button("🛰️ Sitios"));
        }
        in_pairs(buttons)
    }

    /// `🔴 web · caído desde las 13:50 (15 min)`, and why.
    fn told(&self, entity: &EntityStatus, now: DateTime<Utc>) -> String {
        let mut told = format!(
            "{} <b>{}</b> · {}",
            health_icon(entity.health),
            field(called(entity), 100),
            health_name(entity.health)
        );
        let failing = entity.is_failing();
        if let Some(since) = entity.since.filter(|_| failing) {
            told.push_str(&format!(" {}", self.clock.since(since, now)));
        }
        if entity.silenced {
            told.push_str(" · 🔕");
        }
        if let Some(error) = entity.error.as_ref().filter(|_| failing) {
            told.push_str(&format!("\n   <i>{}</i>", field(error, 160)));
        }
        told
    }

    // --- The incidents ---

    async fn incidents(&self, all: bool, page: u16) -> Result<Reply> {
        let store = IncidentStore::new(self.pool().clone());
        let (listed, paging) = match all {
            false => {
                let mut active = store.list_active().await?;
                let paging = Paging::new(page, PER_PAGE, active.len());
                (active.drain(paging.range()).collect(), paging)
            }
            true => {
                let (_, total) = store.list_filtered(None, None, 1, 0).await?;
                let paging = Paging::new(page, PER_PAGE, usize::try_from(total)?);
                let first = u32::try_from(paging.range().start)?;
                let rows = PER_PAGE as u32;
                let (listed, _) = store.list_filtered(None, None, rows, first).await?;
                (listed, paging)
            }
        };
        let total = paging.total;
        let mut text = Page::new(match (all, total) {
            (false, 0) => "✅ <b>No hay incidencias abiertas</b>".to_string(),
            (false, _) => format!("🚨 <b>Incidencias abiertas</b> ({total})"),
            (true, 0) => "✅ <b>Nunca ha habido incidencias</b>".to_string(),
            (true, _) => format!("🗂️ <b>Todas las incidencias</b> ({total})"),
        });
        let now = Utc::now();
        let mut buttons = Vec::new();
        for (n, incident) in paging.range().zip(&listed) {
            text.line(format!(
                "\n{}. {}",
                n + 1,
                self.told_incident(incident, now)
            ));
            if let Ok(id) = Uuid::parse_str(&incident.id) {
                let name = clip(&incident.entity_id, 24);
                buttons.push(Ask::Incident(id).button(format!("{}. {name}", n + 1)));
            }
        }
        let mut rows = in_pairs(buttons);
        rows.push(paging.row(|page| Ask::Incidents { all, page }));
        let other = match all {
            false => "🗂️ Ver también las que acabaron",
            true => "🚨 Ver solo las abiertas",
        };
        rows.push(vec![Ask::Incidents { all: !all, page: 0 }.button(other)]);
        let page = paging.number();
        Ok(self.screen(text, rows, Ask::Incidents { all, page }))
    }

    /// Its title, how it is and since when.
    pub(super) fn told_incident(&self, incident: &Incident, now: DateTime<Utc>) -> String {
        let ended = incident.resolved_at.or(incident.closed_at);
        let (icon, when) = match ended.filter(|_| !incident.is_active()) {
            Some(ended) => {
                let duration = lasted(ended - incident.created_at);
                let at = self.clock.at(incident.created_at, now);
                ("✅", format!("{at}, duró {duration}"))
            }
            None => {
                let icon = severity_icon(incident.severity);
                (icon, self.clock.since(incident.created_at, now))
            }
        };
        format!(
            "{icon} <b>{}</b>\n   {} · {when}",
            field(&incident.title, 160),
            state_name(&incident.state),
        )
    }

    pub(super) async fn read_incident(&self, id: Uuid) -> Result<Option<Incident>> {
        let store = IncidentStore::new(self.pool().clone());
        Ok(store.find_by_id(&id.to_string()).await?)
    }

    pub(super) async fn incident(&self, id: Uuid) -> Result<Reply> {
        let Some(incident) = self.read_incident(id).await? else {
            return Ok(Reply::notice("Esa incidencia ya no existe"));
        };
        let scene = self.scene().await?;
        let now = scene.overview.now;
        let causes = root_cause::of_incident(self.pool(), &incident, now).await?;

        let active = incident.is_active();
        let mut page = Page::new(format!(
            "{} <b>{}</b>",
            if active {
                severity_icon(incident.severity)
            } else {
                "✅"
            },
            field(&incident.title, 300)
        ));
        let ended = incident.resolved_at.or(incident.closed_at);
        let when = match ended.filter(|_| !active) {
            Some(ended) => format!(
                "de {} a {} ({})",
                self.clock.at(incident.created_at, now),
                self.clock.at(ended, now),
                lasted(ended - incident.created_at)
            ),
            None => self.clock.since(incident.created_at, now),
        };
        page.line(format!(
            "{} · {} · {when}",
            severity_name(incident.severity),
            state_name(&incident.state)
        ));
        if let Some(description) = &incident.description {
            page.blank();
            page.line(field(description, 800));
        }
        page.blank();
        let entity = scene.overview.entity(&incident.entity_id);
        match entity {
            Some(entity) => page.line(format!("Ahora: {}", self.told(entity, now))),
            None => page.line(format!(
                "Elemento: <b>{}</b> ({})",
                field(&incident.entity_id, 200),
                type_name(&incident.entity_type)
            )),
        }
        let probable = causes.hypotheses.iter().find(|h| !is_rejected(h));
        if let Some(cause) = probable {
            page.line(self.told_cause(cause));
        }
        let dependents = Dependencies::new(scene.graph.1.iter().cloned());
        let dependents = dependents.downstream(&incident.entity_id);
        if active && !dependents.is_empty() {
            page.line(format!("Afecta a: {}", scene.told_all(&dependents)));
        }
        for (who, at, did) in [
            (
                &incident.acknowledged_by,
                incident.acknowledged_at,
                "La atiende",
            ),
            (&incident.resolved_by, incident.resolved_at, "La resolvió"),
        ] {
            // Whoever attended it matters while it lasts, and who solved it when it is over
            let matters = active == (did == "La atiende");
            if let (Some(who), Some(at), true) = (who, at, matters) {
                let at = self.clock.at(at, now);
                page.line(format!("{did} {}, {at}", self.who(who)));
            }
        }
        let silence = self.silence_of(&scene.overview, &incident.entity_id, &incident.entity_type);
        if let Some(silence) = silence {
            page.line(self.told_silenced(silence, now));
        }

        let about = About::Incident(id);
        let explain = self.explain(Some(about.clone()));
        let mut looks = vec![Ask::History(Some(about.clone()), 0).button("🕓 Cronología")];
        if !causes.hypotheses.is_empty() {
            looks.push(Ask::Causes(id).button("🧭 Causas"));
        }
        looks.push(Ask::Element(Key::of(&incident.entity_id)).button("🖥️ El elemento"));
        let mut actions = Vec::new();
        if self.can_act() {
            let next = incident.state.valid_transitions();
            for (to, action, text) in [
                (
                    IncidentState::Acknowledged,
                    Action::Acknowledge(id),
                    "✋ Me ocupo",
                ),
                (
                    IncidentState::Resolved,
                    Action::Resolve(id, false),
                    "✅ Resolver",
                ),
                (IncidentState::Closed, Action::Close(id, false), "🔒 Cerrar"),
            ] {
                if next.contains(&to) {
                    actions.push(Ask::Do(action).button(text));
                }
            }
            if active && silence.is_none() {
                actions.push(Ask::Do(Action::Silence(about, None)).button("🔕 Silenciar"));
            }
        }
        let mut rows = in_pairs(looks);
        rows.push(explain);
        rows.extend(in_pairs(actions));
        let list = Ask::Incidents {
            all: !active,
            page: 0,
        };
        rows.push(vec![list.button("🚨 Todas las incidencias")]);
        Ok(self.screen(page, rows, Ask::Incident(id)))
    }

    /// Who did something, for who reads it.
    pub(super) fn who(&self, actor: &str) -> String {
        match self.reader {
            Reader::Model if actor != crate::incidents::ENGINE => "alguien".to_string(),
            _ => actor_name(actor),
        }
    }

    pub(super) fn told_cause(&self, cause: &Hypothesis) -> String {
        let sure = match (&cause.confirmed_by, cause.confirmed) {
            (Some(by), true) => format!("✔️ Causa confirmada por {}", self.who(by)),
            (Some(by), false) => format!("✖️ Descartada por {}", self.who(by)),
            (None, _) => {
                let basis = match cause.basis {
                    Basis::Observed => "se vio fallar",
                    Basis::Correlated => "por lo que tienen en común",
                    Basis::Change => "por un cambio cercano",
                };
                let confidence = number(cause.confidence * 100.0, 0);
                format!("Causa probable ({confidence} %, {basis})")
            }
        };
        format!("{sure}: {}", field(&cause.summary, 400))
    }

    pub(super) async fn causes(&self, id: Uuid) -> Result<Reply> {
        let Some(incident) = self.read_incident(id).await? else {
            return Ok(Reply::notice("Esa incidencia ya no existe"));
        };
        let now = Utc::now();
        let causes = root_cause::of_incident(self.pool(), &incident, now).await?;
        let mut page = Page::new("🧭 <b>Causas probables</b>");
        page.line(field(&incident.title, 300));
        if causes.hypotheses.is_empty() {
            page.blank();
            page.line("No hay nada que apunte a una causa.");
        }
        for hypothesis in &causes.hypotheses {
            page.blank();
            page.line(self.told_cause(hypothesis));
            for evidence in hypothesis.evidence.iter().take(4) {
                let at = self.clock.at(evidence.timestamp, now);
                page.line(format!("   • {at} {}", field(&evidence.detail, 200)));
            }
        }
        let rows = vec![vec![Ask::Incident(id).button("🚨 La incidencia")]];
        Ok(self.screen(page, rows, Ask::Causes(id)))
    }

    /// The silence that holds back the alerts of something.
    pub(super) fn silence_of<'a>(
        &self,
        overview: &'a Overview,
        id: &str,
        entity_type: &str,
    ) -> Option<&'a Silence> {
        let target = self.labels.target(id, entity_type);
        let silences = overview.silences.iter();
        let matching = silences.filter(|silence| silence.matches_target(&target));
        // The one that lasts longer
        matching.max_by_key(|silence| (silence.recurrence.is_none(), silence.expires_at))
    }

    fn told_silenced(&self, silence: &Silence, now: DateTime<Utc>) -> String {
        let until = match silence.recurrence {
            Some(_) => "por un silencio periódico".to_string(),
            None => self.clock.until(silence.expires_at, now),
        };
        format!("🔕 Silenciado {until}: {}", field(&silence.reason, 160))
    }

    // --- What is checked ---

    async fn elements(&self, all: bool, page: u16) -> Result<Reply> {
        let overview = self.overview(Utc::now()).await?;
        let wanted: Vec<&EntityStatus> = match all {
            true => overview.entities.iter().collect(),
            false => overview.troubled().collect(),
        };
        let paging = Paging::new(page, PER_PAGE, wanted.len());
        let total = wanted.len();
        let mut text = Page::new(match (all, total, overview.entities.is_empty()) {
            (_, 0, true) => "⚪ <b>No se comprueba nada</b>".to_string(),
            (false, 0, false) => "🟢 <b>Todos los elementos responden</b>".to_string(),
            (false, ..) => format!("🖥️ <b>Elementos con problemas</b> ({total})"),
            (true, ..) => format!("🖥️ <b>Elementos</b> ({total})"),
        });
        text.blank();
        let listed = &wanted[paging.range()];
        let mut buttons = Vec::new();
        for entity in listed {
            text.line(match entity.health {
                Health::Up => {
                    let latency = entity.latency_ms.map(|ms| format!(" · {ms} ms"));
                    let silenced = if entity.silenced { " · 🔕" } else { "" };
                    let (name, latency) = (field(called(entity), 100), latency.unwrap_or_default());
                    format!(
                        "🟢 <b>{name}</b> · {}{latency}{silenced}",
                        field(&entity.protocol, 20)
                    )
                }
                _ => self.told(entity, overview.now),
            });
            let icon = health_icon(entity.health);
            let text = format!("{icon} {}", clip(called(entity), 28));
            buttons.push(Ask::Element(Key::of(&entity.id)).button(text));
        }
        let mut rows = in_pairs(buttons);
        rows.push(paging.row(|page| Ask::Elements { all, page }));
        let other = match all {
            true => "🔴 Ver solo los que tienen problemas",
            false => "🖥️ Ver todos",
        };
        rows.push(vec![Ask::Elements { all: !all, page: 0 }.button(other)]);
        let page = paging.number();
        Ok(self.screen(text, rows, Ask::Elements { all, page }))
    }

    pub(super) async fn element(&self, key: &Key) -> Result<Reply> {
        let scene = self.scene().await?;
        match self.subject(&scene, key).await? {
            Some(subject) => self.about(&scene, &subject).await,
            None => Ok(Reply::notice("Ese elemento ya no existe")),
        }
    }

    /// All that is known of something.
    pub(super) async fn about(&self, scene: &Scene, subject: &Subject) -> Result<Reply> {
        let now = scene.overview.now;
        let id = subject.id.as_str();
        let entity = scene.overview.entity(id);
        let kind = type_name(&subject.entity_type);
        let icon = entity.map_or("▫️", |entity| health_icon(entity.health));
        let name = field(subject.called(), 200);
        let mut page = Page::new(format!("{icon} <b>{name}</b> ({kind})"));
        if subject.called() != id {
            page.line(format!("<code>{}</code>", field(id, 200)));
        }
        match entity {
            Some(_) => {
                for (n, check) in scene.overview.checks_of(id).enumerate() {
                    if n > 0 {
                        page.blank();
                    }
                    self.told_checks(&mut page, &scene.overview, check).await?;
                }
            }
            None => {
                let state = scene.node(id).map(|node| match node.state {
                    NodeState::Online => "activo",
                    NodeState::Degraded => "degradado",
                    NodeState::Offline => "inactivo",
                    NodeState::Unknown => "sin estado conocido",
                });
                let state = state.map(|state| format!("En la topología: {state}. "));
                let state = state.unwrap_or_default();
                page.line(format!("{state}Netwatch no hace comprobaciones de esto."));
            }
        }
        if let Some(facts) = self.snmp_facts(id).await? {
            page.line(facts);
        }
        let dependencies = Dependencies::new(scene.graph.1.iter().cloned());
        for (what, ids) in [
            ("Depende de", dependencies.upstream(id)),
            ("Dependen de esto", dependencies.downstream(id)),
        ] {
            if !ids.is_empty() {
                page.line(format!("{what}: {}", scene.told_all(&ids)));
            }
        }
        if let Some(silence) = self.silence_of(&scene.overview, id, &subject.entity_type) {
            page.line(self.told_silenced(silence, now));
        }
        let incidents = scene.overview.incidents.iter();
        let incidents: Vec<&Incident> = incidents.filter(|i| i.entity_id == id).collect();
        if !incidents.is_empty() {
            page.blank();
        }
        let mut buttons = Vec::new();
        for incident in incidents.iter().take(4) {
            page.line(self.told_incident(incident, now));
            if let Ok(id) = Uuid::parse_str(&incident.id) {
                let icon = severity_icon(incident.severity);
                let text = format!("{icon} {}", clip(&incident.title, 28));
                buttons.push(Ask::Incident(id).button(text));
            }
        }

        let about = About::Element(Key::of(id));
        let explain = self.explain(Some(about.clone()));
        let mut looks = vec![Ask::History(Some(about.clone()), 0).button("🕓 Historial")];
        if self.can_act() {
            looks.push(Ask::Do(Action::Silence(about, None)).button("🔕 Silenciar"));
        }
        let mut rows = in_pairs(buttons);
        rows.push(looks);
        rows.push(explain);
        rows.push(vec![
            Ask::Elements { all: true, page: 0 }.button("🖥️ Todos los elementos")
        ]);
        Ok(self.screen(page, rows, Ask::Element(Key::of(id))))
    }

    /// How the checks of something go, now and lately.
    async fn told_checks(
        &self,
        page: &mut Page,
        overview: &Overview,
        entity: &EntityStatus,
    ) -> Result<()> {
        let now = overview.now;
        let protocol = field(&entity.protocol, 20);
        page.line(format!("{protocol} · {}", field(&entity.target, 200)));
        page.blank();
        let since = entity.since.map(|since| match entity.is_failing() {
            true => format!(" {}", self.clock.since(since, now)),
            false => format!("; su última caída acabó {}", self.clock.ago(since, now)),
        });
        let health = health_name(entity.health);
        page.line(format!(
            "Estado: <b>{health}</b>{}",
            since.unwrap_or_default()
        ));
        if let Some(checked) = entity.checked_at {
            let latency = entity.latency_ms.map(|ms| format!(" · {ms} ms"));
            let error = entity.error.as_deref().filter(|_| entity.is_failing());
            let error = error.map(|error| format!(": <i>{}</i>", field(error, 300)));
            page.line(format!(
                "Última comprobación {}{}{}",
                self.clock.ago(checked, now),
                latency.unwrap_or_default(),
                error.unwrap_or_default()
            ));
        }
        let (day, week, month) = tokio::try_join!(
            self.measured(overview, entity, Duration::hours(24)),
            self.measured(overview, entity, Duration::days(7)),
            self.measured(overview, entity, Duration::days(30)),
        )?;
        let told = |name: &str, report: &SloReport| {
            let share = report.availability.map_or("—".to_string(), percent);
            format!("{name} {share}")
        };
        page.line(format!(
            "Disponibilidad: {}",
            [("24 h", &day), ("7 d", &week), ("30 d", &month)]
                .map(|(name, report)| told(name, report))
                .join(" · ")
        ));
        if let Some(latency) = &day.latency_ms {
            page.line(format!(
                "Latencia en 24 h: mediana {} ms · p95 {} ms",
                number(latency.p50, 1),
                number(latency.p95, 1)
            ));
        }
        if let Some(loss) = day.packet_loss_pct.filter(|loss| *loss > 0.0) {
            page.line(format!("Paquetes perdidos en 24 h: {} %", number(loss, 2)));
        }
        Ok(())
    }

    /// How the checks of something have gone lately.
    pub(super) async fn measured(
        &self,
        overview: &Overview,
        entity: &EntityStatus,
        window: Duration,
    ) -> Result<SloReport> {
        let protocol = overview.protocol_apart(entity);
        // The availability does not depend on the target
        self.judged(&entity.id, protocol, 0.999, window, overview.now)
            .await
    }

    /// Without what was checked during a silence: planned work is not a failure.
    pub(super) async fn judged(
        &self,
        entity_id: &str,
        protocol: Option<&str>,
        target: f64,
        window: Duration,
        now: DateTime<Utc>,
    ) -> Result<SloReport> {
        let query = SloQuery {
            entity_id,
            protocol,
            target,
            window,
            now,
            exclude_maintenance: true,
            labels: Some(&self.labels),
        };
        Ok(compute_slo(self.pool(), query).await?)
    }

    // --- What has happened ---

    async fn history(&self, about: Option<About>, page: u16) -> Result<Reply> {
        let now = Utc::now();
        let (title, timeline, back) = match &about {
            None => {
                let from = now - Duration::hours(24);
                let timeline = self.timeline(None, from, now).await?;
                ("🕓 <b>Últimas 24 horas</b>".to_string(), timeline, None)
            }
            Some(About::Element(key)) => {
                let scene = self.scene().await?;
                let Some(subject) = self.subject(&scene, key).await? else {
                    return Ok(Reply::notice("Ese elemento ya no existe"));
                };
                let whose = Some((&scene.graph, subject.id.as_str(), &*subject.entity_type));
                let timeline = self.timeline(whose, now - Duration::days(7), now).await?;
                let name = field(subject.called(), 100);
                let title = format!("🕓 <b>Últimos 7 días</b> de {name} y de lo que necesita");
                (
                    title,
                    timeline,
                    Some(Ask::Element(key.clone()).button("🖥️ El elemento")),
                )
            }
            Some(About::Incident(id)) => {
                let Some(incident) = self.read_incident(*id).await? else {
                    return Ok(Reply::notice("Esa incidencia ya no existe"));
                };
                let graph = TopologyStore::new(self.pool().clone()).graph().await?;
                let whose = Some((&graph, &*incident.entity_id, &*incident.entity_type));
                let from = incident.created_at - Duration::hours(1);
                let ended = incident.closed_at.or(incident.resolved_at);
                let to = ended.filter(|_| !incident.is_active()).unwrap_or(now);
                let timeline = self.timeline(whose, from, to.max(from)).await?;
                let title = format!("🕓 <b>Cronología</b>\n{}", field(&incident.title, 300));
                (
                    title,
                    timeline,
                    Some(Ask::Incident(*id).button("🚨 La incidencia")),
                )
            }
        };
        let mut text = Page::new(title);
        let paging = Paging::new(page, HISTORY_PER_PAGE, timeline.entries.len());
        text.blank();
        if timeline.entries.is_empty() {
            text.line("No ha pasado nada.");
        }
        // The last to happen first
        let entries: Vec<&TimelineEntry> = timeline.entries.iter().rev().collect();
        for entry in &entries[paging.range()] {
            text.line(self.told_entry(entry, now));
        }
        if !timeline.truncated.is_empty() && paging.page + 1 == paging.pages {
            text.line("<i>Hubo más: está todo en la web.</i>");
        }
        let mut rows = vec![paging.row(|page| Ask::History(about.clone(), page))];
        rows.extend(back.map(|button| vec![button]));
        let page = paging.number();
        Ok(self.screen(text, rows, Ask::History(about.clone(), page)))
    }

    pub(super) async fn timeline(
        &self,
        whose: Option<(&Graph, &str, &str)>,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Timeline> {
        let about = whose.map(|(graph, id, entity_type)| {
            timeline::about(&self.labels, graph, id, Some(entity_type))
        });
        let period = Period {
            from,
            to,
            about: about.as_deref(),
            except_incident: None,
            began: None,
            limit: HISTORY_LIMIT,
            names: self.reader != Reader::Model,
        };
        timeline::read(self.pool(), &period).await
    }

    pub(super) fn told_entry(&self, entry: &TimelineEntry, now: DateTime<Utc>) -> String {
        let icon = match entry.kind {
            "check_state_change" => "🔁",
            "anomaly" => "📈",
            "alert" => "⚠️",
            "job" => "⚙️",
            "config_change" => "🛠️",
            "incident" => "🚨",
            "transition" => "✋",
            "silence" => "🔕",
            _ => "▫️",
        };
        let entity = entry.entity_id.as_deref();
        let entity = entity.filter(|id| !entry.summary.contains(id));
        let entity = entity.map(|id| format!("<b>{}</b>: ", field(id, 60)));
        format!(
            "{} {icon} {}{}",
            self.clock.at(entry.timestamp, now),
            entity.unwrap_or_default(),
            field(&entry.summary, 220)
        )
    }

    // --- What somebody writes ---

    /// What somebody asks about by its name, or a list to choose from.
    pub(super) async fn find(&self, text: &str) -> Result<Reply> {
        let scene = self.scene().await?;
        let subjects = scene.subjects();
        let found = find(&subjects, text);
        self.choose(&scene, text, found).await
    }

    /// The same, or `None` if the text is not what something is called: it asks something else.
    pub(super) async fn named(&self, text: &str) -> Result<Option<Reply>> {
        let scene = self.scene().await?;
        let subjects = scene.subjects();
        let found = called_like(&subjects, text);
        if found.is_empty() {
            return Ok(None);
        }
        self.choose(&scene, text, found).await.map(Some)
    }

    async fn choose(&self, scene: &Scene, text: &str, found: Vec<&Subject>) -> Result<Reply> {
        if let [only] = found.as_slice() {
            return self.about(scene, only).await;
        }
        let (page, found) = match (found.is_empty(), text.trim()) {
            (true, "") => (
                "🔎 Dime qué busco, por ejemplo <code>/buscar web</code>.".into(),
                found,
            ),
            (true, text) => (
                format!("🔎 No conozco nada que se llame «{}».", field(text, 100)),
                found,
            ),
            (false, _) => {
                let title = match found.len() {
                    n if n > 10 => format!("🔎 Hay {n} elementos así. Los primeros 10:"),
                    _ => "🔎 ¿De cuál de estos?".to_string(),
                };
                (title, found)
            }
        };
        let mut page = Page::new(page);
        if found.is_empty() {
            page.line("Con <code>/elementos todos</code> ves los que compruebo.");
        }
        let buttons = found.iter().take(10).map(|subject| {
            let entity = scene.overview.entity(&subject.id);
            let icon = entity.map_or("▫️", |entity| health_icon(entity.health));
            let text = format!("{icon} {}", clip(subject.called(), 28));
            Ask::Element(Key::of(&subject.id)).button(text)
        });
        let mut rows = in_pairs(buttons.collect());
        rows.push(vec![Ask::Summary.button("⬅️ Menú")]);
        Ok(self.question(page, rows))
    }
}

/// How everything is, in a line, and what is watched in the next one.
pub(super) fn headline(overview: &Overview) -> String {
    let total = overview.entities.len();
    let elements = count(total, "elemento", "elementos");
    let (down, unknown) = (
        overview.count(Health::Down),
        overview.count(Health::Unknown),
    );
    let critical = overview.incidents.iter();
    let critical = critical
        .filter(|i| severity_icon(i.severity) == "🔴")
        .count();
    let quiet = overview.incidents.is_empty()
        && overview.failing_jobs.is_empty()
        && overview.silent_agents().next().is_none();
    if down > 0 {
        let down = count(down, "elemento caído", "elementos caídos");
        return format!("🔴 <b>{down}</b> de {total}");
    }
    if critical > 0 {
        let critical = count(critical, "incidencia crítica", "incidencias críticas");
        return format!("🔴 <b>{critical}</b>");
    }
    if !quiet || overview.count(Health::Up) + unknown < total {
        return "🟠 <b>Hay algo que mirar</b>".to_string();
    }
    match (total, unknown) {
        (0, _) => "⚪ <b>No se comprueba nada</b>\nLo que hay que vigilar se dice en \
                   <code>synthetic_checks</code> y en <code>snmp.targets</code>, en la \
                   configuración."
            .to_string(),
        (_, 0) => {
            let answer = if total == 1 { "responde" } else { "responden" };
            format!("🟢 <b>Todo bien</b>\n{elements}, y {answer}")
        }
        (_, unknown) => {
            let unknown = count(unknown, "elemento", "elementos");
            format!("⚪ <b>Sin problemas conocidos</b>\nDe {unknown} no hay datos recientes")
        }
    }
}

/// An operator said that it was not the cause.
pub(super) fn is_rejected(cause: &Hypothesis) -> bool {
    cause.confirmed_by.is_some() && !cause.confirmed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject(id: &str, name: Option<&str>, target: Option<&str>) -> Subject {
        Subject {
            id: id.to_string(),
            entity_type: "Service".to_string(),
            name: name.map(str::to_string),
            target: target.map(str::to_string),
        }
    }

    #[test]
    fn a_page_of_a_list_never_goes_out_of_it() {
        for (page, total, range, buttons) in [
            (0, 0, 0..0, vec![]),
            (0, 8, 0..8, vec![]),
            (0, 9, 0..8, vec!["1/2", "▶️"]),
            (1, 9, 8..9, vec!["◀️", "2/2"]),
            (1, 24, 8..16, vec!["◀️", "2/3", "▶️"]),
            // The list got shorter
            (u16::MAX, 9, 8..9, vec!["◀️", "2/2"]),
        ] {
            let paging = Paging::new(page, 8, total);
            assert_eq!(paging.range(), range, "page {page} of {total}");
            let row = paging.row(Ask::Slo);
            let texts: Vec<&str> = row.iter().map(|button| button.text.as_str()).collect();
            assert_eq!(texts, buttons, "page {page} of {total}");
        }
    }

    #[test]
    fn something_is_found_by_what_it_is_called() {
        let subjects = [
            subject("web", None, Some("https://web.example.com/health")),
            subject(
                "web-ventas",
                Some("Tienda"),
                Some("https://tienda.example.com"),
            ),
            subject("gateway-10.0.0.1", None, None),
            subject("a", None, None),
        ];
        let found = |text: &str| {
            let found = find(&subjects, text);
            found.iter().map(|s| s.id.as_str()).collect::<Vec<_>>()
        };
        // Its name before those that have it inside
        assert_eq!(found("Web"), ["web"]);
        assert_eq!(found("tienda"), ["web-ventas"]);
        assert_eq!(found("example.com"), ["web", "web-ventas"]);
        assert_eq!(found("10.0.0.1"), ["gateway-10.0.0.1"]);
        assert_eq!(found("¿cómo está la tienda?"), ["web-ventas"]);
        // `web-ventas` names one thing, not two
        assert_eq!(found("¿y web-ventas, qué tal va?"), ["web-ventas"]);
        // A letter that is a name is one of any sentence
        assert_eq!(found("¿qué tal va a ir la red?"), Vec::<&str>::new());
        assert_eq!(found("a"), ["a"]);
        assert_eq!(found("  "), Vec::<&str>::new());
    }
}
