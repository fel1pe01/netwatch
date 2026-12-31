//! What the chat is told without having asked and with no incident behind it: a reminder of what
//! nobody attends, how the last day went and the events of `telegram.events`. The
//! `telegram_digest` job looks at it every minute.

use super::buttons::{Action, Ask};
use super::screens::{Reader, Screens};
use crate::config::Config;
use crate::incidents::{Incident, IncidentState};
use crate::metrics::AppMetrics;
use crate::notifications::NotificationManager;
use crate::overview::Overview;
use crate::scheduler::all_of;
use crate::storage::Storage;
use crate::telegram_api::{Button, Keyboard, Message};
use crate::telegram_text::{clip, count, field, number, percent, time_of_day, Clock, Page};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, NaiveDate, NaiveTime, Utc};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

/// How often the job looks. A reminder, or an event, can be this late.
pub const EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// Incidents of a reminder that have their own lines.
const INCIDENTS: usize = 5;
/// Lines about events in one message.
const LINES: usize = 10;
/// Events of one look that are read. Of the others it only says how many there are.
const EVENTS: i64 = 200;
/// Names in a line of the daily summary, or of a change of the network.
const NAMES: usize = 5;

pub struct Digest {
    screens: Screens,
    /// `telegram.reminder_minutes`
    remind_every: Option<Duration>,
    /// The last reminder or, before the first one, the start: whoever restarts netwatch knows
    /// what was open
    reminded: DateTime<Utc>,
    /// `telegram.daily_summary`
    daily_at: Option<NaiveTime>,
    /// The day of the last summary that has been told, or that was due before the start
    day: Option<NaiveDate>,
    /// `telegram.events`, without `started`
    events: Vec<String>,
    /// The start is still to be told
    just_started: bool,
    /// The last row of `events_v2` that has been looked at
    seen: i64,
}

impl Digest {
    /// `None` if there is nothing to tell, or nobody to tell it to.
    pub async fn start(
        config: &Arc<Config>,
        storage: &Arc<Storage>,
        metrics: &Arc<AppMetrics>,
        notifications: &Arc<NotificationManager>,
        now: DateTime<Utc>,
    ) -> Result<Option<Self>> {
        let telegram = &config.telegram;
        let remind_every = match telegram.reminder_minutes {
            0 => None,
            minutes => Some(Duration::minutes(minutes.into())),
        };
        let daily_at = telegram.daily_summary.as_deref().and_then(time_of_day);
        let nothing = remind_every.is_none() && daily_at.is_none() && telegram.events.is_empty();
        if nothing || !notifications.is_enabled() {
            return Ok(None);
        }
        let mut events = telegram.events.clone();
        events.retain(|event| event != "started");
        let screens = Screens::new(
            config.clone(),
            storage.clone(),
            metrics.clone(),
            notifications.clone(),
            Reader::Chat { asks: false },
        );
        Ok(Some(Self {
            remind_every,
            reminded: now,
            daily_at,
            // It has been told already, or its time went by with netwatch stopped
            day: daily_at.and_then(|at| last_due(at, &screens.clock, now)),
            just_started: events.len() < telegram.events.len(),
            events,
            seen: last_event(&screens).await?,
            screens,
        }))
    }

    /// Tells what there is to tell at this moment.
    pub async fn run(&mut self, now: DateTime<Utc>) -> Result<()> {
        // With no connection to Telegram, what was told before still waits. Once it is back the
        // rest is told, once and as it is then
        if !self.screens.notifications.is_idle() {
            return Ok(());
        }
        let started = self.tell_start(now).await.context("the start");
        let events = self.tell_events(now).await.context("the events");
        let reminder = self.remind(now).await.context("the reminder");
        let summary = self.sum_up(now).await.context("the daily summary");
        all_of([started, events, reminder, summary])
    }

    fn send(&self, page: Page, rows: Keyboard) {
        // Buttons are for whom has a bot that answers them
        let rows = match self.screens.config.telegram_bot.answers() {
            true => rows,
            false => Keyboard::new(),
        };
        let message = Message::html(page.finish()).with_keyboard(rows);
        self.screens.notifications.send(message);
    }

    async fn tell_start(&mut self, now: DateTime<Utc>) -> Result<()> {
        if !self.just_started {
            return Ok(());
        }
        let overview = self.screens.overview(now).await?;
        let mut page = Page::new(format!("▶️ <b>{} en marcha</b>", self.screens.itself()));
        let watched = count(overview.entities.len(), "elemento", "elementos");
        page.line(format!("Vigila {watched}."));
        for fact in self.screens.facts(&overview) {
            page.line(fact);
        }
        self.send(page, vec![looks()]);
        self.just_started = false;
        Ok(())
    }

    // --- What nobody attends ---

    async fn remind(&mut self, now: DateTime<Utc>) -> Result<()> {
        let Some(every) = self.remind_every.filter(|e| now - self.reminded >= *e) else {
            return Ok(());
        };
        let overview = self.screens.overview(now).await?;
        let unattended = self.unattended(&overview);
        // What has just been told needs no reminder
        if !unattended.iter().any(|i| now - i.created_at >= every) {
            return Ok(());
        }
        let total = count(unattended.len(), "incidencia", "incidencias");
        let mut page = Page::new(format!("⏰ <b>{total} sin atender</b>"));
        let mut rows = Keyboard::new();
        for incident in unattended.iter().take(INCIDENTS) {
            page.blank();
            page.line(self.screens.told_incident(incident, now));
            rows.extend(self.buttons_of(incident));
        }
        if unattended.len() > INCIDENTS {
            page.blank();
            page.line(format!("… y {} más", unattended.len() - INCIDENTS));
        }
        let all = Ask::Incidents {
            all: false,
            page: 0,
        };
        rows.push(vec![all.button_apart("🚨 Todas las incidencias")]);
        self.send(page, rows);
        self.reminded = now;
        Ok(())
    }

    /// The incidents that wait for somebody. Neither those that another one explains, which were
    /// not told either, nor those that somebody has silenced.
    fn unattended<'a>(&self, overview: &'a Overview) -> Vec<&'a Incident> {
        let waits = |incident: &&Incident| {
            incident.state == IncidentState::Open
                && !incident.labels.contains_key("suppressed")
                && !incident.is_silenced()
                && self
                    .screens
                    .silence_of(overview, &incident.entity_id, &incident.entity_type)
                    .is_none()
        };
        overview.incidents.iter().filter(waits).collect()
    }

    fn buttons_of(&self, incident: &Incident) -> Option<Vec<Button>> {
        let id = Uuid::parse_str(&incident.id).ok()?;
        let name = clip(&incident.entity_id, 24);
        let mut row = vec![Ask::Incident(id).button_apart(format!("🔎 {name}"))];
        if self.screens.can_act() {
            row.push(Ask::Do(Action::Acknowledge(id)).button_apart("✋ Me ocupo"));
        }
        Some(row)
    }

    // --- How the last day went ---

    async fn sum_up(&mut self, now: DateTime<Utc>) -> Result<()> {
        let clock = &self.screens.clock;
        let due = self.daily_at.and_then(|at| last_due(at, clock, now));
        if due <= self.day {
            return Ok(());
        }
        let page = self.screens.daily(now).await?;
        self.send(page, vec![looks()]);
        self.day = due;
        Ok(())
    }

    // --- The events ---

    async fn tell_events(&mut self, now: DateTime<Utc>) -> Result<()> {
        if self.events.is_empty() {
            return Ok(());
        }
        let last = last_event(&self.screens).await?;
        // They have all been deleted, and the numbers begin again
        let from = if last < self.seen { 0 } else { self.seen };
        if last == from {
            self.seen = last;
            return Ok(());
        }
        let pool = self.screens.pool();
        // The neighbours that come and go, and the first look at the network, are not a change of
        // it. By row, and not by type (`+`): what is new is little
        let wanted = "FROM events_v2 WHERE rowid > ?1 AND rowid <= ?2 \
             AND +event_type IN (SELECT value FROM json_each(?3)) \
             AND NOT COALESCE(metadata ->> 'initial', 0) \
             AND NOT COALESCE(metadata ->> 'only_neighbors', 0)";
        let types = json!(self.events).to_string();
        // Built from the constant above; values are bound
        let total = format!("SELECT COUNT(*) {wanted}");
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(total))
            .bind(from)
            .bind(last)
            .bind(&types)
            .fetch_one(pool)
            .await?;
        let rows = format!(
            "SELECT event_type, entity_id, event_ts, evidence, metadata {wanted} \
             ORDER BY rowid LIMIT ?4"
        );
        let rows: Vec<(String, String, String, String, String)> =
            sqlx::query_as(sqlx::AssertSqlSafe(rows))
                .bind(from)
                .bind(last)
                .bind(&types)
                .bind(EVENTS)
                .fetch_all(pool)
                .await?;

        // The same thing once and again is told once
        let mut told: Vec<(String, DateTime<Utc>, usize)> = Vec::new();
        for (event_type, entity_id, at, evidence, metadata) in &rows {
            let read = |json: &str| serde_json::from_str(json).unwrap_or(Value::Null);
            let text = told_event(event_type, entity_id, &read(evidence), &read(metadata));
            let at = at.parse()?;
            match told.iter_mut().find(|(known, ..)| *known == text) {
                Some((_, last, times)) => (*last, *times) = (at, *times + 1),
                None => told.push((text, at, 1)),
            }
        }
        if !told.is_empty() {
            let mut page = Page::new("📣 <b>Novedades</b>");
            for (text, at, times) in told.iter().take(LINES) {
                let at = self.screens.clock.at(*at, now);
                let times = match times {
                    1 => String::new(),
                    times => format!(" (×{times})"),
                };
                page.line(format!("{at} {text}{times}"));
            }
            let shown: usize = told.iter().take(LINES).map(|(.., times)| times).sum();
            let more = usize::try_from(total)?.saturating_sub(shown);
            if more > 0 {
                page.line(format!("… y {more} más"));
            }
            self.send(page, vec![looks()]);
        }
        self.seen = last;
        Ok(())
    }
}

/// The day of the last summary that was due: until its time comes, the one of the day before.
fn last_due(at: NaiveTime, clock: &Clock, now: DateTime<Utc>) -> Option<NaiveDate> {
    let (local, _) = clock.local(now);
    match local.time() >= at {
        true => Some(local.date()),
        false => local.date().pred_opt(),
    }
}

/// Where to go from here.
fn looks() -> Vec<Button> {
    vec![
        Ask::Summary.button_apart("📋 Cómo está todo"),
        Ask::History(None, 0).button_apart("🕓 Historial"),
    ]
}

async fn last_event(screens: &Screens) -> Result<i64> {
    let last = sqlx::query_scalar("SELECT COALESCE(MAX(rowid), 0) FROM events_v2");
    Ok(last.fetch_one(screens.pool()).await?)
}

/// The first names and how many more there are.
fn some(names: &[&str]) -> String {
    let more = names.len().saturating_sub(NAMES);
    let mut told: Vec<String> = names.iter().take(NAMES).map(|n| field(n, 60)).collect();
    if more > 0 {
        told.push(format!("y {more} más"));
    }
    told.join(", ")
}

/// What an event says, in a line: what its readers can see of it.
fn told_event(event_type: &str, entity_id: &str, evidence: &Value, metadata: &Value) -> String {
    let raw = &evidence["raw"];
    let entity = field(entity_id, 80);
    match event_type {
        "topology_changed" => format!("🛠️ La red ha cambiado: {}", told_change(evidence, metadata)),
        "snmp_trap" => {
            let name = raw["trap_name"].as_str().or(raw["trap_oid"].as_str());
            let name = field(name.unwrap_or("una notificación"), 100);
            format!("📟 <b>{entity}</b> avisa por SNMP: {name}")
        }
        "packet_capture" => {
            let who = field(raw["requested_by"].as_str().unwrap_or("alguien"), 80);
            format!("🎥 {who} captura paquetes en <b>{entity}</b>")
        }
        _ => format!("▫️ {} de <b>{entity}</b>", field(event_type, 40)),
    }
}

/// What appears in the network, what goes away and what is no longer the same.
fn told_change(evidence: &Value, metadata: &Value) -> String {
    let diff = &evidence["topology_diff"];
    let names = |list: &'_ Value| -> Vec<String> {
        let names = list.as_array().into_iter().flatten();
        let names = names.filter_map(|name| name.as_str());
        names.map(str::to_string).collect()
    };
    let mut parts = Vec::new();
    for (one, many, names) in [
        ("aparece", "aparecen", names(&diff["added_nodes"])),
        ("desaparece", "desaparecen", names(&diff["removed_nodes"])),
        ("cambia", "cambian", names(&metadata["changed_nodes"])),
    ] {
        if !names.is_empty() {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let verb = if names.len() == 1 { one } else { many };
            parts.push(format!("{verb} {}", some(&names)));
        }
    }
    let edges = [&diff["added_edges"], &diff["removed_edges"]];
    let edges: usize = edges.map(|list| names(list).len()).into_iter().sum();
    // With new nodes there are new edges, which say nothing else
    if parts.is_empty() {
        parts.push(match edges {
            0 => "algo que no se dice".to_string(),
            edges => count(edges, "conexión distinta", "conexiones distintas"),
        });
    }
    parts.join("; ")
}

impl Screens {
    /// How everything is, and how it has been in the last 24 hours.
    async fn daily(&self, now: DateTime<Utc>) -> Result<Page> {
        let overview = self.overview(now).await?;
        let mut page = Page::new("🗞️ <b>Resumen diario</b>");
        page.blank();
        self.glance(&mut page, &overview);
        page.blank();
        page.line("<b>En las últimas 24 horas</b>");

        let since = (now - Duration::hours(24)).to_rfc3339();
        let (opened, ended): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE created_at >= ?1), \
                    COUNT(*) FILTER (WHERE resolved_at >= ?1) \
             FROM incidents WHERE updated_at >= ?1",
        )
        .bind(&since)
        .fetch_one(self.pool())
        .await?;
        let opened = match usize::try_from(opened)? {
            0 => "Ninguna incidencia nueva".to_string(),
            opened => count(opened, "incidencia nueva", "incidencias nuevas"),
        };
        let ended = match usize::try_from(ended)? {
            0 => String::new(),
            ended => format!(", {}", count(ended, "resuelta", "resueltas")),
        };
        page.line(format!("🚨 {opened}{ended}"));

        let worst = self.failed_lately(&overview, &since).await?;
        page.line(match worst.as_slice() {
            [] => "📶 Todo ha respondido siempre".to_string(),
            worst => {
                let some = worst.iter().take(NAMES);
                let some = some.map(|(name, share)| format!("{name} {}", percent(*share)));
                let mut some: Vec<String> = some.collect();
                if worst.len() > NAMES {
                    some.push(format!("y {} más", worst.len() - NAMES));
                }
                format!("📶 No respondieron siempre: {}", some.join(", "))
            }
        });

        let mut spent = Vec::new();
        for objective in &self.config.slo.objectives {
            let judged = self.judge_objective(objective, now).await?;
            if judged.at_risk() {
                let used = judged.spent.unwrap_or_default() * 100.0;
                let entity = field(&objective.entity_id, 60);
                spent.push(format!("{entity} (gastado el {} %)", number(used, 0)));
            }
        }
        if !spent.is_empty() {
            spent.truncate(NAMES);
            page.line(format!(
                "🎯 Objetivos en peligro: {}, del margen de error de 30 días",
                spent.join(", ")
            ));
        }

        let capacity = self.read_capacity().await?;
        // What takes months to run out can wait for somebody to ask
        let running_out = capacity.running_out.iter();
        let soon = running_out.filter(|r| r.trend.urgency() <= 30.0);
        for resource in soon.take(NAMES) {
            page.line(resource.told());
        }
        Ok(page)
    }

    /// What has not always answered since a moment, the worst first. As in the other screens,
    /// what was checked during a silence does not count.
    async fn failed_lately(&self, overview: &Overview, since: &str) -> Result<Vec<(String, f64)>> {
        let failed: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT entity_id FROM check_results INDEXED BY idx_check_results_failed \
             WHERE success = 0 AND observed_at >= ?",
        )
        .bind(since)
        .fetch_all(self.pool())
        .await?;
        let mut worst = Vec::new();
        for entity in overview.entities.iter().filter(|e| failed.contains(&e.id)) {
            let day = self.measured(overview, entity, Duration::hours(24));
            if let Some(share) = day.await?.availability.filter(|share| *share < 1.0) {
                let name = entity.name.as_ref().unwrap_or(&entity.id);
                worst.push((field(name, 60), share));
            }
        }
        worst.sort_by(|(_, a), (_, b)| a.total_cmp(b));
        Ok(worst)
    }
}
