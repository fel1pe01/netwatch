//! What the model is told when somebody asks it something (`assistant.rs`): what the screens say,
//! that is, what a `viewer` may read, all together and without the names of people. Nor does it
//! have the names that a MAC address gives, as `enx…`, which the chat does see.

use super::buttons::{About, Ask, Key};
use super::screens::{
    called, headline, health_icon, health_name, is_rejected, mentioned, Reply, Scene, Screens,
    Subject,
};
use crate::discovery::source::SystemDiscoverySource;
use crate::drift;
use crate::incidents::{Incident, IncidentStore};
use crate::mac::without_macs;
use crate::root_cause;
use crate::silences::SilenceStore;
use crate::telegram_api::Button;
use crate::telegram_text::{clip, field, plain, type_name, Page};
use anyhow::Result;
use chrono::Duration;
use std::cmp::Reverse;
use tokio::time::{timeout, timeout_at, Instant};

/// The most that a part takes, in characters. A whole briefing is some two thousand tokens for a
/// small network, and tens of thousands for a big one with everything turned on.
const ROOM: usize = 6000;
/// The most that is told of everything that is checked.
const ROOM_FOR_ALL: usize = 12_000;
/// Things that are told in detail, of those that a question names.
const NAMED: usize = 3;
/// Incidents that are told, of those that are open and of those that ended.
const INCIDENTS: usize = 10;
/// Open incidents whose cause is looked for: in a storm they have the same one.
const EXPLAINED: usize = 5;
/// Objectives that are told: each one reads a month of checks.
const OBJECTIVES: usize = 10;
/// In the place of a name with a MAC address.
const HIDDEN: &str = "(tiene una MAC)";

/// What somebody asks the model.
#[derive(Debug, Clone)]
pub(super) enum Wanted {
    Question(String),
    /// The button, about something or about everything
    Explanation(Option<About>),
}

/// A question, with what is needed to answer it.
#[derive(Debug)]
pub(super) struct Brief {
    pub(super) question: String,
    pub(super) known: String,
    /// How everything is, for who reads the answer: that is not left to the model
    pub(super) headline: String,
    /// To see by oneself what the answer is about
    pub(super) links: Vec<Button>,
}

/// A part of the briefing.
fn part(title: &str, room: usize) -> Page {
    let mut page = Page::with_room(room);
    page.line(format!("## {title}"));
    page
}

/// What a screen says.
fn said(reply: Reply) -> String {
    reply
        .message
        .map(|message| message.text)
        .unwrap_or_default()
}

impl Screens {
    /// Puts together what is known to answer something. `before` is what the same person has asked
    /// in the conversation, the last first. `None` if it is about something that no longer exists.
    pub(super) async fn brief(&self, wanted: &Wanted, before: &[String]) -> Result<Option<Brief>> {
        let scene = self.scene().await?;
        let subjects = scene.subjects();
        let named = |text: &str| -> Vec<Subject> {
            let named = mentioned(&subjects, text).into_iter();
            named.take(NAMED).cloned().collect()
        };
        let (question, elements, incident) = match wanted {
            Wanted::Question(text) => {
                // «¿Y por qué?», and «¿Y desde cuándo?» after it, go on with what was asked before
                let asked = std::iter::once(text).chain(before);
                let elements = asked
                    .map(|text| named(text))
                    .find(|named| !named.is_empty());
                (text.clone(), elements.unwrap_or_default(), None)
            }
            Wanted::Explanation(None) => {
                let question = "¿Cómo está todo? Si algo va mal, dime qué es lo más urgente, cuál \
                                es la causa más probable y qué hago primero.";
                (question.to_string(), Vec::new(), None)
            }
            Wanted::Explanation(Some(About::Incident(id))) => {
                let Some(incident) = self.read_incident(*id).await? else {
                    return Ok(None);
                };
                let whose = clip(&without_macs(&incident.entity_id, HIDDEN), 100);
                let question = format!(
                    "Explícame la incidencia de {whose}: qué ha pasado, cuál es la causa más \
                     probable y qué hago primero."
                );
                let element = subjects.iter().filter(|s| s.id == incident.entity_id);
                (question, element.cloned().collect(), Some(*id))
            }
            Wanted::Explanation(Some(About::Element(key))) => {
                let Some(subject) = self.subject(&scene, key).await? else {
                    return Ok(None);
                };
                let whose = clip(&without_macs(&subject.id, HIDDEN), 100);
                let question = format!(
                    "Explícame cómo está {whose}, qué le ha pasado últimamente y si hay algo que \
                     hacer."
                );
                (question, vec![subject], None)
            }
        };

        let now = scene.overview.now;
        let mut parts = vec![
            format!(
                "Es el {}. Todas las horas son de esa zona.",
                self.clock.full(now)
            ),
            self.everything(&scene),
        ];
        parts.extend(self.open_incidents(&scene).await?);
        parts.extend(self.ended_incidents(&scene).await?);
        parts.extend(self.measured_and_planned(&scene).await?);
        parts.push(self.lately(&scene, None, Duration::hours(24)).await?);

        let mut links = Vec::new();
        if let Some(id) = incident {
            parts.push(format!(
                "## La incidencia por la que se pregunta\n{}\n{}",
                said(self.incident(id).await?),
                said(self.causes(id).await?)
            ));
            links.push(Ask::Incident(id).button_apart("🚨 La incidencia"));
        }
        for subject in &elements {
            let detail = said(self.about(&scene, subject).await?);
            parts.push(format!(
                "## En detalle: {}\n{detail}",
                field(&subject.id, 100)
            ));
            let week = Duration::days(7);
            parts.push(self.lately(&scene, Some(subject), week).await?);
            let icon = scene.overview.entity(&subject.id);
            let icon = icon.map_or("▫️", |entity| health_icon(entity.health));
            let link = Ask::Element(Key::of(&subject.id));
            links.push(link.button_apart(format!("{icon} {}", clip(subject.called(), 28))));
        }
        // With nothing stored, that all was well is from before
        let headline = match self.blind(&scene.overview) {
            Some([blind, ..]) => blind,
            None => headline(&scene.overview),
        };
        Ok(Some(Brief {
            question,
            known: without_macs(&plain(&parts.join("\n\n")), HIDDEN),
            headline: headline.lines().next().unwrap_or_default().to_string(),
            links,
        }))
    }

    /// Everything that is checked, one by one.
    fn everything(&self, scene: &Scene) -> String {
        let overview = &scene.overview;
        let mut page = part("Cómo está todo", ROOM_FOR_ALL);
        for line in self.blind(overview).into_iter().flatten() {
            page.line(line);
        }
        page.line(headline(overview));
        for fact in self.facts(overview) {
            page.line(fact);
        }
        for entity in &overview.entities {
            let mut told = format!(
                "- {} {} · {} · {} {} · {}",
                health_icon(entity.health),
                field(called(entity), 100),
                type_name(&entity.entity_type),
                field(&entity.protocol, 20),
                field(&entity.target, 120),
                health_name(entity.health)
            );
            if let Some(since) = entity.since.filter(|_| entity.is_failing()) {
                told.push_str(&format!(" {}", self.clock.since(since, overview.now)));
            }
            if let Some(ms) = entity.latency_ms {
                told.push_str(&format!(" · {ms} ms"));
            }
            if let Some(error) = entity.error.as_ref().filter(|_| entity.is_failing()) {
                told.push_str(&format!(" · error: {}", field(error, 200)));
            }
            page.line(told);
        }
        page.finish()
    }

    async fn open_incidents(&self, scene: &Scene) -> Result<Option<String>> {
        let overview = &scene.overview;
        let total = overview.incidents.len();
        if total == 0 {
            return Ok(None);
        }
        let mut page = part(&format!("Incidencias abiertas: {total}"), ROOM);
        for (n, incident) in overview.incidents.iter().take(INCIDENTS).enumerate() {
            page.line(self.told_briefly(incident, scene));
            if n < EXPLAINED {
                let causes = root_cause::of_incident(self.pool(), incident, overview.now).await?;
                if let Some(cause) = causes.hypotheses.iter().find(|h| !is_rejected(h)) {
                    page.line(self.told_cause(cause));
                }
            }
        }
        Ok(Some(page.finish()))
    }

    async fn ended_incidents(&self, scene: &Scene) -> Result<Option<String>> {
        let store = IncidentStore::new(self.pool().clone());
        let (mut ended, _) = store.list_filtered(None, None, 50, 0).await?;
        ended.retain(|incident| !incident.is_active());
        if ended.is_empty() {
            return Ok(None);
        }
        // They come by when they were opened: one that took hours can be the last to end
        ended.sort_by_key(|i| Reverse(i.resolved_at.or(i.closed_at).unwrap_or(i.updated_at)));
        let mut page = part("Últimas incidencias que acabaron", ROOM);
        for incident in ended.iter().take(INCIDENTS) {
            page.line(self.told_briefly(incident, scene));
        }
        Ok(Some(page.finish()))
    }

    fn told_briefly(&self, incident: &Incident, scene: &Scene) -> String {
        let told = self.told_incident(incident, scene.overview.now);
        let element = field(&incident.entity_id, 100);
        let description = incident.description.as_deref();
        let description = description.map(|text| format!("\n   {}", field(text, 300)));
        format!(
            "{told} · elemento {element}{}",
            description.unwrap_or_default()
        )
    }

    /// What is waited for something that takes long with a lot of history. With two of them late,
    /// there is still half of the time for the rest: without them, a question can be answered.
    fn patience(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.config.telegram_bot.command_timeout_seconds) / 4
    }

    /// The anomalies, the objectives, the capacity, the silences, the other sites and the
    /// inventory: what there is of each.
    async fn measured_and_planned(&self, scene: &Scene) -> Result<Vec<String>> {
        let overview = &scene.overview;
        let now = overview.now;
        let mut parts = Vec::new();
        if !overview.anomalies.is_empty() {
            let mut page = part("Latencias fuera de lo normal", ROOM);
            for anomaly in &overview.anomalies {
                let since = anomaly.started_at.parse().ok();
                let since = since.map(|since| self.clock.since(since, now));
                page.line(format!(
                    "- {} · {} {}: {}",
                    field(&anomaly.entity_id, 100),
                    field(&anomaly.protocol, 20),
                    since.unwrap_or_default(),
                    field(&anomaly.description, 300)
                ));
            }
            parts.push(page.finish());
        }
        if !self.config.slo.objectives.is_empty() {
            let mut page = part("Objetivos de disponibilidad", ROOM);
            let until = Instant::now() + self.patience();
            for objective in self.config.slo.objectives.iter().take(OBJECTIVES) {
                let told = timeout_at(until, self.told_objective(objective, now));
                // It lets through what ends before its clock moves, a millisecond or two: with no
                // time left, none is started
                let told = match Instant::now() < until {
                    true => told.await.ok(),
                    false => None,
                };
                let Some(told) = told else {
                    page.line("- No ha dado tiempo a calcular los demás.");
                    break;
                };
                page.line(told?);
            }
            parts.push(page.finish());
        }
        if self.config.snmp.enabled {
            // If it is late, it will be there for the next question
            let told = match timeout(self.patience(), self.capacity()).await {
                Ok(capacity) => said(capacity?),
                Err(_) => "Todavía se está calculando la capacidad.".to_string(),
            };
            parts.push(format!("## SNMP\n{told}"));
        }
        let store = SilenceStore::new(self.pool().clone());
        let (mut silences, _) = store.list(false, now, u32::MAX, 0).await?;
        silences.retain(|silence| now < silence.effective_end());
        if !silences.is_empty() {
            let mut page = part("Silencios: de esto no se avisa", ROOM);
            for silence in &silences {
                page.line(self.told_silence(silence, now));
            }
            parts.push(page.finish());
        }
        if self.config.collector.enabled {
            parts.push(format!("## Otros Netwatch\n{}", said(self.sites().await?)));
        }
        if self.config.inventory.listed() > 0 {
            let source = SystemDiscoverySource;
            let report = drift::report(self.pool(), &source, &self.config, now).await?;
            let report = report.without_macs();
            let mut page = part("Inventario: lo que no es como debería", ROOM);
            for finding in &report.items {
                page.line(self.told_finding(finding, report.compared_at));
            }
            if report.items.is_empty() {
                page.line("Todo es como debería.");
            }
            parts.push(page.finish());
        }
        Ok(parts)
    }

    /// What has happened, to everything or to something and what it needs. The last first.
    async fn lately(
        &self,
        scene: &Scene,
        whose: Option<&Subject>,
        long: Duration,
    ) -> Result<String> {
        let now = scene.overview.now;
        let title = match whose {
            None => "Qué ha pasado en las últimas 24 horas, lo último primero".to_string(),
            Some(subject) => format!(
                "Qué ha pasado en 7 días con {} y con lo que necesita, lo último primero",
                field(&subject.id, 100)
            ),
        };
        let whose = whose.map(|subject| (&scene.graph, &*subject.id, &*subject.entity_type));
        let timeline = self.timeline(whose, now - long, now).await?;
        let mut page = part(&title, ROOM);
        for entry in timeline.entries.iter().rev() {
            page.line(self.told_entry(entry, now));
        }
        if timeline.entries.is_empty() {
            page.line("Nada.");
        }
        Ok(page.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::metrics::AppMetrics;
    use crate::notifications::NotificationManager;
    use crate::storage::Storage;
    use crate::telegram_bot::screens::Reader;
    use serde_json::json;
    use std::sync::Arc;

    async fn screens(dir: &tempfile::TempDir, change: impl FnOnce(&mut Config)) -> Screens {
        let path = dir.path().join("test.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        let mut config = Config::default();
        change(&mut config);
        Screens::new(
            Arc::new(config),
            Arc::new(storage),
            Arc::new(AppMetrics::new()),
            Arc::new(NotificationManager::new()),
            Reader::Model,
        )
    }

    /// Nobody waits for more than these seconds. The tests say none or many, and so they do not
    /// depend on how fast the computer is.
    fn hurry(screens: &mut Screens, seconds: u64) {
        let mut config = Config::clone(&screens.config);
        config.telegram_bot.command_timeout_seconds = seconds;
        screens.config = Arc::new(config);
    }

    async fn told(screens: &Screens) -> String {
        let wanted = Wanted::Question("¿qué tal?".to_string());
        screens.brief(&wanted, &[]).await.unwrap().unwrap().known
    }

    /// With a million points of history it takes longer than what somebody waits.
    #[tokio::test]
    async fn the_capacity_does_not_hold_an_answer_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut screens = screens(&dir, |config| config.snmp.enabled = true).await;
        let working = screens.last_capacity.clone().lock_owned().await;
        hurry(&mut screens, 0);
        let told_late = told(&screens).await;
        assert!(
            told_late.contains("Todavía se está calculando"),
            "{told_late}"
        );
        assert!(told_late.contains("## Qué ha pasado"), "{told_late}");
        drop(working);
        hurry(&mut screens, 600);
        let told_then = told(&screens).await;
        assert!(told_then.contains("Sin datos. Salen de los dispositivos SNMP"));
    }

    #[tokio::test]
    async fn neither_do_the_objectives() {
        let dir = tempfile::tempdir().unwrap();
        let objectives =
            json!([{"entity_id": "web", "target": 99}, {"entity_id": "db", "target": 99}]);
        let screens = screens(&dir, |config| {
            config.slo.objectives = serde_json::from_value(objectives).unwrap();
        });
        let mut screens = screens.await;
        hurry(&mut screens, 600);
        assert!(told(&screens).await.contains("db"));
        hurry(&mut screens, 0);
        let told = told(&screens).await;
        assert!(
            told.contains("No ha dado tiempo a calcular los demás"),
            "{told}"
        );
    }
}
