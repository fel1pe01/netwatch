//! What the bot does when somebody says so with a button: only with
//! `telegram_bot.actions_enabled`, and signed with who pressed it.

use super::buttons::{About, Action, Ask};
use super::screens::{Reply, Screens};
use crate::anomaly;
use crate::incidents::{self, IncidentError, IncidentState, IncidentStore};
use crate::silences::{NewSilence, SilenceError, SilenceStore};
use crate::telegram_api::Button;
use crate::telegram_text::{field, state_name, Page};
use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use std::future::Future;
use tracing::{info, warn};
use uuid::Uuid;

/// For how many hours something can be silenced.
const HOURS: [(u8, &str); 4] = [(1, "1 h"), (4, "4 h"), (24, "1 día"), (168, "7 días")];
/// What the silences and the incidents say of where it was done.
const REASON: &str = "Desde Telegram";

impl Screens {
    pub(super) async fn act(&self, action: Action, actor: &str) -> Result<Reply> {
        if !self.can_act() {
            return Ok(Reply::notice(
                "Desde aquí solo se puede mirar: telegram_bot.actions_enabled está desactivado",
            ));
        }
        match action {
            Action::Acknowledge(id) => {
                let (to, done) = (IncidentState::Acknowledged, "Anotado: te ocupas tú");
                self.change(id, to, done, actor).await
            }
            Action::Resolve(id, true) => {
                let (to, done) = (IncidentState::Resolved, "Incidencia resuelta");
                self.change(id, to, done, actor).await
            }
            Action::Close(id, true) => {
                let (to, done) = (IncidentState::Closed, "Incidencia cerrada");
                self.change(id, to, done, actor).await
            }
            Action::Resolve(id, false) => {
                let sure = Ask::Do(Action::Resolve(id, true)).button("✅ Sí, resolver");
                let what = "✅ <b>¿Dar por resuelta esta incidencia?</b>";
                let mind =
                    "Si el problema sigue, no volverá a avisar hasta que se arregle y falle \
                            otra vez.";
                self.confirm(id, sure, what, mind).await
            }
            Action::Close(id, false) => {
                let sure = Ask::Do(Action::Close(id, true)).button("🔒 Sí, cerrar");
                let what = "🔒 <b>¿Cerrar esta incidencia?</b>";
                self.confirm(id, sure, what, "Ya no se podrá volver a abrir.")
                    .await
            }
            Action::Silence(about, hours) => self.silence(about, hours, actor).await,
            Action::Unsilence(id, sure) => self.unsilence(id, sure, actor).await,
            Action::FalsePositive(id) => {
                let id = id.to_string();
                let said = anomaly::give_feedback(self.pool(), &id, true, actor, Utc::now());
                if said.await?.is_none() {
                    return Ok(Reply::notice("Esa anomalía ya no existe"));
                }
                info!("{actor} says that the anomaly {id} is a false positive");
                let done = "Anotado: no avisará de lo mismo en 30 días";
                Ok(self.done(done, self.anomalies(0)).await)
            }
        }
    }

    /// Changes the state of an incident, which everybody in the chat is told of.
    async fn change(&self, id: Uuid, to: IncidentState, done: &str, actor: &str) -> Result<Reply> {
        let store = IncidentStore::new(self.pool().clone());
        let notifications = Some(&*self.notifications);
        let (by, reason) = (actor.to_string(), Some(REASON.to_string()));
        let (key, state) = (id.to_string(), to.clone());
        let changed = incidents::transition(&store, notifications, &key, state, by, reason);
        let notice = match changed.await {
            Ok(Some(_)) => {
                info!("{actor} changed the incident {id} to {to}");
                done.to_string()
            }
            Ok(None) => return Ok(Reply::notice("Esa incidencia ya no existe")),
            Err(IncidentError::InvalidTransition { from, .. }) => {
                format!("No se puede: la incidencia ya está {}", state_name(&from))
            }
            Err(e) => return Err(e.into()),
        };
        Ok(self.done(notice, self.incident(id)).await)
    }

    /// What to answer once something has been done, with how it is now. It has been done even if
    /// that cannot be shown.
    async fn done(
        &self,
        notice: impl Into<String>,
        shown: impl Future<Output = Result<Reply>>,
    ) -> Reply {
        let limit = self.config.telegram_bot.command_timeout_seconds;
        let shown = tokio::time::timeout(std::time::Duration::from_secs(limit), shown).await;
        let shown = shown.context("it takes too long").and_then(|shown| shown);
        let shown = shown.unwrap_or_else(|e| {
            warn!("telegram: something was done, and how it is now cannot be shown: {e:#}");
            Reply::default()
        });
        shown.with_notice(notice)
    }

    /// Asks again, because it cannot be undone or it has more effects than it seems.
    async fn confirm(&self, id: Uuid, sure: Button, what: &str, mind: &str) -> Result<Reply> {
        let Some(incident) = self.read_incident(id).await? else {
            return Ok(Reply::notice("Esa incidencia ya no existe"));
        };
        let mut page = Page::new(what);
        page.line(field(&incident.title, 300));
        page.blank();
        page.line(mind);
        let rows = vec![vec![sure, Ask::Incident(id).button("No, dejarla")]];
        Ok(self.question(page, rows))
    }

    /// Silences the alerts of something, or asks for how long.
    async fn silence(&self, about: About, hours: Option<u8>, actor: &str) -> Result<Reply> {
        let scene = self.scene().await?;
        let (id, back) = match &about {
            About::Incident(id) => {
                let incident = self.read_incident(*id).await?;
                (
                    incident.map(|incident| incident.entity_id),
                    Ask::Incident(*id),
                )
            }
            About::Element(key) => {
                let subject = self.subject(&scene, key).await?;
                (subject.map(|subject| subject.id), Ask::Element(key.clone()))
            }
        };
        let Some(id) = id else {
            return Ok(Reply::notice("Eso ya no existe"));
        };
        let Some(hours) = hours else {
            let mut page = Page::new("🔕 <b>¿Cuánto tiempo sin avisos?</b>");
            page.line(format!("De <b>{}</b>, pase lo que pase.", field(&id, 200)));
            page.blank();
            page.line("Lo que siga mal cuando acabe se avisará entonces.");
            let choices = HOURS.map(|(hours, text)| {
                Ask::Do(Action::Silence(about.clone(), Some(hours))).button(text)
            });
            let rows = vec![choices.to_vec(), vec![back.button("No, dejarlo")]];
            return Ok(self.question(page, rows));
        };
        // The buttons only have these
        if !HOURS.iter().any(|(known, _)| *known == hours) {
            return Ok(Reply::notice("Ese botón ya no vale"));
        }
        // Pressing twice, or two people at once, does not silence it twice
        let _one_at_a_time = self.silencing.lock().await;
        let now = Utc::now();
        let expires_at = now + Duration::hours(hours.into());
        let store = SilenceStore::new(self.pool().clone());
        let in_force = store.active_at(now).await?;
        let already = in_force.iter().find(|silence| {
            let only_this = silence.entity_id.as_deref() == Some(id.as_str())
                && silence.entity_type.is_none()
                && silence.subnet.is_none()
                && silence.tag.is_none()
                && silence.recurrence.is_none();
            only_this && silence.expires_at >= expires_at - Duration::minutes(1)
        });
        let until = already.map_or(expires_at, |silence| silence.expires_at);
        let until = self.clock.until(until, now);
        let notice = match already {
            Some(_) => format!("Ya estaba silenciado {until}"),
            None => {
                let silence = NewSilence {
                    entity_id: Some(id.clone()),
                    entity_type: None,
                    subnet: None,
                    tag: None,
                    reason: REASON.to_string(),
                    created_by: actor.to_string(),
                    starts_at: None,
                    expires_at,
                    recurrence: None,
                };
                let silence = store.create(silence).await?;
                info!(
                    "telegram: {actor} silenced {id} for {hours} h ({})",
                    silence.id
                );
                format!("Silenciado {until}")
            }
        };
        Ok(match about {
            About::Incident(id) => self.done(notice, self.incident(id)).await,
            About::Element(key) => self.done(notice, self.element(&key)).await,
        })
    }

    async fn unsilence(&self, id: Uuid, sure: bool, actor: &str) -> Result<Reply> {
        let store = SilenceStore::new(self.pool().clone());
        let gone = || Ok(Reply::notice("Ese silencio ya no existe"));
        let id_text = id.to_string();
        if !sure {
            let Some(silence) = store.find_by_id(&id_text).await? else {
                return gone();
            };
            let mut page = Page::new("🔔 <b>¿Quitar este silencio?</b>");
            page.line(self.told_silence(&silence, Utc::now()));
            page.blank();
            page.line("Se avisará de lo que siga mal.");
            let yes = Ask::Do(Action::Unsilence(id, true)).button("🔔 Sí, quitarlo");
            let rows = vec![vec![yes, Ask::Silences(0).button("No, dejarlo")]];
            return Ok(self.question(page, rows));
        }
        let notice = match store.cancel(&id_text, actor).await {
            Ok(_) => {
                info!("{actor} cancelled the silence {id}");
                "Silencio quitado"
            }
            Err(SilenceError::NotFound(_)) => return gone(),
            Err(SilenceError::AlreadyCancelled(_)) => "Ya se había quitado",
            Err(e) => return Err(e.into()),
        };
        Ok(self.done(notice, self.silences(0)).await)
    }
}
