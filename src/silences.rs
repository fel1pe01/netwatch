//! Maintenance silences (Objective 12).
//!
//! A silence suppresses incident creation/notifications for matching entities during a
//! time window. Checks keep running and their results keep being persisted. Silences are
//! never deleted: cancelling records who and when, so the history stays auditable.

use chrono::{DateTime, Datelike, Duration, NaiveTime, SecondsFormat, TimeZone, Utc, Weekday};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use thiserror::Error;
use uuid::Uuid;

/// Longest allowed one-off silence; forgotten open-ended silences are a known risk.
pub const MAX_SILENCE_HOURS: i64 = 24 * 30;
/// Longest validity of a recurring silence (its windows repeat inside this range).
pub const MAX_RECURRING_DAYS: i64 = 365;
/// One-off silences older than this are reported as stale (see `netwatch_silences_stale`).
pub const STALE_AFTER_DAYS: i64 = 3;
const MAX_REASON_LEN: usize = 500;
const MAX_FIELD_LEN: usize = 200;

#[derive(Debug, Error)]
pub enum SilenceError {
    #[error("invalid silence: {0}")]
    Invalid(String),
    #[error("silence not found: {0}")]
    NotFound(String),
    #[error("silence already cancelled: {0}")]
    AlreadyCancelled(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("date parse error: {0}")]
    DateParse(#[from] chrono::ParseError),
}

/// Weekly schedule, evaluated in UTC: on each listed day the silence is active from `start`
/// for `duration_minutes` (a window may run past midnight).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Recurrence {
    /// Lowercase three-letter weekdays: mon, tue, wed, thu, fri, sat, sun
    pub days: Vec<String>,
    /// `HH:MM`
    pub start: String,
    /// 1..=1440
    pub duration_minutes: u32,
}

fn weekday_of(name: &str) -> Option<Weekday> {
    match name {
        "mon" => Some(Weekday::Mon),
        "tue" => Some(Weekday::Tue),
        "wed" => Some(Weekday::Wed),
        "thu" => Some(Weekday::Thu),
        "fri" => Some(Weekday::Fri),
        "sat" => Some(Weekday::Sat),
        "sun" => Some(Weekday::Sun),
        _ => None,
    }
}

impl Recurrence {
    pub fn validate(&self) -> Result<(), SilenceError> {
        let bad = |m: &str| Err(SilenceError::Invalid(format!("recurrence: {}", m)));
        if self.days.is_empty() || self.days.len() > 7 {
            return bad("days must list 1-7 weekdays");
        }
        if self.days.iter().any(|d| weekday_of(d).is_none()) {
            return bad("days must be mon, tue, wed, thu, fri, sat or sun");
        }
        if NaiveTime::parse_from_str(&self.start, "%H:%M").is_err() {
            return bad("start must be HH:MM");
        }
        if !(1..=1440).contains(&self.duration_minutes) {
            return bad("duration_minutes must be between 1 and 1440");
        }
        Ok(())
    }

    /// Whether `at` falls inside any window of the schedule.
    pub fn is_in_window(&self, at: DateTime<Utc>) -> bool {
        let Ok(start) = NaiveTime::parse_from_str(&self.start, "%H:%M") else {
            return false;
        };
        let days: Vec<Weekday> = self.days.iter().filter_map(|d| weekday_of(d)).collect();
        // A window lasts at most 24 h, so only today's and yesterday's occurrences can cover `at`
        (0..=1).any(|back| {
            let date = at.date_naive() - Duration::days(back);
            if !days.contains(&date.weekday()) {
                return false;
            }
            let begin = Utc.from_utc_datetime(&date.and_time(start));
            begin <= at && at < begin + Duration::minutes(i64::from(self.duration_minutes))
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Silence {
    pub id: String,
    /// Exact entity id to silence (e.g. `device-1`); `None` matches any entity.
    pub entity_id: Option<String>,
    /// Entity type (case-insensitive: device, interface, service...); `None` matches any type.
    pub entity_type: Option<String>,
    pub reason: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub starts_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub cancelled_by: Option<String>,
    /// `None` for a one-off silence covering `starts_at..expires_at`
    pub recurrence: Option<Recurrence>,
}

impl Silence {
    /// End of the effective validity: cancelling early shortens it.
    pub fn effective_end(&self) -> DateTime<Utc> {
        self.cancelled_at
            .map_or(self.expires_at, |c| c.min(self.expires_at))
    }

    /// Whether this silence suppressed alerts at `at` (also for past instants).
    pub fn covers(&self, at: DateTime<Utc>) -> bool {
        self.starts_at <= at
            && at < self.effective_end()
            && self.recurrence.as_ref().is_none_or(|r| r.is_in_window(at))
    }

    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.cancelled_at.is_none() && self.covers(now)
    }

    /// One-off silence that has been active for a long time: likely forgotten.
    pub fn is_stale_at(&self, now: DateTime<Utc>) -> bool {
        self.recurrence.is_none()
            && self.is_active_at(now)
            && now - self.created_at > Duration::days(STALE_AFTER_DAYS)
    }

    pub fn matches(&self, entity_id: &str, entity_type: &str) -> bool {
        self.entity_id.as_deref().is_none_or(|id| id == entity_id)
            && self
                .entity_type
                .as_deref()
                .is_none_or(|t| t.eq_ignore_ascii_case(entity_type))
    }
}

/// Input for [`SilenceStore::create`]; validated before persisting.
#[derive(Debug, Clone)]
pub struct NewSilence {
    pub entity_id: Option<String>,
    pub entity_type: Option<String>,
    pub reason: String,
    pub created_by: String,
    pub starts_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub recurrence: Option<Recurrence>,
}

fn ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[derive(sqlx::FromRow)]
struct SilenceRow {
    id: String,
    entity_id: Option<String>,
    entity_type: Option<String>,
    reason: String,
    created_by: String,
    created_at: String,
    starts_at: String,
    expires_at: String,
    cancelled_at: Option<String>,
    cancelled_by: Option<String>,
    recurrence: Option<String>,
}

impl SilenceRow {
    fn into_silence(self) -> Result<Silence, SilenceError> {
        Ok(Silence {
            id: self.id,
            entity_id: self.entity_id,
            entity_type: self.entity_type,
            reason: self.reason,
            created_by: self.created_by,
            created_at: self.created_at.parse()?,
            starts_at: self.starts_at.parse()?,
            expires_at: self.expires_at.parse()?,
            cancelled_at: self.cancelled_at.map(|s| s.parse()).transpose()?,
            cancelled_by: self.cancelled_by,
            recurrence: self.recurrence.and_then(|r| serde_json::from_str(&r).ok()),
        })
    }
}

#[derive(Clone)]
pub struct SilenceStore {
    pool: SqlitePool,
}

impl SilenceStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, new: NewSilence) -> Result<Silence, SilenceError> {
        let now = Utc::now();
        let starts_at = new.starts_at.unwrap_or(now);
        let entity_id = normalize(new.entity_id, "entity_id")?;
        let entity_type = normalize(new.entity_type, "entity_type")?;
        if entity_id.is_none() && entity_type.is_none() {
            return Err(SilenceError::Invalid(
                "entity_id or entity_type is required".to_string(),
            ));
        }
        let reason = new.reason.trim().to_string();
        if reason.is_empty() || reason.len() > MAX_REASON_LEN {
            return Err(SilenceError::Invalid(format!(
                "reason is required (max {} characters)",
                MAX_REASON_LEN
            )));
        }
        if new.expires_at <= starts_at {
            return Err(SilenceError::Invalid(
                "expires_at must be after starts_at".to_string(),
            ));
        }
        if new.expires_at <= now {
            return Err(SilenceError::Invalid(
                "expires_at must be in the future".to_string(),
            ));
        }
        match &new.recurrence {
            None if new.expires_at - starts_at > Duration::hours(MAX_SILENCE_HOURS) => {
                return Err(SilenceError::Invalid(format!(
                    "silence cannot last more than {} hours",
                    MAX_SILENCE_HOURS
                )));
            }
            Some(r) => {
                r.validate()?;
                if new.expires_at - starts_at > Duration::days(MAX_RECURRING_DAYS) {
                    return Err(SilenceError::Invalid(format!(
                        "a recurring silence cannot stay valid for more than {} days",
                        MAX_RECURRING_DAYS
                    )));
                }
            }
            None => {}
        }

        let silence = Silence {
            id: Uuid::new_v4().to_string(),
            entity_id,
            entity_type,
            reason,
            created_by: new.created_by,
            created_at: now,
            starts_at,
            expires_at: new.expires_at,
            cancelled_at: None,
            cancelled_by: None,
            recurrence: new.recurrence,
        };
        sqlx::query(
            "INSERT INTO silences (id, entity_id, entity_type, reason, created_by, created_at, \
             starts_at, expires_at, recurrence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&silence.id)
        .bind(&silence.entity_id)
        .bind(&silence.entity_type)
        .bind(&silence.reason)
        .bind(&silence.created_by)
        .bind(ts(silence.created_at))
        .bind(ts(silence.starts_at))
        .bind(ts(silence.expires_at))
        .bind(
            silence
                .recurrence
                .as_ref()
                .and_then(|r| serde_json::to_string(r).ok()),
        )
        .execute(&self.pool)
        .await?;
        Ok(silence)
    }

    pub async fn find_by_id(&self, id: &str) -> Result<Option<Silence>, SilenceError> {
        let row = sqlx::query_as::<_, SilenceRow>("SELECT * FROM silences WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(SilenceRow::into_silence).transpose()
    }

    /// Newest first. With `only_active`, keeps silences active at `now`.
    pub async fn list(
        &self,
        only_active: bool,
        now: DateTime<Utc>,
        limit: u32,
        offset: u32,
    ) -> Result<(Vec<Silence>, usize), SilenceError> {
        let rows = sqlx::query_as::<_, SilenceRow>(
            "SELECT * FROM silences ORDER BY created_at DESC, id DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut all = rows
            .into_iter()
            .map(SilenceRow::into_silence)
            .collect::<Result<Vec<_>, _>>()?;
        if only_active {
            all.retain(|s| s.is_active_at(now));
        }
        let total = all.len();
        let page = all
            .into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect();
        Ok((page, total))
    }

    /// Silences (including cancelled/expired ones) whose effective window overlaps
    /// `[from, to]`; used to exclude planned maintenance from SLO calculations.
    pub async fn list_overlapping(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<Silence>, SilenceError> {
        let rows = sqlx::query_as::<_, SilenceRow>(
            "SELECT * FROM silences WHERE expires_at > ? AND starts_at < ?",
        )
        .bind(ts(from))
        .bind(ts(to))
        .fetch_all(&self.pool)
        .await?;
        let silences = rows
            .into_iter()
            .map(SilenceRow::into_silence)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(silences
            .into_iter()
            .filter(|s| s.cancelled_at.is_none_or(|c| c > from))
            .collect())
    }

    pub async fn cancel(&self, id: &str, actor: &str) -> Result<Silence, SilenceError> {
        let existing = self
            .find_by_id(id)
            .await?
            .ok_or_else(|| SilenceError::NotFound(id.to_string()))?;
        if existing.cancelled_at.is_some() {
            return Err(SilenceError::AlreadyCancelled(id.to_string()));
        }
        let now = Utc::now();
        sqlx::query("UPDATE silences SET cancelled_at = ?, cancelled_by = ? WHERE id = ?")
            .bind(ts(now))
            .bind(actor)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(Silence {
            cancelled_at: Some(now),
            cancelled_by: Some(actor.to_string()),
            ..existing
        })
    }

    /// Remembers a firing event suppressed by a silence (latest per dedup_key).
    pub async fn defer_event(
        &self,
        event: &crate::events::Event,
        entity_type: &str,
    ) -> Result<(), SilenceError> {
        let json = serde_json::to_string(event)
            .map_err(|e| SilenceError::Invalid(format!("event not serializable: {}", e)))?;
        sqlx::query(
            "INSERT OR REPLACE INTO deferred_alerts \
             (dedup_key, entity_id, entity_type, event_json, deferred_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&event.dedup_key)
        .bind(&event.entity_id)
        .bind(entity_type)
        .bind(json)
        .bind(ts(Utc::now()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Drops deferred events of an entity whose condition has cleared.
    pub async fn discard_deferred(
        &self,
        entity_id: &str,
        entity_type: &str,
    ) -> Result<(), SilenceError> {
        sqlx::query("DELETE FROM deferred_alerts WHERE entity_id = ? AND entity_type = ?")
            .bind(entity_id)
            .bind(entity_type)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Removes and returns every deferred event. Undecodable rows are dropped with a warning.
    pub async fn take_deferred(&self) -> Result<Vec<crate::events::Event>, SilenceError> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT dedup_key, event_json FROM deferred_alerts ORDER BY deferred_at",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut events = Vec::new();
        for (key, json) in rows {
            let removed = sqlx::query("DELETE FROM deferred_alerts WHERE dedup_key = ?")
                .bind(&key)
                .execute(&self.pool)
                .await?;
            if removed.rows_affected() == 0 {
                continue;
            }
            match serde_json::from_str(&json) {
                Ok(event) => events.push(event),
                Err(e) => tracing::warn!("Dropping undecodable deferred alert {}: {}", key, e),
            }
        }
        Ok(events)
    }

    /// First silence active at `now` that matches the entity, if any.
    pub async fn find_active_for(
        &self,
        entity_id: &str,
        entity_type: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Silence>, SilenceError> {
        let rows = sqlx::query_as::<_, SilenceRow>(
            "SELECT * FROM silences WHERE cancelled_at IS NULL AND expires_at > ? \
             ORDER BY created_at DESC",
        )
        .bind(ts(now))
        .fetch_all(&self.pool)
        .await?;
        for row in rows {
            let silence = row.into_silence()?;
            if silence.is_active_at(now) && silence.matches(entity_id, entity_type) {
                return Ok(Some(silence));
            }
        }
        Ok(None)
    }
}

fn normalize(value: Option<String>, field: &str) -> Result<Option<String>, SilenceError> {
    match value.map(|v| v.trim().to_string()) {
        None => Ok(None),
        Some(v) if v.is_empty() => Ok(None),
        Some(v) if v.len() > MAX_FIELD_LEN => Err(SilenceError::Invalid(format!(
            "{} must be at most {} characters",
            field, MAX_FIELD_LEN
        ))),
        Some(v) => Ok(Some(v)),
    }
}
