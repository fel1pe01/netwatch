//! Maintenance silences (Objective 12).
//!
//! A silence suppresses incident creation/notifications for matching entities during a
//! time window. Checks keep running and their results keep being persisted. Cancelling a
//! silence records who and when; it stays for as long as the incidents of its time.

use crate::config::{web_url, SyntheticCheckType};
use chrono::{
    DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, NaiveTime, SecondsFormat, TimeZone,
    Timelike, Utc, Weekday,
};
use ipnet::IpNet;
use jiff::tz::{AmbiguousOffset, TimeZone as Tz};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::IpAddr;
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
const MAX_TAG_LEN: usize = 64;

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

/// Recurring schedule: on each matching day the silence is active from `start` for
/// `duration_minutes` (a window may run past midnight). Days and `start` are local to
/// `timezone` (IANA name, default UTC), so a window keeps its local time across
/// daylight-saving changes.
///
/// - weekly: `days`
/// - n-th weekday of the month: `days` plus `weeks_of_month` (1-5, -1 = last)
/// - monthly by date: `days_of_month` (1-31; a day a month lacks does not occur)
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Recurrence {
    /// Lowercase three-letter weekdays: mon, tue, wed, thu, fri, sat, sun
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<String>,
    /// With `days`: only these occurrences of the weekday in its month (1-5, -1 = last)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weeks_of_month: Vec<i8>,
    /// Days of the month (1-31), instead of `days`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days_of_month: Vec<u8>,
    /// `HH:MM`
    pub start: String,
    /// 1..=1440
    pub duration_minutes: u32,
    /// IANA time zone of `days` and `start`, e.g. `Europe/Madrid` (default UTC)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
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
        match (self.days.is_empty(), self.days_of_month.is_empty()) {
            (true, true) => return bad("give days (weekly) or days_of_month (monthly)"),
            (false, false) => return bad("days and days_of_month cannot be combined"),
            _ => {}
        }
        if self.days.len() > 7 {
            return bad("days must list 1-7 weekdays");
        }
        if self.days.iter().any(|d| weekday_of(d).is_none()) {
            return bad("days must be mon, tue, wed, thu, fri, sat or sun");
        }
        if !self.weeks_of_month.is_empty() && self.days.is_empty() {
            return bad("weeks_of_month needs days");
        }
        if self.weeks_of_month.len() > 6
            || self.weeks_of_month.iter().any(|w| !matches!(w, -1 | 1..=5))
        {
            return bad("weeks_of_month must be 1-5, or -1 for the last one");
        }
        if self.days_of_month.len() > 31 || self.days_of_month.iter().any(|d| !(1..=31).contains(d))
        {
            return bad("days_of_month must be between 1 and 31");
        }
        if NaiveTime::parse_from_str(&self.start, "%H:%M").is_err() {
            return bad("start must be HH:MM");
        }
        if !(1..=1440).contains(&self.duration_minutes) {
            return bad("duration_minutes must be between 1 and 1440");
        }
        if self.time_zone().is_none() {
            return bad("timezone must be an IANA name such as Europe/Madrid");
        }
        Ok(())
    }

    fn time_zone(&self) -> Option<Tz> {
        match self.timezone.as_deref() {
            None => Some(Tz::UTC),
            Some(name) if name.len() <= 64 => Tz::get(name).ok(),
            Some(_) => None,
        }
    }

    /// Whether a window starts on this local date.
    fn occurs_on(&self, date: NaiveDate) -> bool {
        if !self.days_of_month.is_empty() {
            return u8::try_from(date.day()).is_ok_and(|d| self.days_of_month.contains(&d));
        }
        self.days
            .iter()
            .any(|d| weekday_of(d) == Some(date.weekday()))
            && (self.weeks_of_month.is_empty()
                || self
                    .weeks_of_month
                    .iter()
                    .any(|&n| week_of_month_matches(date, n)))
    }

    /// Whether `at` falls inside any window of the schedule.
    pub fn is_in_window(&self, at: DateTime<Utc>) -> bool {
        let (Ok(start), Some(tz)) = (
            NaiveTime::parse_from_str(&self.start, "%H:%M"),
            self.time_zone(),
        ) else {
            return false;
        };
        let duration = Duration::minutes(i64::from(self.duration_minutes));
        let Ok(instant) = jiff::Timestamp::from_second(at.timestamp()) else {
            return false;
        };
        let offset = Duration::seconds(i64::from(tz.to_offset(instant).seconds()));
        let Some(today) = at.naive_utc().checked_add_signed(offset).map(|t| t.date()) else {
            return false;
        };
        // A window lasts at most 24 h (25 local hours across a DST change), so only
        // windows starting on the last three local days can cover `at`.
        (0..=2).any(|back| {
            let date = today - Duration::days(back);
            self.occurs_on(date)
                && local_start(&tz, date.and_time(start))
                    .is_some_and(|begin| begin <= at && at < begin + duration)
        })
    }
}

/// Whether `date` is the n-th occurrence (1-based; -1 = last) of its weekday in its month.
fn week_of_month_matches(date: NaiveDate, n: i8) -> bool {
    if n == -1 {
        return (date + Duration::days(7)).month() != date.month();
    }
    i64::from(n) == i64::from((date.day() - 1) / 7 + 1)
}

/// UTC instant of a local start time. A repeated hour (DST end) uses its first
/// occurrence; a skipped one (DST start) begins when the clock resumes.
fn local_start(tz: &Tz, local: NaiveDateTime) -> Option<DateTime<Utc>> {
    // Gaps last at most a few hours; step forward until the clock exists again.
    for shift in 0..=180 {
        let candidate = local.checked_add_signed(Duration::minutes(shift))?;
        let civil = jiff::civil::DateTime::new(
            i16::try_from(candidate.year()).ok()?,
            i8::try_from(candidate.month()).ok()?,
            i8::try_from(candidate.day()).ok()?,
            i8::try_from(candidate.hour()).ok()?,
            i8::try_from(candidate.minute()).ok()?,
            0,
            0,
        )
        .ok()?;
        let offset = match tz.to_ambiguous_timestamp(civil).offset() {
            AmbiguousOffset::Unambiguous { offset } => offset,
            AmbiguousOffset::Fold { before, .. } => before,
            AmbiguousOffset::Gap { .. } => continue,
        };
        let utc = candidate.checked_sub_signed(Duration::seconds(i64::from(offset.seconds())))?;
        return Some(Utc.from_utc_datetime(&utc));
    }
    None
}

/// What a silence is matched against: an entity plus the addresses and tags it is
/// known by (see [`EntityLabels`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SilenceTarget {
    pub entity_id: String,
    pub entity_type: String,
    pub addresses: Vec<IpAddr>,
    pub tags: Vec<String>,
}

impl SilenceTarget {
    /// The id itself gives an address when it is an IP (discovered devices) or `gateway-<ip>`.
    pub fn new(entity_id: &str, entity_type: &str) -> Self {
        let mut target = Self {
            entity_id: entity_id.to_string(),
            entity_type: entity_type.to_string(),
            ..Default::default()
        };
        target.add_address_of(entity_id.strip_prefix("gateway-").unwrap_or(entity_id));
        target
    }

    /// Adds the address of a check target when it is an IP literal; see [`ip_literal`].
    pub fn add_address_of(&mut self, target: &str) {
        if let Some(ip) = ip_literal(target) {
            if !self.addresses.contains(&ip) {
                self.addresses.push(ip);
            }
        }
    }
}

/// The IP of a target written as an IP literal: `10.0.0.1`, `10.0.0.1:443`,
/// `[2001:db8::1]:443` or `https://10.0.0.1/health`. Host names are not resolved.
pub fn ip_literal(target: &str) -> Option<IpAddr> {
    let target = target.trim();
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(addr) = target.parse::<std::net::SocketAddr>() {
        return Some(addr.ip());
    }
    match url::Url::parse(target).ok()?.host()? {
        url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        url::Host::Domain(_) => None,
    }
}

/// Addresses and tags of the configured entities (synthetic checks and SNMP targets),
/// used by `subnet` and `tag` silences.
#[derive(Debug, Clone, Default)]
pub struct EntityLabels {
    entities: HashMap<String, (Vec<IpAddr>, Vec<String>)>,
}

impl EntityLabels {
    pub fn from_config(config: &crate::config::Config) -> Self {
        let mut labels = Self::default();
        for check in &config.synthetic_checks.checks {
            let address = match check.check_type {
                // With a path, and usually without the scheme
                SyntheticCheckType::Http | SyntheticCheckType::Https => {
                    ip_literal(&web_url("http", &check.target))
                }
                _ => ip_literal(&check.target),
            };
            labels.insert(&check.id, address.into_iter().collect(), check.tags.clone());
        }
        for target in &config.snmp.targets {
            labels.insert(&target.id, vec![target.address], target.tags.clone());
        }
        labels
    }

    pub fn insert(&mut self, entity_id: &str, addresses: Vec<IpAddr>, tags: Vec<String>) {
        let (known, known_tags) = self.entities.entry(entity_id.to_string()).or_default();
        for address in addresses {
            if !known.contains(&address) {
                known.push(address);
            }
        }
        for tag in tags {
            if !known_tags.contains(&tag) {
                known_tags.push(tag);
            }
        }
    }

    pub fn target(&self, entity_id: &str, entity_type: &str) -> SilenceTarget {
        let mut target = SilenceTarget::new(entity_id, entity_type);
        if let Some((addresses, tags)) = self.entities.get(entity_id) {
            for address in addresses {
                if !target.addresses.contains(address) {
                    target.addresses.push(*address);
                }
            }
            target.tags.extend(tags.iter().cloned());
        }
        target
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Silence {
    pub id: String,
    /// Exact entity id to silence (e.g. `device-1`); `None` matches any entity.
    pub entity_id: Option<String>,
    /// Entity type (case-insensitive: device, interface, service...); `None` matches any type.
    pub entity_type: Option<String>,
    /// CIDR: matches entities with an address inside it; `None` matches any address.
    #[serde(default)]
    pub subnet: Option<String>,
    /// Matches entities carrying this tag (case-insensitive); `None` matches any.
    #[serde(default)]
    pub tag: Option<String>,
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

    /// Matches by id and type, with the addresses the id itself gives (an IP or
    /// `gateway-<ip>`); use [`Silence::matches_target`] to include tags and the
    /// addresses of configured entities.
    pub fn matches(&self, entity_id: &str, entity_type: &str) -> bool {
        self.matches_target(&SilenceTarget::new(entity_id, entity_type))
    }

    /// Every selector given must match (an unparseable stored subnet matches nothing).
    pub fn matches_target(&self, target: &SilenceTarget) -> bool {
        self.entity_id
            .as_deref()
            .is_none_or(|id| id == target.entity_id)
            && self
                .entity_type
                .as_deref()
                .is_none_or(|t| t.eq_ignore_ascii_case(&target.entity_type))
            && self.subnet.as_deref().is_none_or(|subnet| {
                subnet
                    .parse::<IpNet>()
                    .is_ok_and(|net| target.addresses.iter().any(|ip| net.contains(ip)))
            })
            && self
                .tag
                .as_deref()
                .is_none_or(|tag| target.tags.iter().any(|t| t.eq_ignore_ascii_case(tag)))
    }
}

/// Input for [`SilenceStore::create`]; validated before persisting.
#[derive(Debug, Clone, Default)]
pub struct NewSilence {
    pub entity_id: Option<String>,
    pub entity_type: Option<String>,
    /// CIDR, or a single IP (stored as /32 or /128)
    pub subnet: Option<String>,
    pub tag: Option<String>,
    pub reason: String,
    pub created_by: String,
    pub starts_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub recurrence: Option<Recurrence>,
}

fn ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Deletes the silences that ended, or were cancelled, `days` ago.
pub async fn prune(pool: &SqlitePool, now: DateTime<Utc>, days: u32) -> Result<u64, sqlx::Error> {
    let deleted = sqlx::query(
        "DELETE FROM silences WHERE MIN(expires_at, COALESCE(cancelled_at, expires_at)) < ?",
    )
    .bind(ts(now - Duration::days(i64::from(days))))
    .execute(pool)
    .await?;
    Ok(deleted.rows_affected())
}

#[derive(sqlx::FromRow)]
struct SilenceRow {
    id: String,
    entity_id: Option<String>,
    entity_type: Option<String>,
    subnet: Option<String>,
    tag: Option<String>,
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
            subnet: self.subnet,
            tag: self.tag,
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
        let subnet = normalize(new.subnet, "subnet")?
            .map(|s| parse_subnet(&s))
            .transpose()?;
        let tag = normalize(new.tag, "tag")?;
        if tag
            .as_deref()
            .is_some_and(|t| t.len() > MAX_TAG_LEN || t.chars().any(char::is_control))
        {
            return Err(SilenceError::Invalid(format!(
                "tag must be at most {} printable characters",
                MAX_TAG_LEN
            )));
        }
        if entity_id.is_none() && entity_type.is_none() && subnet.is_none() && tag.is_none() {
            return Err(SilenceError::Invalid(
                "one of entity_id, entity_type, subnet or tag is required".to_string(),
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
            subnet,
            tag,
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
            "INSERT INTO silences (id, entity_id, entity_type, subnet, tag, reason, created_by, \
             created_at, starts_at, expires_at, recurrence) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&silence.id)
        .bind(&silence.entity_id)
        .bind(&silence.entity_type)
        .bind(&silence.subnet)
        .bind(&silence.tag)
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

    /// Remembers a firing event that opens no incident for now, because of a silence or of the
    /// outage of something the entity depends on (latest per dedup_key).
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

    /// Drops the deferred firing event with this dedup key: its condition has cleared.
    pub async fn discard_deferred(&self, dedup_key: &str) -> Result<(), SilenceError> {
        sqlx::query("DELETE FROM deferred_alerts WHERE dedup_key = ?")
            .bind(dedup_key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The deferred events, oldest first. Undecodable rows are dropped with a warning.
    pub async fn deferred(&self) -> Result<Vec<crate::events::Event>, SilenceError> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT dedup_key, event_json FROM deferred_alerts ORDER BY deferred_at",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut events = Vec::with_capacity(rows.len());
        for (key, json) in rows {
            match serde_json::from_str(&json) {
                Ok(event) => events.push(event),
                Err(e) => {
                    tracing::warn!("Dropping undecodable deferred alert {}: {}", key, e);
                    self.discard_deferred(&key).await?;
                }
            }
        }
        Ok(events)
    }

    /// Silences in force at `now`, newest first.
    pub async fn active_at(&self, now: DateTime<Utc>) -> Result<Vec<Silence>, SilenceError> {
        let rows = sqlx::query_as::<_, SilenceRow>(
            "SELECT * FROM silences WHERE cancelled_at IS NULL AND expires_at > ? \
             ORDER BY created_at DESC",
        )
        .bind(ts(now))
        .fetch_all(&self.pool)
        .await?;
        let mut silences = rows
            .into_iter()
            .map(SilenceRow::into_silence)
            .collect::<Result<Vec<_>, _>>()?;
        silences.retain(|s| s.is_active_at(now));
        Ok(silences)
    }

    /// First silence active at `now` that matches the target, if any.
    pub async fn find_active_for(
        &self,
        target: &SilenceTarget,
        now: DateTime<Utc>,
    ) -> Result<Option<Silence>, SilenceError> {
        let active = self.active_at(now).await?;
        Ok(active.into_iter().find(|s| s.matches_target(target)))
    }
}

/// A CIDR (host bits cleared) or a single IP, stored in canonical form.
fn parse_subnet(value: &str) -> Result<String, SilenceError> {
    let net = match value.parse::<IpNet>() {
        Ok(net) => net.trunc(),
        Err(_) => value.parse::<IpAddr>().map(IpNet::from).map_err(|_| {
            SilenceError::Invalid("subnet must be a CIDR such as 10.1.0.0/16".to_string())
        })?,
    };
    Ok(net.to_string())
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
