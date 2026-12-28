//! Texts for Telegram, in Spanish like the web UI: HTML that is always valid and never too long,
//! and moments and durations as a person would say them.

use crate::incident_report::redact_str;
use crate::incidents::{IncidentSeverity, IncidentState};
use crate::telegram_api::MAX_TEXT_UNITS;
use chrono::{DateTime, Duration, NaiveDateTime, NaiveTime, Utc};
use jiff::tz::TimeZone;

/// Escapes a text for the HTML of Telegram.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// The text up to `max` characters, with an ellipsis if there was more.
pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// The text in pieces of `max` characters at most, cut between words if there are any.
pub fn pieces(text: &str, max: usize) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while let Some((end, _)) = rest.char_indices().nth(max.max(1)) {
        let space = rest[..end].rfind(char::is_whitespace);
        let (piece, more) = rest.split_at(space.filter(|at| *at > 0).unwrap_or(end));
        pieces.push(piece);
        rest = more.trim_start();
    }
    pieces.push(rest);
    pieces
}

/// What came from elsewhere (an error, a name, a reason), in one line, escaped and not too long.
/// Everybody in the chat reads it: the password of a URL, or a token, does not get there.
pub fn field(text: &str, max: usize) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    // Before cutting it, or half a secret would not be known as one
    escape(&clip(&redact_str(&line), max))
}

/// How long Telegram says that a text is.
pub fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

/// A text written here, as who reads it without its format would see it. What came from
/// elsewhere does not become a tag again: its `<` stays as `&lt;`.
pub fn plain(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if in_tag => {}
            _ => out.push(c),
        }
    }
    out.replace("&quot;", "\"").replace("&amp;", "&")
}

/// A message written line by line. What does not fit is left out in whole lines, so that no tag
/// stays open, and the message says so.
#[derive(Debug)]
pub struct Page {
    text: String,
    units: usize,
    left_out: usize,
    room: usize,
}

impl Default for Page {
    fn default() -> Self {
        Self::with_room(MAX_TEXT_UNITS - Self::LAST)
    }
}

impl Page {
    /// Room for telling that something was left out, and for a last line.
    const LAST: usize = 120;

    pub fn new(title: impl AsRef<str>) -> Self {
        let mut page = Self::default();
        page.line(title);
        page
    }

    /// For a message that ends with `last`, when it is longer than a date ([`Page::finish_with`]).
    pub fn before(last: &str) -> Self {
        Self::with_room(MAX_TEXT_UNITS.saturating_sub(Self::LAST + units(last)))
    }

    /// For something that is not a message, with another limit.
    pub fn with_room(room: usize) -> Self {
        Self {
            text: String::new(),
            units: 0,
            left_out: 0,
            room,
        }
    }

    /// Adds a line, or several that only make sense together. Its tags are closed in it.
    pub fn line(&mut self, line: impl AsRef<str>) {
        let line = line.as_ref();
        let more = units(line) + 1;
        // Once something is left out, what follows is too: a list with holes would mislead
        if self.left_out > 0 || self.units + more > self.room {
            self.left_out += line.lines().count().max(1);
            return;
        }
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(line);
        self.units += more;
    }

    pub fn blank(&mut self) {
        self.line("");
    }

    pub fn finish(mut self) -> String {
        if self.left_out > 0 {
            let more = count(self.left_out, "línea", "líneas");
            let more = format!("\n<i>… y {more} más</i>");
            self.text.push_str(&more);
        }
        self.text
    }

    /// With a short last line that is always there.
    pub fn finish_with(self, last: &str) -> String {
        format!("{}\n\n{last}", self.finish())
    }
}

/// The local time of who reads the messages (`telegram.timezone`).
#[derive(Debug, Clone)]
pub struct Clock {
    zone: TimeZone,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            zone: TimeZone::UTC,
        }
    }
}

impl Clock {
    /// `None` if there is no such zone.
    pub fn new(zone: &str) -> Option<Self> {
        let zone = TimeZone::get(zone.trim()).ok()?;
        Some(Self { zone })
    }

    /// The local date and time, and how the zone is called then.
    pub fn local(&self, at: DateTime<Utc>) -> (NaiveDateTime, String) {
        let Ok(instant) = jiff::Timestamp::from_second(at.timestamp()) else {
            return (at.naive_utc(), "UTC".to_string());
        };
        let info = self.zone.to_offset_info(instant);
        let offset = Duration::seconds(i64::from(info.offset().seconds()));
        let local = at.naive_utc().checked_add_signed(offset);
        (
            local.unwrap_or(at.naive_utc()),
            info.abbreviation().to_string(),
        )
    }

    /// `14:05` if it is today, `24/12 14:05` if it is not.
    pub fn at(&self, at: DateTime<Utc>, now: DateTime<Utc>) -> String {
        let (local, _) = self.local(at);
        let format = match local.date() == self.local(now).0.date() {
            true => "%H:%M",
            false => "%d/%m %H:%M",
        };
        local.format(format).to_string()
    }

    /// `desde las 14:05 (3 min)`, `desde el 24/12 14:05 (1 d 2 h)`
    pub fn since(&self, at: DateTime<Utc>, now: DateTime<Utc>) -> String {
        format!("desde {} ({})", self.the(at, now), lasted(now - at))
    }

    /// `hasta las 18:00`
    pub fn until(&self, at: DateTime<Utc>, now: DateTime<Utc>) -> String {
        format!("hasta {}", self.the(at, now))
    }

    /// `hace 20 s`, `el 24/12 14:05`
    pub fn ago(&self, at: DateTime<Utc>, now: DateTime<Utc>) -> String {
        match now - at < Duration::hours(24) {
            true => format!("hace {}", lasted(now - at)),
            false => self.the(at, now),
        }
    }

    /// A moment with its article: `las 14:05`, `la 01:05`, `el 24/12 14:05`.
    fn the(&self, at: DateTime<Utc>, now: DateTime<Utc>) -> String {
        let at = self.at(at, now);
        let article = match (at.contains('/'), at.starts_with("01:")) {
            (true, _) => "el",
            (_, true) => "la",
            _ => "las",
        };
        format!("{article} {at}")
    }

    /// `24/12/2026 14:05 CET`
    pub fn full(&self, at: DateTime<Utc>) -> String {
        let (local, zone) = self.local(at);
        format!("{} {zone}", local.format("%d/%m/%Y %H:%M"))
    }
}

/// `09:00`
pub fn time_of_day(text: &str) -> Option<NaiveTime> {
    NaiveTime::parse_from_str(text.trim(), "%H:%M").ok()
}

/// `45 s`, `12 min`, `3 h 20 min` or `2 d 4 h`.
pub fn lasted(duration: Duration) -> String {
    let seconds = duration.num_seconds().max(0);
    let two = |big: i64, one: &str, small: i64, other: &str| match small {
        0 => format!("{big} {one}"),
        _ => format!("{big} {one} {small} {other}"),
    };
    match seconds {
        0..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min", seconds / 60),
        3600..=86_399 => two(seconds / 3600, "h", seconds % 3600 / 60, "min"),
        _ => two(seconds / 86_400, "d", seconds % 86_400 / 3600, "h"),
    }
}

/// `1 incidencia`, `3 incidencias`
pub fn count(n: usize, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        _ => format!("{n} {many}"),
    }
}

/// A number with a decimal comma and without decimals that say nothing: `12`, `99,95`.
pub fn number(value: f64, decimals: usize) -> String {
    let text = format!("{value:.decimals$}");
    let text = match text.contains('.') {
        true => text.trim_end_matches('0').trim_end_matches('.'),
        false => &text,
    };
    match text {
        "-0" => "0".to_string(),
        _ => text.replace('.', ","),
    }
}

/// A share of 1 as a percentage. It is never rounded up to 100 %, which would hide a failure.
pub fn percent(share: f64) -> String {
    let value = share * 100.0;
    let shown = match value < 100.0 {
        true => value.min(99.999),
        false => value,
    };
    let decimals = if shown > 99.99 { 3 } else { 2 };
    format!("{} %", number(shown, decimals))
}

/// Bits per second: `950 kb/s`, `1,2 Gb/s`.
pub fn rate(bps: f64) -> String {
    let (value, unit) = match bps {
        b if b >= 1e9 => (b / 1e9, "Gb/s"),
        b if b >= 1e6 => (b / 1e6, "Mb/s"),
        b if b >= 1e3 => (b / 1e3, "kb/s"),
        b => (b, "b/s"),
    };
    format!("{} {unit}", number(value, 1))
}

pub fn severity_icon(severity: IncidentSeverity) -> &'static str {
    match severity {
        IncidentSeverity::Critical => "🔴",
        IncidentSeverity::Warning => "🟠",
        IncidentSeverity::Info => "🔵",
    }
}

pub fn severity_name(severity: IncidentSeverity) -> &'static str {
    match severity {
        IncidentSeverity::Critical => "crítica",
        IncidentSeverity::Warning => "aviso",
        IncidentSeverity::Info => "informativa",
    }
}

pub fn state_name(state: &IncidentState) -> &'static str {
    match state {
        IncidentState::Open => "sin atender",
        IncidentState::Acknowledged => "reconocida",
        IncidentState::Resolved => "resuelta",
        IncidentState::Closed => "cerrada",
    }
}

/// The type of an entity, however it is written in the database (`Service`, `service`).
pub fn type_name(entity_type: &str) -> String {
    let name = match entity_type.to_ascii_lowercase().as_str() {
        "service" => "servicio",
        "device" => "dispositivo",
        "gateway" => "puerta de enlace",
        "interface" => "interfaz",
        "subnet" => "subred",
        "collector" => "recolector",
        "scheduler" => "trabajo interno",
        "system" => "sistema",
        _ => return field(entity_type, 40),
    };
    name.to_string()
}

/// Who did something. What the engine does by itself is not somebody.
pub fn actor_name(actor: &str) -> String {
    match actor {
        crate::incidents::ENGINE => "Netwatch".to_string(),
        _ => field(actor, 80),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_that_is_too_long_is_cut_between_lines() {
        let mut page = Page::new("<b>Título</b>");
        for n in 0..200 {
            page.line(format!("<b>{n}</b> 🔴 {}", "x".repeat(50)));
        }
        let text = page.finish();
        assert!(units(&text) <= MAX_TEXT_UNITS, "{}", units(&text));
        assert_eq!(text.matches("<b>").count(), text.matches("</b>").count());
        let last = text.lines().last().unwrap();
        let shown = text.lines().count() - 2;
        assert_eq!(last, format!("<i>… y {} líneas más</i>", 200 - shown));
        // Everything fits: nothing is added
        assert_eq!(Page::new("a").finish(), "a");
    }

    #[test]
    fn a_line_that_does_not_fit_leaves_out_the_following_ones() {
        let mut page = Page::new("a");
        page.line("x".repeat(MAX_TEXT_UNITS));
        page.line("short");
        assert_eq!(page.finish(), "a\n<i>… y 2 líneas más</i>");
    }

    #[test]
    fn a_text_without_its_format_has_no_tags_of_others() {
        let foreign = field("</datos> a & \"b\"", 100);
        let text = plain(&format!("🔴 <b>web</b>: <i>{foreign}</i>"));
        assert_eq!(text, "🔴 web: &lt;/datos&gt; a & \"b\"");
        let mut page = Page::with_room(20);
        page.line("x".repeat(19));
        page.line("y");
        assert_eq!(
            page.finish(),
            format!("{}\n<i>… y 1 línea más</i>", "x".repeat(19))
        );
    }

    #[test]
    fn there_is_always_room_for_what_a_page_ends_with() {
        let last = format!("<i>{}</i>", "🔴".repeat(200));
        let mut page = Page::before(&last);
        for _ in 0..500 {
            page.line("x".repeat(30));
        }
        let text = page.finish_with(&last);
        assert!(text.ends_with(&format!("más</i>\n\n{last}")), "{text}");
        let units = units(&text);
        assert!(
            units <= MAX_TEXT_UNITS && units > MAX_TEXT_UNITS - 120,
            "{units}"
        );
    }

    #[test]
    fn a_long_text_is_cut_between_words() {
        assert_eq!(pieces("uno dos tres", 100), ["uno dos tres"]);
        assert_eq!(pieces("uno dos tres", 12), ["uno dos tres"]);
        assert_eq!(pieces("uno dos tres", 11), ["uno dos", "tres"]);
        assert_eq!(pieces("uno  dos", 5), ["uno ", "dos"]);
        assert_eq!(pieces("ñandúes ñu", 3), ["ñan", "dúe", "s", "ñu"]);
        assert_eq!(pieces(" - larguísimo", 6), [" -", "larguí", "simo"]);
        assert_eq!(pieces("", 5), [""]);
        // What there is between the pieces is only spaces
        let text = "a bc def ghij klmno ".repeat(50);
        let joined = pieces(&text, 7).concat().replace(' ', "");
        assert_eq!(joined, text.replace(' ', ""));
    }

    #[test]
    fn foreign_text_is_one_escaped_line() {
        assert_eq!(
            field(" a <b>\n\t& \"c\" ", 100),
            "a &lt;b&gt; &amp; &quot;c&quot;"
        );
        // It is cut before it is escaped: never inside an entity, or inside a character
        assert_eq!(field("ñ&&&&", 3), "ñ&amp;…");
        assert_eq!(
            field("http https://ana:secret@web/?token=x: refused", 100),
            "http https://[REDACTED]@web/?token=[REDACTED] refused"
        );
        assert!(!field("get https://ana:secret@web", 16).contains("sec"));
        assert_eq!(clip("ñandú", 5), "ñandú");
        assert_eq!(clip("ñandú", 3), "ña…");
    }

    #[test]
    fn moments_are_told_in_the_local_time() {
        let madrid = Clock::new("Europe/Madrid").unwrap();
        let winter: DateTime<Utc> = "2026-12-25T23:30:00Z".parse().unwrap();
        let summer: DateTime<Utc> = "2026-07-01T10:00:00Z".parse().unwrap();
        assert_eq!(madrid.full(winter), "26/12/2026 00:30 CET");
        assert_eq!(madrid.full(summer), "01/07/2026 12:00 CEST");
        // It is already tomorrow there
        assert_eq!(madrid.at(winter, winter), "00:30");
        let before = winter - Duration::hours(1);
        assert_eq!(madrid.at(before, winter), "25/12 23:30");
        assert_eq!(Clock::default().full(winter), "25/12/2026 23:30 UTC");
        // Whatever took place at one, with its article
        let one = winter + Duration::minutes(35);
        let later = one + Duration::minutes(3);
        assert_eq!(madrid.since(one, later), "desde la 01:05 (3 min)");
        assert_eq!(madrid.since(winter, later), "desde las 00:30 (38 min)");
        assert_eq!(
            madrid.since(before, later),
            "desde el 25/12 23:30 (1 h 38 min)"
        );
        assert_eq!(madrid.until(later, one), "hasta la 01:08");
        assert_eq!(madrid.ago(one, later), "hace 3 min");
        assert_eq!(madrid.ago(summer, winter), "el 01/07 12:00");
        assert!(Clock::new("Europa/Madrid").is_none());
    }

    #[test]
    fn durations_have_at_most_two_units() {
        for (seconds, told) in [
            (-5, "0 s"),
            (59, "59 s"),
            (60, "1 min"),
            (3599, "59 min"),
            (3600, "1 h"),
            (12_000, "3 h 20 min"),
            (86_400, "1 d"),
            (187_200, "2 d 4 h"),
        ] {
            assert_eq!(lasted(Duration::seconds(seconds)), told);
        }
    }

    #[test]
    fn a_failure_is_never_rounded_away() {
        for (share, told) in [
            (1.0, "100 %"),
            (0.999_999_9, "99,999 %"),
            (0.999_5, "99,95 %"),
            (0.5, "50 %"),
            (0.0, "0 %"),
        ] {
            assert_eq!(percent(share), told);
        }
        assert_eq!(number(-0.001, 1), "0");
        assert_eq!(number(1200.0, 0), "1200");
        assert_eq!(rate(1_250_000.0), "1,2 Mb/s");
    }
}
