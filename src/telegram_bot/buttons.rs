//! What each button of the bot asks for. Telegram keeps up to 64 bytes with a button and sends
//! them back when somebody presses it, maybe weeks later and maybe changed: they are read as
//! strictly as anything else that comes from outside.

use crate::telegram_api::Button;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// An entity in a button. Its id can be longer than what fits, so it goes as the beginning of its
/// hash, and is looked for among the known ones.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key(String);

impl Key {
    const LENGTH: usize = 12;

    pub fn of(entity_id: &str) -> Self {
        let hash = Sha256::digest(entity_id.as_bytes());
        let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        Self(hex[..Self::LENGTH].to_string())
    }

    fn parse(text: &str) -> Option<Self> {
        let valid = |c: char| matches!(c, '0'..='9' | 'a'..='f');
        (text.len() == Self::LENGTH && text.chars().all(valid)).then(|| Self(text.to_string()))
    }
}

/// What something is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum About {
    Incident(Uuid),
    Element(Key),
}

impl About {
    fn code(&self) -> String {
        match self {
            About::Incident(id) => format!("i{}", id.simple()),
            About::Element(key) => format!("e{}", key.0),
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text.split_at_checked(1)? {
            ("i", id) => id_of(id).map(About::Incident),
            ("e", key) => Key::parse(key).map(About::Element),
            _ => None,
        }
    }
}

/// The lists of what was found or measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    Hosts,
    Interfaces,
    Routes,
    Checks,
    /// Only those that failed
    Failed,
    /// Only those that went well
    Passed,
    Events,
}

impl Table {
    const ALL: [(Table, &'static str); 7] = [
        (Table::Hosts, "h"),
        (Table::Interfaces, "i"),
        (Table::Routes, "r"),
        (Table::Checks, "c"),
        (Table::Failed, "f"),
        (Table::Passed, "p"),
        (Table::Events, "e"),
    ];
}

/// Something that is done to an incident, a silence or an anomaly. Only with
/// `telegram_bot.actions_enabled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Acknowledge(Uuid),
    /// `true` once it has been confirmed
    Resolve(Uuid, bool),
    Close(Uuid, bool),
    /// Without the hours, asks for how long
    Silence(About, Option<u8>),
    Unsilence(Uuid, bool),
    FalsePositive(Uuid),
}

/// What the bot is asked for, with a button or with a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// How everything is
    Summary,
    Incidents {
        all: bool,
        page: u16,
    },
    Incident(Uuid),
    Causes(Uuid),
    Elements {
        all: bool,
        page: u16,
    },
    Element(Key),
    /// What has happened, to all or to something
    History(Option<About>, u16),
    Slo(u16),
    Anomalies(u16),
    Capacity,
    Silences(u16),
    Sites,
    Inventory(u16),
    /// How Netwatch itself is
    Netwatch,
    Table(Table, u16),
    /// That a model explains it, or how everything is (`assistant`)
    Explain(Option<About>),
    Do(Action),
}

fn id_of(text: &str) -> Option<Uuid> {
    // `parse_str` also reads braces, hyphens and `urn:uuid:`
    let id = Uuid::parse_str(text).ok()?;
    (id.simple().to_string() == text).then_some(id)
}

fn page_of(text: &str) -> Option<u16> {
    let page: u16 = text.parse().ok()?;
    (page.to_string() == text).then_some(page)
}

fn flag_of(text: &str) -> Option<bool> {
    match text {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

impl Ask {
    fn code(&self) -> String {
        let flag = |on: &bool| u8::from(*on);
        match self {
            Ask::Summary => "m".to_string(),
            Ask::Incidents { all, page } => format!("il:{}:{page}", flag(all)),
            Ask::Incident(id) => format!("i:{}", id.simple()),
            Ask::Causes(id) => format!("ic:{}", id.simple()),
            Ask::Elements { all, page } => format!("el:{}:{page}", flag(all)),
            Ask::Element(key) => format!("e:{}", key.0),
            Ask::History(None, page) => format!("h:{page}"),
            Ask::History(Some(about), page) => format!("h:{page}:{}", about.code()),
            Ask::Slo(page) => format!("o:{page}"),
            Ask::Anomalies(page) => format!("a:{page}"),
            Ask::Capacity => "c".to_string(),
            Ask::Silences(page) => format!("s:{page}"),
            Ask::Sites => "w".to_string(),
            Ask::Inventory(page) => format!("v:{page}"),
            Ask::Netwatch => "n".to_string(),
            Ask::Table(table, page) => {
                let known = Table::ALL.iter().find(|(t, _)| t == table);
                format!("t:{}:{page}", known.map_or("", |(_, code)| code))
            }
            Ask::Explain(None) => "x".to_string(),
            Ask::Explain(Some(about)) => format!("x:{}", about.code()),
            Ask::Do(action) => match action {
                Action::Acknowledge(id) => format!("ka:{}", id.simple()),
                Action::Resolve(id, sure) => format!("kr:{}:{}", id.simple(), flag(sure)),
                Action::Close(id, sure) => format!("kc:{}:{}", id.simple(), flag(sure)),
                Action::Silence(about, None) => format!("ks:{}", about.code()),
                Action::Silence(about, Some(hours)) => format!("ks:{}:{hours}", about.code()),
                Action::Unsilence(id, sure) => format!("ku:{}:{}", id.simple(), flag(sure)),
                Action::FalsePositive(id) => format!("kf:{}", id.simple()),
            },
        }
    }

    fn parse(code: &str) -> Option<Self> {
        let parts: Vec<&str> = code.split(':').collect();
        Some(match parts.as_slice() {
            ["m"] => Ask::Summary,
            ["il", all, page] => Ask::Incidents {
                all: flag_of(all)?,
                page: page_of(page)?,
            },
            ["i", id] => Ask::Incident(id_of(id)?),
            ["ic", id] => Ask::Causes(id_of(id)?),
            ["el", all, page] => Ask::Elements {
                all: flag_of(all)?,
                page: page_of(page)?,
            },
            ["e", key] => Ask::Element(Key::parse(key)?),
            ["h", page] => Ask::History(None, page_of(page)?),
            ["h", page, about] => Ask::History(Some(About::parse(about)?), page_of(page)?),
            ["o", page] => Ask::Slo(page_of(page)?),
            ["a", page] => Ask::Anomalies(page_of(page)?),
            ["c"] => Ask::Capacity,
            ["s", page] => Ask::Silences(page_of(page)?),
            ["w"] => Ask::Sites,
            ["v", page] => Ask::Inventory(page_of(page)?),
            ["n"] => Ask::Netwatch,
            ["t", table, page] => {
                let (table, _) = Table::ALL.into_iter().find(|(_, code)| code == table)?;
                Ask::Table(table, page_of(page)?)
            }
            ["x"] => Ask::Explain(None),
            ["x", about] => Ask::Explain(Some(About::parse(about)?)),
            ["ka", id] => Ask::Do(Action::Acknowledge(id_of(id)?)),
            ["kr", id, sure] => Ask::Do(Action::Resolve(id_of(id)?, flag_of(sure)?)),
            ["kc", id, sure] => Ask::Do(Action::Close(id_of(id)?, flag_of(sure)?)),
            ["ks", about] => Ask::Do(Action::Silence(About::parse(about)?, None)),
            ["ks", about, hours] => {
                let hours = u8::try_from(page_of(hours)?).ok()?;
                Ask::Do(Action::Silence(About::parse(about)?, Some(hours)))
            }
            ["ku", id, sure] => Ask::Do(Action::Unsilence(id_of(id)?, flag_of(sure)?)),
            ["kf", id] => Ask::Do(Action::FalsePositive(id_of(id)?)),
            _ => return None,
        })
    }

    /// A button whose answer takes the place of the message it is in.
    pub fn button(self, text: impl Into<String>) -> Button {
        Button {
            text: text.into(),
            callback_data: self.code(),
        }
    }

    /// A button whose answer is another message: the one it is in (a notification) stays.
    pub fn button_apart(self, text: impl Into<String>) -> Button {
        Button {
            text: text.into(),
            callback_data: format!("+{}", self.code()),
        }
    }
}

/// A pressed button: what it asks for, and whether the answer goes in another message.
pub fn pressed(callback_data: &str) -> Option<(Ask, bool)> {
    match callback_data.strip_prefix('+') {
        Some(code) => Some((Ask::parse(code)?, true)),
        None => Some((Ask::parse(callback_data)?, false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telegram_api::MAX_CALLBACK_BYTES;

    fn all() -> Vec<Ask> {
        let id = Uuid::from_u128(u128::MAX);
        let about = [About::Incident(id), About::Element(Key::of("web"))];
        let page = u16::MAX;
        let mut all = vec![
            Ask::Summary,
            Ask::Incidents { all: true, page },
            Ask::Incidents {
                all: false,
                page: 0,
            },
            Ask::Incident(id),
            Ask::Causes(id),
            Ask::Elements { all: true, page },
            Ask::Element(Key::of("web")),
            Ask::History(None, page),
            Ask::Slo(page),
            Ask::Anomalies(page),
            Ask::Capacity,
            Ask::Silences(page),
            Ask::Sites,
            Ask::Inventory(page),
            Ask::Netwatch,
            Ask::Explain(None),
            Ask::Do(Action::Acknowledge(id)),
            Ask::Do(Action::Resolve(id, false)),
            Ask::Do(Action::Close(id, true)),
            Ask::Do(Action::Unsilence(id, true)),
            Ask::Do(Action::FalsePositive(id)),
        ];
        all.extend(Table::ALL.map(|(table, _)| Ask::Table(table, page)));
        for about in about {
            all.push(Ask::History(Some(about.clone()), page));
            all.push(Ask::Explain(Some(about.clone())));
            all.push(Ask::Do(Action::Silence(about.clone(), None)));
            all.push(Ask::Do(Action::Silence(about, Some(u8::MAX))));
        }
        all
    }

    #[test]
    fn every_button_fits_and_says_what_it_was_made_with() {
        for ask in all() {
            for (button, apart) in [
                (ask.clone().button("x"), false),
                (ask.clone().button_apart("x"), true),
            ] {
                let data = button.callback_data;
                assert!(data.len() <= MAX_CALLBACK_BYTES, "{data}");
                assert_eq!(pressed(&data), Some((ask.clone(), apart)), "{data}");
            }
        }
        // Two that were written the same would be mistaken for each other
        let codes: std::collections::HashSet<String> = all().iter().map(Ask::code).collect();
        assert_eq!(codes.len(), all().len());
    }

    #[test]
    fn a_button_that_nobody_made_asks_for_nothing() {
        let id = "ffffffffffffffffffffffffffffffff";
        for data in [
            "",
            "+",
            "++m",
            "m:",
            "z",
            "il:2:0",
            "il:1:-1",
            "il:1:01",
            "il:1:65536",
            "i:",
            "i:web",
            "i:FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "i:ffffffff-ffff-ffff-ffff-ffffffffffff",
            "e:ABCDEF123456",
            "e:abc",
            "t:x:0",
            "h:0:",
            "h:0:é",
            "x:",
            "x:q123",
            "ks:q123",
            &format!("ks:i{id}:256"),
            &format!("kr:{id}"),
            &format!("i:{id}:1"),
        ] {
            assert_eq!(pressed(data), None, "{data}");
        }
    }

    #[test]
    fn an_entity_is_known_by_the_beginning_of_its_hash() {
        // sha256("web")
        assert_eq!(Key::of("web").0.len(), 12);
        assert_eq!(Key::of("web"), Key::of("web"));
        assert_ne!(Key::of("web"), Key::of("web "));
    }
}
