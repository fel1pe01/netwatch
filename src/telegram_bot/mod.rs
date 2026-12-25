//! The Telegram bot: tells how everything is to whom asks with a command or a button, and does what
//! an operator could do if `telegram_bot.actions_enabled`.
//!
//! It only listens to the chat of the notifications (`TELEGRAM_CHAT_ID`) and, in it, to the users
//! of `TELEGRAM_ALLOWED_USER_IDS`. What it shows is what a `viewer` may read: neither MAC
//! addresses, nor conversations of the network, nor why a capture was made. With `assistant.enabled`
//! a model answers what is not a name nor a command (`briefing.rs` is what it is told).

mod actions;
mod briefing;
pub mod buttons;
pub mod digest;
mod reports;
mod screens;

use crate::assistant::{Answer, Assistant, AssistantError};
use crate::config::Config;
use crate::metrics::AppMetrics;
use crate::notifications::NotificationManager;
use crate::storage::Storage;
use crate::telegram_api::{ApiError, BotApi, Bucket, Message};
use crate::telegram_text::{clip, escape, pieces, Page};
use anyhow::{Context, Result};
use briefing::{Brief, Wanted};
use buttons::{pressed, Ask, Table};
use once_cell::sync::Lazy;
use screens::{Reader, Reply, Screens};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// `telegram_auth_denied_total`: somebody who is not in the list tried to use the bot.
pub static AUTH_DENIED: Lazy<prometheus::IntCounter> = Lazy::new(|| {
    prometheus::register_int_counter!(
        "telegram_auth_denied_total",
        "Total number of unauthorized command attempts"
    )
    .expect("failed to register telegram_auth_denied_total")
});

/// `telegram_commands_total{command}`: one of [`COMMANDS`], `button`, `text` or `unknown`.
static COMMANDS_TOTAL: Lazy<prometheus::IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "telegram_commands_total",
        "Total number of commands processed by command name",
        &["command"]
    )
    .expect("failed to register telegram_commands_total")
});

/// Requests of a user that wait for the previous one. What does not fit is not answered.
const QUEUE: usize = 10;
/// How long an answer to Telegram can take, besides the time that it waits for news.
const API_TIMEOUT: Duration = Duration::from_secs(10);
/// The wait when somebody else reads the updates, or the token is not good: something that does
/// not change by itself.
const LONG_PAUSE: Duration = Duration::from_secs(60);

/// The chat shows for five seconds that somebody is writing: it is said again before.
const TYPING: Duration = Duration::from_secs(4);
/// What a question waits for the one before it to end, if it is ending.
const ENDING: Duration = Duration::from_secs(1);
/// The command that asks the model.
const QUESTION: &str = "preguntar";

/// A command, with its other names. Telegram suggests those that have a description.
struct Command {
    name: &'static str,
    aliases: &'static [&'static str],
    description: Option<&'static str>,
}

const fn command(
    name: &'static str,
    aliases: &'static [&'static str],
    description: Option<&'static str>,
) -> Command {
    Command {
        name,
        aliases,
        description,
    }
}

const COMMANDS: [Command; 20] = [
    command(
        "estado",
        &["start", "menu", "status", "resumen"],
        Some("Cómo está todo, con botones"),
    ),
    command(
        "incidencias",
        &["incidents", "incidentes"],
        Some("Las que siguen abiertas, o «todas»"),
    ),
    command(
        "elementos",
        &["elements"],
        Some("Lo que tiene problemas, o «todos»"),
    ),
    command("buscar", &["search"], Some("Cómo está algo: /buscar web")),
    command("historial", &["timeline"], Some("Lo último que ha pasado")),
    command("slo", &[], Some("Objetivos de disponibilidad")),
    command(
        "anomalias",
        &["anomalies"],
        Some("Latencias fuera de lo normal"),
    ),
    command(
        "capacidad",
        &["capacity"],
        Some("Uso de enlaces y dispositivos"),
    ),
    command("silencios", &["silences"], Some("Avisos en pausa")),
    command("sitios", &["sites"], Some("Los Netwatch de otros sitios")),
    command(
        "inventario",
        &["inventory"],
        Some("Lo que no es como debería"),
    ),
    command("netwatch", &[], Some("El propio Netwatch")),
    command(
        QUESTION,
        &["ask", "ia"],
        Some("Pregunta con tus palabras y contesta un modelo de IA"),
    ),
    command("ayuda", &["help"], Some("Todo lo que entiendo")),
    command("hosts", &[], None),
    command("interfaces", &[], None),
    command("rutas", &["routes"], None),
    command("checks", &[], None),
    command("eventos", &["events"], None),
    command("metricas", &["metrics"], None),
];

/// Those that Telegram suggests. Without a model, not the one that asks it.
fn suggested(explains: bool) -> impl Iterator<Item = (&'static str, &'static str)> {
    let commands = COMMANDS.iter();
    let commands = commands.filter(move |command| explains || command.name != QUESTION);
    commands.filter_map(|command| Some((command.name, command.description?)))
}

fn command_called(name: &str) -> Option<&'static Command> {
    let called = |command: &&Command| command.name == name || command.aliases.contains(&name);
    COMMANDS.iter().find(called)
}

/// The name and the arguments of a command, `None` if it is not one. `/estado@OtherBot` is for
/// another bot.
pub fn parse_command(text: &str, username: Option<&str>) -> Option<(String, Vec<String>)> {
    let mut words = text.trim().strip_prefix('/')?.split_whitespace();
    let first = words.next()?;
    let (name, to) = match first.split_once('@') {
        Some((name, to)) => (name, Some(to)),
        None => (first, None),
    };
    // The names of the bots do not care about case
    let ours = |to: &str| username.is_none_or(|username| to.eq_ignore_ascii_case(username));
    if name.is_empty() || !to.is_none_or(ours) {
        return None;
    }
    let arguments = words.map(str::to_string).collect();
    Some((name.to_lowercase(), arguments))
}

#[derive(Debug, Clone, Deserialize)]
struct User {
    id: i64,
    #[serde(default)]
    first_name: String,
    #[serde(default)]
    username: Option<String>,
}

impl User {
    /// Who did something, for the incidents, the silences and the log. Everybody chooses their
    /// name, but not their number: the name cannot be made to look like another number.
    fn actor(&self) -> String {
        let name = self.username.as_deref().unwrap_or(&self.first_name);
        let plain = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
        let words = name.split(|c| !plain(c)).filter(|word| !word.is_empty());
        let name: String = words.collect::<Vec<_>>().join(" ");
        let name: String = name.chars().take(32).collect();
        match name.is_empty() {
            true => format!("telegram:{}", self.id),
            false => format!("telegram:{name} ({})", self.id),
        }
    }
}

#[derive(Debug, Deserialize)]
struct Chat {
    id: i64,
    #[serde(default, rename = "type")]
    kind: String,
}

#[derive(Debug, Deserialize)]
struct Received {
    message_id: i64,
    chat: Chat,
    #[serde(default)]
    from: Option<User>,
    #[serde(default)]
    text: Option<String>,
    /// A channel, or somebody hidden behind the group
    #[serde(default)]
    sender_chat: Option<Value>,
    #[serde(default)]
    reply_to_message: Option<Box<Received>>,
}

#[derive(Debug, Deserialize)]
struct Press {
    id: String,
    from: User,
    #[serde(default)]
    message: Option<Received>,
    #[serde(default)]
    data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Update {
    #[serde(default)]
    message: Option<Received>,
    #[serde(default)]
    callback_query: Option<Press>,
}

/// What somebody who may use the bot wants.
#[derive(Debug)]
struct Request {
    user: User,
    /// What they wrote, or what the button is under
    message_id: i64,
    what: What,
}

#[derive(Debug)]
enum What {
    Command {
        name: String,
        arguments: Vec<String>,
    },
    /// Something written to the bot that is not a command
    Text(String),
    Button {
        press_id: String,
        data: String,
    },
    /// A button pressed by somebody who may not
    Refused {
        press_id: String,
    },
}

/// Who the bot is, as Telegram tells it.
#[derive(Debug, Deserialize)]
struct Me {
    id: i64,
    #[serde(default)]
    username: String,
}

/// How many requests a minute each user, and all of them, can make.
struct Limits {
    users: HashMap<i64, Bucket>,
    chat: Bucket,
    per_user: u32,
}

impl Limits {
    fn new(per_user: u32, per_chat: u32) -> Self {
        Self {
            users: HashMap::new(),
            chat: Self::a_minute(per_chat),
            per_user,
        }
    }

    fn a_minute(requests: u32) -> Bucket {
        let requests = f64::from(requests);
        Bucket::new(requests, requests / 60.0)
    }

    fn admit(&mut self, user: i64, now: Instant) -> bool {
        let per_user = self.per_user;
        let user = self.users.entry(user);
        let user = user.or_insert_with(|| Self::a_minute(per_user));
        user.take(now).is_none() && self.chat.take(now).is_none()
    }
}

pub struct TelegramBot {
    desk: Arc<Desk>,
    /// How long Telegram waits for something new before it answers that there is nothing
    wait: Duration,
    shutdown: CancellationToken,
}

/// All that it takes to attend somebody.
struct Desk {
    api: BotApi,
    chat_id: i64,
    allowed: Vec<i64>,
    timeout: Duration,
    screens: Screens,
    model: Option<Model>,
    /// Requests of different users that are attended at the same time
    slots: Semaphore,
    limits: Mutex<Limits>,
    me: OnceLock<Me>,
    /// Users that are not in the list and have already been told of in the log
    strangers: Mutex<HashSet<i64>>,
}

/// Who answers what is not a button nor a command.
struct Model {
    assistant: Arc<Assistant>,
    /// What it is told
    screens: Screens,
}

impl TelegramBot {
    pub fn new(
        config: Arc<Config>,
        storage: Arc<Storage>,
        metrics: Arc<AppMetrics>,
        notifications: Arc<NotificationManager>,
        assistant: Option<Arc<Assistant>>,
        shutdown: CancellationToken,
    ) -> Result<Self> {
        let bot = &config.telegram_bot;
        let chat_id = bot.chat_id.trim().parse().context(
            "TELEGRAM_CHAT_ID must be a number for the bot to answer (telegram_bot.commands_enabled)",
        )?;
        let (allowed, wrong) = bot.allowed_users();
        if wrong > 0 {
            warn!("telegram: discarded {wrong} invalid user_id entries from TELEGRAM_ALLOWED_USER_IDS");
        }
        Lazy::force(&AUTH_DENIED);
        let asks = assistant.is_some();
        let screens = Screens::new(
            config.clone(),
            storage,
            metrics,
            notifications,
            Reader::Chat { asks },
        );
        let desk = Desk {
            api: BotApi::new(&config.telegram.api_base(), &bot.bot_token, API_TIMEOUT),
            chat_id,
            allowed,
            timeout: Duration::from_secs(bot.command_timeout_seconds),
            slots: Semaphore::new(bot.max_concurrent_commands as usize),
            limits: Mutex::new(Limits::new(
                bot.per_user_rate_limit,
                bot.per_chat_rate_limit,
            )),
            me: OnceLock::new(),
            strangers: Mutex::default(),
            model: assistant.map(|assistant| Model {
                assistant,
                screens: screens.read_by(Reader::Model),
            }),
            screens,
        };
        Ok(Self {
            desk: Arc::new(desk),
            wait: Duration::from_secs(bot.polling_timeout_seconds),
            shutdown,
        })
    }

    /// Attends the chat until the shutdown.
    pub async fn run(self) {
        if self.desk.allowed.is_empty() {
            warn!(
                "telegram: commands_enabled=true but TELEGRAM_ALLOWED_USER_IDS is empty or invalid; \
                 commands will not work (fail-closed)"
            );
            return;
        }
        info!(
            "telegram: listening to the chat (allowed users: {})",
            self.desk.allowed.len()
        );
        // Whatever it is waiting for ends with it: a request, a pause or an answer
        tokio::select! {
            _ = self.shutdown.cancelled() => info!("telegram: shutdown, no longer listening"),
            _ = self.listen() => {}
        }
    }

    async fn listen(&self) {
        let mut offset = None;
        let mut failures: u32 = 0;
        let mut workers = JoinSet::new();
        let mut queues = HashMap::new();
        loop {
            let pause = match self.look(&mut offset).await {
                Ok(updates) => {
                    if failures > 0 {
                        info!("telegram: listening again");
                    }
                    failures = 0;
                    for request in updates.into_iter().filter_map(|u| self.desk.admit(u)) {
                        // One after another for each user, and all of them at once. There are as
                        // many as allowed users at most, and one for everybody else
                        let user = request.user.id;
                        let refused = matches!(request.what, What::Refused { .. });
                        let whose = (!refused).then_some(user);
                        let queue = queues.entry(whose).or_insert_with(|| {
                            let (tx, rx) = mpsc::channel(QUEUE);
                            workers.spawn(self.desk.clone().attend(rx));
                            tx
                        });
                        if queue.try_send(request).is_err() {
                            debug!("telegram: user {user} asks for too much at once");
                        }
                    }
                    continue;
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    pause_after(&e, failures)
                }
            };
            tokio::time::sleep(pause).await;
        }
    }

    /// What there is new since the last time. The first time, nothing: what was asked while
    /// netwatch was stopped is not wanted any more, and could be a button that does something.
    async fn look(&self, offset: &mut Option<i64>) -> Result<Vec<Value>, ApiError> {
        let desk = &self.desk;
        let first = offset.is_none();
        if first && desk.me.get().is_none() {
            let me = desk.api.call("getMe", &json!({})).await?;
            match serde_json::from_value(me) {
                Ok(me) => drop(desk.me.set(me)),
                Err(e) => warn!("telegram: getMe does not say who the bot is: {e}"),
            }
            desk.suggest_commands().await;
        }
        let updates = match first {
            true => desk.api.updates(Some(-1), Duration::ZERO).await?,
            false => desk.api.updates(*offset, self.wait).await?,
        };
        let ids = updates.iter().filter_map(|u| u["update_id"].as_i64());
        let next = ids.max().map(|last| last.saturating_add(1));
        // With no progress, the same ones would come again and again. A lower number is not that:
        // after a week without news they go on from any other one
        if !updates.is_empty() && (next.is_none() || next == *offset) {
            return Err(ApiError::Transport("getUpdates repeats itself".to_string()));
        }
        // An offset of 0 is "from the first that has not been confirmed"
        *offset = next.or(*offset).or(Some(0));
        Ok(if first { Vec::new() } else { updates })
    }
}

/// How long to wait after so many errors in a row.
fn pause_after(error: &ApiError, failures: u32) -> Duration {
    let (pause, why) = match error {
        ApiError::Rejected { code: 409, .. } => (
            LONG_PAUSE,
            ". Another process uses the same token, with getUpdates or with a webhook: stop it, \
             delete the webhook (deleteWebhook) or use another token",
        ),
        // Telegram answers 404 to a token that does not look like one
        ApiError::Rejected {
            code: 401 | 404, ..
        } => (LONG_PAUSE, ". Is TELEGRAM_BOT_TOKEN right?"),
        ApiError::RateLimited {
            retry_after: Some(seconds),
            ..
        } => (Duration::from_secs((*seconds).min(300)), ""),
        _ => (Duration::from_secs(2_u64.pow(failures.min(6))), ""),
    };
    match failures {
        1 => error!("telegram: cannot listen to the chat: {error}{why}"),
        _ => debug!("telegram: still cannot listen to the chat ({failures}): {error}"),
    }
    pause
}

impl Desk {
    /// The list that Telegram shows when somebody writes `/`, only in this chat.
    async fn suggest_commands(&self) {
        let suggested = suggested(self.model.is_some());
        let suggested = suggested
            .map(|(name, description)| json!({ "command": name, "description": description }));
        let body = json!({
            "commands": suggested.collect::<Vec<_>>(),
            "scope": { "type": "chat", "chat_id": self.chat_id },
        });
        if let Err(e) = self.api.call("setMyCommands", &body).await {
            warn!("telegram: the list of commands was not updated: {e}");
        }
    }

    /// What an update asks for, if it comes from the chat and from somebody who may ask.
    fn admit(&self, update: Value) -> Option<Request> {
        let update: Update = serde_json::from_value(update)
            .inspect_err(|e| debug!("telegram: an update that is not understood: {e}"))
            .ok()?;
        let (user, chat, message_id, what) = match update {
            Update {
                callback_query: Some(press),
                ..
            } => {
                let message = press.message?;
                let what = What::Button {
                    press_id: press.id,
                    data: press.data?,
                };
                (press.from, message.chat, message.message_id, what)
            }
            Update {
                message: Some(message),
                ..
            } if message.sender_chat.is_none() => {
                let what = self.meant(&message)?;
                (message.from?, message.chat, message.message_id, what)
            }
            _ => return None,
        };
        if chat.id != self.chat_id {
            debug!("telegram: ignoring the chat {}", chat.id);
            return None;
        }
        if self.allowed.contains(&user.id) {
            return Some(Request {
                user,
                message_id,
                what,
            });
        }
        AUTH_DENIED.inc();
        let mut strangers = self
            .strangers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Not without end: any number of people can be in a group
        if strangers.len() < 100 && strangers.insert(user.id) {
            warn!(
                "telegram: the user {} wants to use the bot and is not in \
                 TELEGRAM_ALLOWED_USER_IDS",
                user.id
            );
        }
        // Who writes is not answered, and who presses a button is left waiting without an answer
        match what {
            What::Button { press_id, .. } => {
                let what = What::Refused { press_id };
                Some(Request {
                    user,
                    message_id,
                    what,
                })
            }
            _ => None,
        }
    }

    /// What a message says to the bot. In a group people also talk to each other: there it is only
    /// for the bot if it answers one of its messages or names it.
    fn meant(&self, message: &Received) -> Option<What> {
        let text = message.text.as_deref()?.trim();
        let private = message.chat.kind == "private";
        let me = self.me.get();
        let username = me.map(|me| me.username.as_str()).filter(|u| !u.is_empty());
        if text.starts_with('/') {
            let (name, arguments) = parse_command(text, username)?;
            // Without saying which one, it could be for another bot of the group
            let ours = private || text.split_whitespace().next()?.contains('@');
            let known = command_called(&name).is_some();
            return (ours || known).then_some(What::Command { name, arguments });
        }
        let names_us = |word: &&str| {
            let word = word.trim_end_matches([',', '.', ':', ';', '?', '!']);
            let named = word.strip_prefix('@').zip(username);
            named.is_some_and(|(named, us)| named.eq_ignore_ascii_case(us))
        };
        let answered = message.reply_to_message.as_ref();
        let answered = answered.and_then(|to| to.from.as_ref()).zip(me);
        let to_us = answered.is_some_and(|(from, me)| from.id == me.id)
            || text.split_whitespace().any(|word| names_us(&word));
        let words = text.split_whitespace().filter(|word| !names_us(word));
        let words = words.collect::<Vec<_>>().join(" ");
        ((private || to_us) && !words.is_empty()).then_some(What::Text(words))
    }

    /// Attends what a user asks for, in order.
    async fn attend(self: Arc<Self>, mut requests: mpsc::Receiver<Request>) {
        // The question that the model is thinking of: it ends with this
        let mut thinking = JoinSet::new();
        while let Some(request) = requests.recv().await {
            let Request {
                user,
                message_id,
                what,
            } = request;
            if let What::Refused { press_id } = what {
                let notice = "No tienes permiso para usar este bot";
                self.answer_press(&press_id, Some(notice)).await;
                continue;
            }
            let Ok(_slot) = self.slots.acquire().await else {
                return;
            };
            let admitted = {
                let mut limits = self.limits.lock().unwrap_or_else(PoisonError::into_inner);
                limits.admit(user.id, Instant::now())
            };
            match what {
                What::Button { press_id, data } => {
                    COMMANDS_TOTAL.with_label_values(&["button"]).inc();
                    let notice = match (admitted, pressed(&data)) {
                        (false, _) => Some("Vas muy deprisa: espera unos segundos".to_string()),
                        (true, Some((Ask::Explain(about), _))) => {
                            let wanted = Wanted::Explanation(about);
                            let refused = self.consult(&mut thinking, user.id, None, wanted);
                            Some(refused.await.unwrap_or("🤖 Lo estoy pensando…").to_string())
                        }
                        (true, wanted) => self.press(wanted, message_id, &user).await,
                    };
                    self.answer_press(&press_id, notice.as_deref()).await;
                }
                _ if !admitted => debug!("telegram: rate limit exceeded for user {}", user.id),
                What::Command { name, arguments } => {
                    let asks = command_called(&name).is_some_and(|c| c.name == QUESTION);
                    if asks && !arguments.is_empty() && self.model.is_some() {
                        COMMANDS_TOTAL.with_label_values(&[QUESTION]).inc();
                        let question = arguments.join(" ");
                        self.question(&mut thinking, user.id, message_id, question)
                            .await;
                        continue;
                    }
                    let reply = self.obey(&name, &arguments, &user).await;
                    self.write(reply).await;
                }
                What::Text(text) => {
                    COMMANDS_TOTAL.with_label_values(&["text"]).inc();
                    let screens = &self.screens;
                    let named = async {
                        match self.model {
                            // What is the name of something is shown, which costs nothing
                            Some(_) => screens.named(&text).await,
                            None => screens.find(&text).await.map(Some),
                        }
                    };
                    match self.within(named).await {
                        Ok(Some(reply)) => self.write(reply).await,
                        Err(reply) => self.write(reply).await,
                        Ok(None) => {
                            self.question(&mut thinking, user.id, message_id, text)
                                .await
                        }
                    }
                }
                What::Refused { .. } => {}
            }
        }
    }

    /// Puts the model to think of what somebody has written.
    async fn question(
        self: &Arc<Self>,
        thinking: &mut JoinSet<()>,
        who: i64,
        message_id: i64,
        text: String,
    ) {
        let wanted = Wanted::Question(text);
        let refused = self.consult(thinking, who, Some(message_id), wanted);
        if let Some(refused) = refused.await {
            self.write(Reply::notice(refused)).await;
        }
    }

    /// Puts the model to think of something, apart: it can take a minute, and what else its user
    /// asks does not wait. Returns why not, if it does not.
    async fn consult(
        self: &Arc<Self>,
        thinking: &mut JoinSet<()>,
        who: i64,
        reply_to: Option<i64>,
        wanted: Wanted,
    ) -> Option<&'static str> {
        if self.model.is_none() {
            return Some(NO_MODEL);
        }
        // Somebody can read an answer, and ask again, before Telegram says that it is there
        let ended = tokio::time::timeout(ENDING, thinking.join_next()).await;
        if ended.is_err() {
            return Some("🤖 Todavía estoy con lo que me has preguntado antes");
        }
        let desk = self.clone();
        thinking.spawn(async move {
            let typing = async {
                let chat = desk.chat_id.to_string();
                loop {
                    if let Err(e) = desk.api.typing(&chat).await {
                        debug!("telegram: the chat does not show that it is thinking: {e}");
                    }
                    tokio::time::sleep(TYPING).await;
                }
            };
            let Some(model) = &desk.model else {
                return;
            };
            let mut message = tokio::select! {
                message = desk.think(model, who, wanted) => message,
                () = typing => return,
            };
            message.reply_to = reply_to;
            desk.show(message, None).await;
        });
        None
    }

    /// What the model says of something, with what netwatch knows of it.
    async fn think(&self, model: &Model, who: i64, wanted: Wanted) -> Message {
        let Model { assistant, screens } = model;
        let brief = {
            let _slot = self.slots.acquire().await;
            let before = assistant.questions(who);
            self.within(screens.brief(&wanted, &before)).await
        };
        let brief = match brief {
            Ok(Some(brief)) => brief,
            Ok(None) => return Message::html("Eso ya no existe"),
            Err(reply) => return Message::html(escape(&reply.notice.unwrap_or_default())),
        };
        match assistant.ask(who, &brief.question, &brief.known).await {
            Ok(answer) => told_answer(&answer, brief),
            Err(e) => {
                warn!("telegram: a question was not answered: {e}");
                let menu = vec![vec![Ask::Summary.button_apart("📟 Cómo está todo")]];
                Message::html(escape(&unanswered(&e))).with_keyboard(menu)
            }
        }
    }

    /// Shows what a button asks for, and returns what to say over the chat.
    async fn press(
        &self,
        wanted: Option<(Ask, bool)>,
        message_id: i64,
        user: &User,
    ) -> Option<String> {
        let Some((ask, apart)) = wanted else {
            return Some("Ese botón ya no vale: pide /estado".to_string());
        };
        // What is being done is not left halfway because it takes long
        let does = matches!(ask, Ask::Do(_));
        let actor = user.actor();
        let answer = self.screens.answer(ask, &actor);
        let reply = match does {
            true => answer.await.unwrap_or_else(failed),
            false => self.reply(answer).await,
        };
        // Under a notification a notice says enough: the notification stays as it is
        let enough = apart && reply.notice.is_some();
        if let Some(message) = reply.message.filter(|_| !enough) {
            self.show(message, (!apart).then_some(message_id)).await;
        }
        reply.notice
    }

    async fn answer_press(&self, press_id: &str, notice: Option<&str>) {
        if let Err(e) = self.api.answer_callback(press_id, notice).await {
            debug!("telegram: a button was left waiting: {e}");
        }
    }

    /// Answers what somebody wrote. There is no button to hang a notice from: it is a message.
    async fn write(&self, reply: Reply) {
        let notice = reply.notice.map(|notice| Message::html(escape(&notice)));
        if let Some(message) = reply.message.or(notice) {
            self.show(message, None).await;
        }
    }

    async fn obey(&self, name: &str, arguments: &[String], user: &User) -> Reply {
        let written = name;
        let name = command_called(name).map_or("unknown", |command| command.name);
        COMMANDS_TOTAL.with_label_values(&[name]).inc();
        info!("telegram: cmd=/{name} user={}", user.id);

        let has = |words: &[&str]| {
            let mut arguments = arguments.iter();
            arguments.any(|a| words.contains(&a.to_lowercase().as_str()))
        };
        let all = has(&["all", "todas", "todos"]);
        let mut numbers = arguments.iter().filter_map(|a| a.parse::<u32>().ok());
        let rows = numbers.next();
        let screens = &self.screens;
        let table = |table| self.reply(screens.table(table, 0, rows));
        let ask =
            match name {
                "estado" => Ask::Summary,
                "incidencias" => Ask::Incidents { all, page: 0 },
                "elementos" => Ask::Elements { all, page: 0 },
                "historial" => Ask::History(None, 0),
                "slo" => Ask::Slo(0),
                "anomalias" => Ask::Anomalies(0),
                "capacidad" => Ask::Capacity,
                "silencios" => Ask::Silences(0),
                "sitios" => Ask::Sites,
                "inventario" => Ask::Inventory(0),
                "netwatch" => Ask::Netwatch,
                "buscar" => return self.reply(screens.find(&arguments.join(" "))).await,
                "hosts" => return table(Table::Hosts).await,
                "interfaces" => return table(Table::Interfaces).await,
                "rutas" => return table(Table::Routes).await,
                "eventos" => return table(Table::Events).await,
                "checks" => {
                    let checks = match (has(&["up", "bien"]), has(&["down", "mal"])) {
                        (true, false) => Table::Passed,
                        (false, true) => Table::Failed,
                        _ => Table::Checks,
                    };
                    return table(checks).await;
                }
                "metricas" => return self.reply(async { screens.metrics() }).await,
                "ayuda" => return screens.help(None),
                QUESTION => return Reply::notice(match self.model {
                    Some(_) => {
                        "🤖 Dime qué quieres saber, por ejemplo: /preguntar ¿qué ha fallado hoy?"
                    }
                    None => NO_MODEL,
                }),
                _ => return screens.help(Some(written)),
            };
        self.reply(screens.answer(ask, &user.actor())).await
    }

    /// The answer, or what went wrong.
    async fn reply(&self, answer: impl Future<Output = Result<Reply>>) -> Reply {
        self.within(answer).await.unwrap_or_else(|reply| reply)
    }

    /// Nobody waits for ever: the result of something or, if it fails or takes too long, what to
    /// say of it.
    async fn within<T>(&self, answer: impl Future<Output = Result<T>>) -> Result<T, Reply> {
        match tokio::time::timeout(self.timeout, answer).await {
            Ok(answer) => answer.map_err(failed),
            Err(_) => {
                error!("telegram: an answer took more than {:?}", self.timeout);
                let late = "⏱️ Está tardando demasiado. Prueba otra vez dentro de un rato.";
                Err(Reply::notice(late))
            }
        }
    }

    /// Shows a message in the place of another one or, if that one cannot be changed, as a new one.
    async fn show(&self, message: Message, place: Option<i64>) {
        let chat = self.chat_id.to_string();
        let shown = match place {
            None => self.api.send(&chat, &message).await.map(drop),
            Some(place) => match self.api.edit(&chat, place, &message).await {
                Err(ApiError::Rejected { description, .. }) => {
                    debug!("telegram: a message cannot be changed: {description}");
                    self.api.send(&chat, &message).await.map(drop)
                }
                shown => shown,
            },
        };
        if let Err(e) = shown {
            error!("telegram: an answer was not delivered: {e}");
        }
    }
}

/// What to say when somebody asks the model and there is none.
const NO_MODEL: &str =
    "🤖 No hay ningún modelo al que preguntar. Se activa con assistant.enabled, en la configuración.";

/// What the model says, how everything is according to netwatch, whatever the model says, and
/// where to see it.
fn told_answer(answer: &Answer, brief: Brief) -> Message {
    let last = format!(
        "<i>Netwatch dice: {}\nContesta {}, que puede equivocarse.</i>",
        brief.headline,
        escape(&clip(&answer.model, 60))
    );
    let mut page = Page::before(&last);
    // It writes for Markdown now and then, in spite of being asked not to
    let text = format!("🤖 {}", answer.text.replace("**", ""));
    // What does not fit is left out in whole lines, and a paragraph is only one
    for piece in text.lines().flat_map(|line| pieces(line, 500)) {
        page.line(escape(piece));
    }
    if answer.cut {
        page.line("<i>… (se ha quedado a medias)</i>");
    }
    let menu = vec![Ask::Summary.button_apart("📟 Cómo está todo")];
    let rows = screens::in_pairs(brief.links).into_iter().chain([menu]);
    Message::html(page.finish_with(&last)).with_keyboard(rows.collect())
}

/// Why the model has not answered, for who asked.
fn unanswered(error: &AssistantError) -> String {
    match error {
        AssistantError::Limited(limit) => format!(
            "🤖 Hoy ya se han hecho las {limit} preguntas que permite \
             assistant.max_questions_per_day. Los botones siguen contestando."
        ),
        AssistantError::Declined => {
            "🤖 El modelo no ha querido contestar a eso. Pregúntalo de otra forma, o mira los \
             botones."
                .to_string()
        }
        AssistantError::Refused(_) => {
            "🤖 Claude no ha aceptado la petición: puede ser la credencial (ANTHROPIC_API_KEY), el \
             saldo o el modelo. El registro de Netwatch dice qué ha sido."
                .to_string()
        }
        AssistantError::Empty | AssistantError::Unavailable(_) => {
            "🤖 Claude no ha contestado. Prueba dentro de un rato; los botones siguen contestando."
                .to_string()
        }
    }
}

/// What to say when an answer could not be given.
fn failed(e: anyhow::Error) -> Reply {
    error!("telegram: an answer failed: {e:#}");
    Reply::notice("❌ Algo ha fallado. El registro de Netwatch dice qué ha sido.")
}

/// The bot of this configuration, if it has one.
pub fn from_config(
    config: &Arc<Config>,
    storage: &Arc<Storage>,
    metrics: &Arc<AppMetrics>,
    notifications: &Arc<NotificationManager>,
    assistant: Option<Arc<Assistant>>,
    shutdown: &CancellationToken,
) -> Result<Option<TelegramBot>> {
    let bot = &config.telegram_bot;
    if !bot.commands_enabled {
        return Ok(None);
    }
    if bot.bot_token.is_empty() || bot.chat_id.is_empty() {
        warn!(
            "telegram_bot: commands_enabled=true but TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not \
             set; bot will not start"
        );
        return Ok(None);
    }
    let bot = TelegramBot::new(
        config.clone(),
        storage.clone(),
        metrics.clone(),
        notifications.clone(),
        assistant,
        shutdown.clone(),
    )?;
    Ok(Some(bot))
}
