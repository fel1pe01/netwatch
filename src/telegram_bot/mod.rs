//! The Telegram bot: tells how everything is to whom asks with a command or a button, and does what
//! an operator could do if `telegram_bot.actions_enabled`.
//!
//! It only listens to the chat of the notifications (`TELEGRAM_CHAT_ID`) and, in it, to the users
//! of `TELEGRAM_ALLOWED_USER_IDS`. What it shows is what a `viewer` may read: neither MAC
//! addresses, nor conversations of the network, nor why a capture was made.

mod actions;
pub mod buttons;
pub mod digest;
mod reports;
mod screens;

use crate::config::Config;
use crate::metrics::AppMetrics;
use crate::notifications::NotificationManager;
use crate::storage::Storage;
use crate::telegram_api::{ApiError, BotApi, Bucket, Message};
use crate::telegram_text::escape;
use anyhow::{Context, Result};
use buttons::{pressed, Ask, Table};
use once_cell::sync::Lazy;
use screens::{Reply, Screens};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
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

const COMMANDS: [Command; 19] = [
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
    command("ayuda", &["help"], Some("Todo lo que entiendo")),
    command("hosts", &[], None),
    command("interfaces", &[], None),
    command("rutas", &["routes"], None),
    command("checks", &[], None),
    command("eventos", &["events"], None),
    command("metricas", &["metrics"], None),
];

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
        message_id: i64,
        data: String,
    },
    /// A button pressed by somebody who may not
    Refused { press_id: String },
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
    /// Requests of different users that are attended at the same time
    slots: Semaphore,
    limits: Mutex<Limits>,
    me: OnceLock<Me>,
    /// Users that are not in the list and have already been told of in the log
    strangers: Mutex<HashSet<i64>>,
}

impl TelegramBot {
    pub fn new(
        config: Arc<Config>,
        storage: Arc<Storage>,
        metrics: Arc<AppMetrics>,
        notifications: Arc<NotificationManager>,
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
            screens: Screens::new(config.clone(), storage, metrics, notifications),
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
        let suggested = COMMANDS.iter().filter_map(|command| {
            let description = command.description?;
            Some(json!({ "command": command.name, "description": description }))
        });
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
        let (user, chat, what) = match update {
            Update {
                callback_query: Some(press),
                ..
            } => {
                let message = press.message?;
                let what = What::Button {
                    press_id: press.id,
                    message_id: message.message_id,
                    data: press.data?,
                };
                (press.from, message.chat, what)
            }
            Update {
                message: Some(message),
                ..
            } if message.sender_chat.is_none() => {
                let what = self.meant(&message)?;
                (message.from?, message.chat, what)
            }
            _ => return None,
        };
        if chat.id != self.chat_id {
            debug!("telegram: ignoring the chat {}", chat.id);
            return None;
        }
        if self.allowed.contains(&user.id) {
            return Some(Request { user, what });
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
                Some(Request { user, what })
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
        while let Some(Request { user, what }) = requests.recv().await {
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
                What::Button {
                    press_id,
                    message_id,
                    data,
                } => {
                    COMMANDS_TOTAL.with_label_values(&["button"]).inc();
                    let notice = match admitted {
                        true => self.press(&data, message_id, &user).await,
                        false => Some("Vas muy deprisa: espera unos segundos".to_string()),
                    };
                    self.answer_press(&press_id, notice.as_deref()).await;
                }
                _ if !admitted => debug!("telegram: rate limit exceeded for user {}", user.id),
                What::Command { name, arguments } => {
                    let reply = self.obey(&name, &arguments, &user).await;
                    self.write(reply).await;
                }
                What::Text(text) => {
                    COMMANDS_TOTAL.with_label_values(&["text"]).inc();
                    let reply = self.reply(self.screens.find(&text)).await;
                    self.write(reply).await;
                }
                What::Refused { .. } => {}
            }
        }
    }

    /// Shows what a button asks for, and returns what to say over the chat.
    async fn press(&self, data: &str, message_id: i64, user: &User) -> Option<String> {
        let Some((ask, apart)) = pressed(data) else {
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
        let ask = match name {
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
            _ => return screens.help(Some(written)),
        };
        self.reply(screens.answer(ask, &user.actor())).await
    }

    /// The answer, or what went wrong. Nobody waits for ever.
    async fn reply(&self, answer: impl std::future::Future<Output = Result<Reply>>) -> Reply {
        match tokio::time::timeout(self.timeout, answer).await {
            Ok(answer) => answer.unwrap_or_else(failed),
            Err(_) => {
                error!("telegram: an answer took more than {:?}", self.timeout);
                Reply::notice("⏱️ Está tardando demasiado. Prueba otra vez dentro de un rato.")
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
        shutdown.clone(),
    )?;
    Ok(Some(bot))
}
