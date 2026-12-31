//! Client of the Telegram Bot API, shared by the notifications (`notifications.rs`) and the bot
//! (`telegram_bot/`). The token of the bot goes in the URL of every request: no error has it.
//!
//! It does not go through `SsrfPolicy`: only the operator says where it is
//! (`telegram.api_base_url`), as with `upstream.url`.

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// The public Bot API. `telegram.api_base_url` can name another server.
pub const TELEGRAM_API_BASE: &str = "https://api.telegram.org";
/// The longest text of a message, in UTF-16 units as Telegram counts them.
pub const MAX_TEXT_UNITS: usize = 4096;
/// The longest `callback_data` of a button, in bytes.
pub const MAX_CALLBACK_BYTES: usize = 64;
/// Telegram never answers this much, but the server of `telegram.api_base_url` could.
const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;

/// Why a request did not do what it was asked.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ApiError {
    /// 4xx other than 429 (bad HTML, chat not found, wrong token...): asking for the same again
    /// cannot help.
    #[error("rejected: {description}")]
    Rejected { code: u16, description: String },
    /// 429. `retry_after` comes in seconds, in the body or in the `Retry-After` header.
    #[error("rate limited: {description}")]
    RateLimited {
        retry_after: Option<u64>,
        description: String,
    },
    /// 5xx of Telegram or of a proxy in front of it, except 504.
    #[error("server error: {0}")]
    Upstream(String),
    /// There was no connection: nothing has been asked for.
    #[error("unreachable: {0}")]
    Transport(String),
    /// No answer, or one that cannot be read: what was asked for may have been done.
    #[error("no answer: {0}")]
    Unanswered(String),
}

#[derive(Deserialize, Default)]
struct Answer {
    ok: bool,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    description: String,
    #[serde(default)]
    error_code: u16,
    #[serde(default)]
    parameters: Parameters,
}

#[derive(Deserialize, Default)]
struct Parameters {
    #[serde(default)]
    retry_after: Option<u64>,
}

/// A button under a message: pressing it sends `callback_data` back to the bot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Button {
    pub text: String,
    pub callback_data: String,
}

/// The rows of buttons of a message.
pub type Keyboard = Vec<Vec<Button>>;

/// A message to send, or to put in the place of another one. Its text is HTML.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Message {
    pub text: String,
    pub keyboard: Keyboard,
    /// Delivered without a sound
    pub silent: bool,
    /// The message it answers to, if it is still there
    pub reply_to: Option<i64>,
}

impl Message {
    pub fn html(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Default::default()
        }
    }

    pub fn with_keyboard(mut self, keyboard: Keyboard) -> Self {
        self.keyboard = keyboard;
        self
    }

    fn body(&self, chat_id: &str) -> Value {
        let mut body = json!({
            "chat_id": chat_id,
            "text": self.text,
            "parse_mode": "HTML",
            // Opening the links of a text is up to who reads it
            "link_preview_options": { "is_disabled": true },
        });
        if !self.keyboard.is_empty() {
            body["reply_markup"] = json!({ "inline_keyboard": self.keyboard });
        }
        body
    }
}

/// Simple token bucket: `capacity` at once, and `per_second` more as time goes by. It counts on
/// the monotonic clock: on the wall clock, setting the time back would hold everything until the
/// clock caught up.
#[derive(Debug)]
pub struct Bucket {
    tokens: f64,
    last_refill: Instant,
    capacity: f64,
    per_second: f64,
}

impl Bucket {
    pub fn new(capacity: f64, per_second: f64) -> Self {
        Self {
            tokens: capacity,
            last_refill: Instant::now(),
            capacity,
            per_second,
        }
    }

    /// Takes a token, or returns how long to wait before asking again.
    pub fn take(&mut self, now: Instant) -> Option<Duration> {
        let elapsed = now.saturating_duration_since(self.last_refill);
        self.tokens = (self.tokens + elapsed.as_secs_f64() * self.per_second).min(self.capacity);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return None;
        }
        let wait = Duration::from_secs_f64((1.0 - self.tokens) / self.per_second);
        Some(wait.max(Duration::from_millis(10)))
    }

    pub async fn acquire(&mut self) {
        while let Some(wait) = self.take(Instant::now()) {
            tokio::time::sleep(wait).await;
        }
    }
}

/// The token is in the URL of the requests, and the errors of `reqwest` say their URL.
fn without_token(e: reqwest::Error) -> ApiError {
    let told = match e.is_connect() {
        true => ApiError::Transport,
        false => ApiError::Unanswered,
    };
    told(e.without_url().to_string())
}

#[derive(Clone)]
pub struct BotApi {
    /// `None` if the HTTP client could not be built: every request then fails.
    client: Option<Client>,
    base: String,
    token: String,
    timeout: Duration,
}

impl BotApi {
    pub fn new(base: &str, token: &str, timeout: Duration) -> Self {
        // The connection has less time than the whole: with the network down, what fails is the
        // connection, and it is known that nothing was sent
        let connect_timeout = timeout.mul_f32(0.8);
        let client = Client::builder().connect_timeout(connect_timeout).build();
        let client = client.inspect_err(|e| tracing::error!("Telegram: no HTTP client: {e}"));
        Self {
            client: client.ok(),
            base: base.trim_end_matches('/').to_string(),
            token: token.to_string(),
            timeout,
        }
    }

    /// Calls a method of the Bot API and returns its `result`.
    pub async fn call(&self, method: &str, body: &Value) -> Result<Value, ApiError> {
        self.call_within(self.timeout, method, body).await
    }

    async fn call_within(
        &self,
        timeout: Duration,
        method: &str,
        body: &Value,
    ) -> Result<Value, ApiError> {
        let client = self.client.as_ref();
        let client =
            client.ok_or_else(|| ApiError::Transport("HTTP client unavailable".to_string()))?;
        let url = format!("{}/bot{}/{method}", self.base, self.token);
        let request = client.post(url).timeout(timeout).json(body);
        let mut response = request.send().await.map_err(without_token)?;

        let status = response.status().as_u16();
        let header = response.headers().get(reqwest::header::RETRY_AFTER);
        let header = header.and_then(|v| v.to_str().ok()?.trim().parse().ok());
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(without_token)? {
            if bytes.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(ApiError::Unanswered("it is too long".to_string()));
            }
            bytes.extend_from_slice(&chunk);
        }
        // A proxy in front of Telegram may answer 502 or 503 with a page
        let answer = serde_json::from_slice::<Answer>(&bytes).ok();
        let unreadable = answer.is_none();
        let answer = answer.unwrap_or_default();
        if answer.ok {
            return Ok(answer.result);
        }
        if unreadable && (200..300).contains(&status) {
            return Err(ApiError::Unanswered(format!(
                "unreadable response (HTTP {status})"
            )));
        }
        let code = match answer.error_code {
            0 => status,
            code => code,
        };
        let description = match answer.description.is_empty() {
            true => format!("HTTP {status}"),
            false => answer.description,
        };
        Err(match code {
            429 => ApiError::RateLimited {
                retry_after: answer.parameters.retry_after.or(header),
                description,
            },
            400..=499 => ApiError::Rejected { code, description },
            // A proxy that has asked Telegram, and got no answer
            504 => ApiError::Unanswered(description),
            _ => ApiError::Upstream(description),
        })
    }

    /// Waits up to `wait` for something new, from `offset` on. What was there before it is
    /// forgotten by Telegram.
    pub async fn updates(
        &self,
        offset: Option<i64>,
        wait: Duration,
    ) -> Result<Vec<Value>, ApiError> {
        let mut body = json!({
            "timeout": wait.as_secs(),
            "allowed_updates": ["message", "callback_query"],
        });
        if let Some(offset) = offset {
            body["offset"] = offset.into();
        }
        // The answer takes as long as nothing happens, and then what any other takes
        let found = self
            .call_within(wait + self.timeout, "getUpdates", &body)
            .await?;
        match found {
            Value::Array(updates) => Ok(updates),
            _ => Err(ApiError::Transport("getUpdates gave no list".to_string())),
        }
    }

    /// Sends a message and returns its id, if Telegram tells it.
    pub async fn send(&self, chat_id: &str, message: &Message) -> Result<Option<i64>, ApiError> {
        let mut body = message.body(chat_id);
        if message.silent {
            body["disable_notification"] = true.into();
        }
        if let Some(id) = message.reply_to {
            body["reply_parameters"] =
                json!({ "message_id": id, "allow_sending_without_reply": true });
        }
        let sent = self.call("sendMessage", &body).await?;
        Ok(sent["message_id"].as_i64())
    }

    /// Puts a message in the place of another one of the bot.
    pub async fn edit(
        &self,
        chat_id: &str,
        message_id: i64,
        message: &Message,
    ) -> Result<(), ApiError> {
        let mut body = message.body(chat_id);
        body["message_id"] = message_id.into();
        match self.call("editMessageText", &body).await {
            // It already said that
            Err(ApiError::Rejected { description, .. })
                if description.contains("message is not modified") =>
            {
                Ok(())
            }
            outcome => outcome.map(drop),
        }
    }

    /// Shows for some seconds that somebody is writing an answer.
    pub async fn typing(&self, chat_id: &str) -> Result<(), ApiError> {
        let body = json!({ "chat_id": chat_id, "action": "typing" });
        self.call("sendChatAction", &body).await.map(drop)
    }

    /// Ends the wait of a pressed button, with a notice if there is something to say.
    pub async fn answer_callback(&self, id: &str, notice: Option<&str>) -> Result<(), ApiError> {
        let mut body = json!({ "callback_query_id": id });
        if let Some(notice) = notice {
            // 200 characters at most
            body["text"] = notice.chars().take(200).collect::<String>().into();
        }
        self.call("answerCallbackQuery", &body).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpSocket};

    fn button(text: &str) -> Button {
        Button {
            text: text.to_string(),
            callback_data: "m".to_string(),
        }
    }

    #[test]
    fn a_message_has_its_buttons_only_if_there_are_any() {
        let plain = Message::html("hi").body("42");
        assert_eq!(
            plain,
            json!({"chat_id": "42", "text": "hi", "parse_mode": "HTML",
                   "link_preview_options": {"is_disabled": true}})
        );
        let message = Message::html("hi").with_keyboard(vec![vec![button("Menu")]]);
        assert_eq!(
            message.body("42")["reply_markup"],
            json!({"inline_keyboard": [[{"text": "Menu", "callback_data": "m"}]]})
        );
    }

    #[test]
    fn a_bucket_gives_what_it_has_and_then_as_time_goes_by() {
        let mut bucket = Bucket::new(10.0, 10.0);
        let start = bucket.last_refill;
        let after = |ms: u64| start + Duration::from_millis(ms);
        for n in 0..10 {
            assert_eq!(bucket.take(start), None, "burst, message {n}");
        }
        // The next token comes after 100 ms
        let wait = bucket.take(start).expect("the bucket is empty");
        assert_eq!(wait.as_millis(), 100);
        let wait = bucket.take(after(60)).expect("not yet");
        assert!((39..=40).contains(&wait.as_millis()), "{wait:?}");
        assert_eq!(bucket.take(after(101)), None);
        assert!(bucket.take(after(101)).is_some(), "only one token came");
        // A long silence does not add up to more than what fits
        for n in 0..10 {
            assert_eq!(bucket.take(after(3_600_000)), None, "message {n}");
        }
        assert!(bucket.take(after(3_600_000)).is_some());
    }

    #[tokio::test]
    async fn who_acquires_waits_for_the_next_token() {
        let mut bucket = Bucket::new(10.0, 10.0);
        bucket.tokens = 0.0;
        let start = bucket.last_refill;
        bucket.acquire().await;
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn an_error_never_has_the_token() {
        let api = BotApi::new(
            "http://127.0.0.1:1/",
            "123:secret",
            Duration::from_millis(500),
        );
        let error = api.call("getMe", &json!({})).await.unwrap_err();
        assert!(matches!(error, ApiError::Transport(_)), "{error}");
        let told = format!("{error} {error:?}");
        assert!(!told.contains("secret"), "{told}");
    }

    /// Whoever sends it again has to know that it may have got there.
    #[tokio::test]
    async fn a_connection_that_is_cut_is_not_one_that_was_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.read(&mut [0; 1024]).await;
            }
        });
        let api = BotApi::new(&base, "123:secret", Duration::from_secs(60));
        let error = api.call("sendMessage", &json!({})).await.unwrap_err();
        assert!(matches!(error, ApiError::Unanswered(_)), "{error}");
        assert!(!format!("{error} {error:?}").contains("secret"));
    }

    /// Its clock moves on its own to the first limit that there is, that of the connection.
    #[tokio::test(start_paused = true)]
    async fn nothing_is_sent_through_a_connection_that_is_never_made() {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let address = listener.local_addr().unwrap();
        // Nobody accepts them, and there is a moment when no more of them fit
        let connect = || TcpStream::connect_timeout(&address, Duration::from_secs(1));
        let _waiting: Vec<_> = std::iter::from_fn(|| connect().ok()).collect();
        let base = format!("http://{address}");
        let api = BotApi::new(&base, "123:secret", Duration::from_secs(10));
        let error = api.call("sendMessage", &json!({})).await.unwrap_err();
        assert!(matches!(error, ApiError::Transport(_)), "{error}");
    }
}
