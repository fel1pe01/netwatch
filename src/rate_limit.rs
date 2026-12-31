use crate::api::api_error;
use crate::auth::AuthUser;
use anyhow::Result;
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header::RETRY_AFTER, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use dashmap::DashMap;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::warn;

/// Rate limiter configuration
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RateLimitConfig {
    /// Enable rate limiting (default: true)
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum requests per window
    #[serde(default = "default_max_requests")]
    pub max_requests: u32,
    /// Time window in seconds
    #[serde(default = "default_window_seconds")]
    pub window_seconds: u64,
    /// Key to use for rate limiting: "ip", "user", "token" (default: "ip")
    #[serde(default = "default_key_type")]
    pub key_type: String,
    /// Paths to exclude from rate limiting
    #[serde(default = "default_excluded_paths")]
    pub excluded_paths: Vec<String>,
    /// Reverse proxies (CIDRs) whose `X-Forwarded-For` is believed. The client is
    /// the right-most address of that header that is not itself a trusted proxy.
    /// Empty (default): the header is ignored and the TCP peer is the client, so a
    /// client cannot pick its own bucket by sending the header.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_max_requests() -> u32 {
    100
}

fn default_window_seconds() -> u64 {
    60
}

fn default_key_type() -> String {
    "ip".to_string()
}

fn default_excluded_paths() -> Vec<String> {
    vec!["/health".to_string(), "/metrics".to_string()]
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_requests: 100,
            window_seconds: 60,
            key_type: "ip".to_string(),
            excluded_paths: default_excluded_paths(),
            trusted_proxies: Vec::new(),
        }
    }
}

impl RateLimitConfig {
    /// Rejects a zero window or limit and CIDRs that do not parse.
    pub fn validate(&self) -> Result<()> {
        if self.window_seconds == 0 {
            anyhow::bail!("rate_limit.window_seconds must be greater than 0");
        }
        if self.max_requests == 0 {
            anyhow::bail!("rate_limit.max_requests must be greater than 0");
        }
        if !matches!(self.key_type.as_str(), "ip" | "user" | "token") {
            anyhow::bail!("rate_limit.key_type must be one of: ip, user, token");
        }
        parse_proxies(&self.trusted_proxies)?;
        Ok(())
    }
}

/// CIDRs (or single addresses) of `trusted_proxies`.
fn parse_proxies(entries: &[String]) -> Result<Vec<IpNet>> {
    entries
        .iter()
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| anyhow::anyhow!("rate_limit.trusted_proxies: invalid CIDR {:?}", s))
        })
        .collect()
}

/// The answer to a client over the limit.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limited {
    /// How long until it can ask again.
    pub retry_after: Duration,
}

impl IntoResponse for Limited {
    fn into_response(self) -> Response {
        // Rounded up: a second too early would be refused again
        let seconds = self.retry_after.as_secs() + 1;
        let message = format!("Too many requests: try again in {seconds} s");
        let error = api_error(StatusCode::TOO_MANY_REQUESTS, &message);
        ([(RETRY_AFTER, seconds.to_string())], error).into_response()
    }
}

struct Settings {
    config: RateLimitConfig,
    trusted: Vec<IpNet>,
}

/// The most clients that are told apart at once. Beyond them the new ones share a count: whoever
/// changes of address with each request does not fill the memory.
const MAX_CLIENTS: usize = 100_000;

/// An address as the proxies write it: some add the port of the client.
fn forwarded_address(text: &str) -> Option<IpAddr> {
    let bracketed = || text.strip_prefix('[')?.strip_suffix(']')?.parse().ok();
    let with_port = || text.parse::<SocketAddr>().ok().map(|address| address.ip());
    let ip: Option<IpAddr> = text.parse().ok().or_else(with_port).or_else(bracketed);
    ip.map(|ip| ip.to_canonical())
}

/// Whoever has an IPv6 address usually has the whole /64, and a new one for each request.
fn network_of(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => {
            let network = Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64));
            format!("{network}/64")
        }
    }
}

/// The requests of each client in its window, and when this one began.
type Counts = Arc<DashMap<String, (u32, Instant)>>;

/// Rate limiter state
#[derive(Clone)]
pub struct RateLimiter {
    settings: Arc<RwLock<Settings>>,
    /// Those of whoever has shown a valid token.
    known: Counts,
    /// Those of the rest, who can be as many as they like: they take no room from the others.
    strangers: Counts,
    max_clients: usize,
}

impl RateLimiter {
    /// Invalid `trusted_proxies` entries are ignored here (`RateLimitConfig::validate`
    /// rejects them at startup).
    pub fn new(config: RateLimitConfig) -> Self {
        let (known, strangers) = (Counts::default(), Counts::default());
        let trusted = parse_proxies(&config.trusted_proxies).unwrap_or_default();
        let settings = Arc::new(RwLock::new(Settings { config, trusted }));

        // Background cleanup of expired windows (reads the current window each time)
        let cleanup = [known.clone(), strangers.clone()];
        let cleanup_settings = settings.clone();
        tokio::spawn(async move {
            loop {
                let window = Duration::from_secs(
                    cleanup_settings
                        .read()
                        .map(|s| s.config.window_seconds)
                        .unwrap_or(60)
                        .max(1),
                );
                tokio::time::sleep(window * 2).await;
                let now = Instant::now();
                for counts in &cleanup {
                    counts.retain(|_, (_, timestamp)| now.duration_since(*timestamp) < window);
                }
            }
        });

        Self {
            settings,
            known,
            strangers,
            max_clients: MAX_CLIENTS,
        }
    }

    /// Replaces the limits (configuration reload); the current windows are kept.
    pub fn reload(&self, config: RateLimitConfig) {
        let trusted = parse_proxies(&config.trusted_proxies).unwrap_or_default();
        if let Ok(mut settings) = self.settings.write() {
            *settings = Settings { config, trusted };
        }
    }

    /// The client address: the TCP peer, or with a trusted proxy as peer the
    /// right-most `X-Forwarded-For` entry that is not a trusted proxy.
    fn client_ip(settings: &Settings, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
        let peer = peer?;
        let trusted = |ip: &IpAddr| settings.trusted.iter().any(|net| net.contains(ip));
        if !trusted(&peer) {
            return Some(peer);
        }
        let headers = headers.get_all("x-forwarded-for").iter();
        let forwarded: Vec<&str> = headers
            .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
            // One that is no text is no address, and the others still are
            .map(|entry| std::str::from_utf8(entry).map_or("?", str::trim))
            .filter(|entry| !entry.is_empty())
            .collect();
        for entry in forwarded.into_iter().rev() {
            match forwarded_address(entry) {
                Some(ip) if trusted(&ip) => {}
                Some(ip) => return Some(ip),
                // What comes before it may be what the client wrote
                None => break,
            }
        }
        Some(peer)
    }

    /// Extract rate limit key from request
    fn extract_key(
        settings: &Settings,
        headers: &HeaderMap,
        extensions: &axum::http::Extensions,
        peer: Option<IpAddr>,
        refused: bool,
    ) -> String {
        let kind = if refused { "refused:" } else { "" };
        if matches!(settings.config.key_type.as_str(), "user" | "token") {
            if let Some(user) = extensions.get::<AuthUser>() {
                return format!("{kind}user:{}", user.username);
            }
            // Fall back to the client address
        }
        match Self::client_ip(settings, headers, peer) {
            Some(ip) if refused => format!("{kind}ip:{}", network_of(ip)),
            Some(ip) => format!("ip:{ip}"),
            None => format!("{kind}ip:unknown"),
        }
    }

    /// Counts a request, unless its path is excluded, and tells whether it is one too many.
    pub fn check(&self, request: &Request) -> Result<(), Limited> {
        let path = request.uri().path();
        let excluded = self.settings.read().is_ok_and(|settings| {
            let mut excluded = settings.config.excluded_paths.iter();
            excluded.any(|excluded| path.starts_with(excluded))
        });
        if excluded {
            return Ok(());
        }
        self.count(request, false)
    }

    /// The same for a request without a valid token, whatever its path. They have their own
    /// count: who insists does not fill the log, nor leaves without requests those who share its
    /// address.
    pub fn refused(&self, request: &Request) -> Result<(), Limited> {
        self.count(request, true)
    }

    fn count(&self, request: &Request, refused: bool) -> Result<(), Limited> {
        // Without it the server does not say who asks
        let peer = request.extensions().get::<ConnectInfo<SocketAddr>>();
        // On a socket for both, an IPv4 client comes as ::ffff:192.0.2.1
        let peer = peer.map(|ConnectInfo(address)| address.ip().to_canonical());
        let (mut key, max_requests, window) = {
            let settings = self.settings.read().unwrap_or_else(|e| e.into_inner());
            if !settings.config.enabled {
                return Ok(());
            }
            let (headers, extensions) = (request.headers(), request.extensions());
            (
                Self::extract_key(&settings, headers, extensions, peer, refused),
                settings.config.max_requests,
                Duration::from_secs(settings.config.window_seconds),
            )
        };
        let counts = match request.extensions().get::<AuthUser>() {
            Some(_) => &self.known,
            None => &self.strangers,
        };
        if !counts.contains_key(&key) && counts.len() >= self.max_clients {
            let kind = if refused { "refused:" } else { "" };
            key = format!("{kind}the clients that do not fit");
        }
        let now = Instant::now();

        let mut entry = counts.entry(key).or_insert((0, now));
        // Reset count if window expired
        if now.duration_since(entry.1) >= window {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);

        let (count, window_start) = *entry;
        if count <= max_requests {
            return Ok(());
        }
        // Once in a window, or whoever insists would fill the log
        if count == max_requests.saturating_add(1) {
            let path = request.uri().path();
            warn!("Rate limit exceeded by {}: {:.200}", entry.key(), path);
        }
        Err(Limited {
            retry_after: window.saturating_sub(now.duration_since(window_start)),
        })
    }

    /// Get current rate limit status for a key
    pub fn get_status(&self, key: &str) -> Option<(u32, u32)> {
        let max = self
            .settings
            .read()
            .map(|s| s.config.max_requests)
            .unwrap_or(0);
        let counts = [&self.known, &self.strangers];
        let count = counts.iter().find_map(|counts| counts.get(key))?.0;
        Some((count, max))
    }
}

/// Rate limiting middleware
pub async fn rate_limit_middleware(
    State(rate_limiter): State<Arc<RateLimiter>>,
    request: Request,
    next: Next,
) -> Response {
    match rate_limiter.check(&request) {
        Ok(()) => next.run(request).await,
        Err(limited) => limited.into_response(),
    }
}

/// Rate limiter state for use with Axum State
pub type RateLimitState = Arc<RateLimiter>;

#[cfg(test)]
mod tests {
    use super::*;

    fn config(max_requests: u32) -> RateLimitConfig {
        RateLimitConfig {
            enabled: true,
            max_requests,
            window_seconds: 60,
            key_type: "ip".to_string(),
            excluded_paths: vec![],
            trusted_proxies: vec![],
        }
    }

    /// A request from this address that says it was forwarded for these ones.
    fn request(path: &str, peer: &str, forwarded_for: &str) -> Request {
        let mut request = Request::new(axum::body::Body::empty());
        *request.uri_mut() = path.parse().unwrap();
        let peer = SocketAddr::new(peer.parse().unwrap(), 50000);
        request.extensions_mut().insert(ConnectInfo(peer));
        if !forwarded_for.is_empty() {
            let value = axum::http::HeaderValue::from_bytes(forwarded_for.as_bytes());
            let headers = request.headers_mut();
            headers.insert("x-forwarded-for", value.unwrap());
        }
        request
    }

    #[tokio::test]
    async fn a_client_over_the_limit_learns_when_to_come_back() {
        let limiter = RateLimiter::new(config(5));
        let request = request("/test", "192.0.2.1", "");
        for _ in 0..5 {
            assert_eq!(limiter.check(&request), Ok(()));
        }
        let wait = limiter.check(&request).unwrap_err().retry_after;
        assert!(wait <= Duration::from_secs(60), "{wait:?}");
        assert!(wait > Duration::from_secs(1), "{wait:?}");
    }

    #[tokio::test]
    async fn excluded_paths_do_not_count_and_what_is_refused_counts_apart() {
        let limiter = RateLimiter::new(RateLimitConfig {
            excluded_paths: vec!["/health".to_string()],
            ..config(1)
        });
        let health = request("/health", "192.0.2.1", "");
        for _ in 0..3 {
            assert!(limiter.check(&health).is_ok());
        }
        let test = request("/test", "192.0.2.1", "");
        assert!(limiter.check(&test).is_ok());
        assert!(limiter.check(&test).is_err());
        assert!(limiter.refused(&health).is_ok());
        assert!(limiter.refused(&health).is_err());
        assert!(limiter.check(&health).is_ok());
    }

    #[tokio::test]
    async fn each_peer_has_its_own_bucket_and_forwarded_for_is_ignored_by_default() {
        let limiter = RateLimiter::new(config(1));
        assert!(limiter.check(&request("/x", "192.0.2.1", "")).is_ok());
        // Same peer, a made-up X-Forwarded-For: still the peer's bucket
        let spoofed = request("/x", "192.0.2.1", "203.0.113.9");
        assert!(limiter.check(&spoofed).is_err());
        // Another peer is not affected
        assert!(limiter.check(&request("/x", "192.0.2.2", "")).is_ok());
    }

    #[tokio::test]
    async fn a_trusted_proxy_forwards_the_client_address() {
        let limiter = RateLimiter::new(RateLimitConfig {
            trusted_proxies: vec!["10.0.0.0/8".to_string()],
            ..config(1)
        });
        let through = |forwarded_for| limiter.check(&request("/x", "10.1.2.3", forwarded_for));
        // The client prepends a fake entry; the proxy appends the real one
        assert!(through("198.51.100.1, 203.0.113.7").is_ok());
        assert!(through("203.0.113.7").is_err());
        assert!(through("203.0.113.8, 10.9.9.9").is_ok());
        assert_eq!(limiter.get_status("ip:203.0.113.7"), Some((2, 1)));
        assert_eq!(limiter.get_status("ip:203.0.113.8"), Some((1, 1)));
        // Some proxies write the port of the client too
        assert!(through("198.51.100.1, 203.0.113.9:5000").is_ok());
        assert!(through("[2001:db8::9]:5000").is_ok());
        assert!(through("[2001:db8::9]").is_err());
        assert_eq!(limiter.get_status("ip:203.0.113.9"), Some((1, 1)));
        assert_eq!(limiter.get_status("ip:2001:db8::9"), Some((2, 1)));
        // What the proxy wrote is not an address: the one of before can be made up
        assert!(through("198.51.100.2, unknown").is_ok());
        assert!(through("198.51.100.3, _hidden, 10.9.9.9").is_err());
        assert_eq!(limiter.get_status("ip:198.51.100.2"), None);
        assert_eq!(limiter.get_status("ip:10.1.2.3"), Some((2, 1)));
        // What the client wrote is no text: what the proxy adds still counts
        assert!(through("é, 203.0.113.10").is_ok());
        assert!(through("203.0.113.10").is_err());
        // The same proxy, on a socket for IPv4 and IPv6
        let request = request("/x", "::ffff:10.1.2.3", "203.0.113.7");
        assert!(limiter.check(&request).is_err());
        assert_eq!(limiter.get_status("ip:203.0.113.7"), Some((3, 1)));
    }

    #[tokio::test]
    async fn a_new_ipv6_address_for_each_try_is_the_same_client() {
        let limiter = RateLimiter::new(config(1));
        let refused = |peer| limiter.refused(&request("/x", peer, ""));
        assert!(refused("2001:db8:0:1::1").is_ok());
        assert!(refused("2001:db8:0:1:ffff::2").is_err());
        assert!(refused("2001:db8:0:2::1").is_ok());
        assert!(refused("::ffff:192.0.2.1").is_ok());
        assert!(refused("192.0.2.1").is_err());
        assert!(refused("192.0.2.2").is_ok());
        // With a token they can be several, in the same network
        for peer in ["2001:db8:0:1::1", "2001:db8:0:1::2"] {
            assert!(limiter.check(&request("/x", peer, "")).is_ok());
        }
    }

    #[tokio::test]
    async fn the_clients_that_do_not_fit_share_a_count() {
        let mut limiter = RateLimiter::new(config(2));
        limiter.max_clients = 2;
        let ask = |peer| limiter.check(&request("/x", peer, ""));
        assert!(ask("192.0.2.1").is_ok());
        assert!(ask("192.0.2.2").is_ok());
        assert!(ask("192.0.2.3").is_ok());
        assert!(ask("192.0.2.4").is_ok());
        assert!(ask("192.0.2.5").is_err());
        assert!(ask("192.0.2.1").is_ok(), "this one was already known");
        assert_eq!(limiter.strangers.len(), 3);
    }

    /// Without a token, whoever has a network can come from as many addresses as it likes.
    #[tokio::test]
    async fn the_refused_ones_take_no_room_from_the_others() {
        let mut limiter = RateLimiter::new(config(1));
        limiter.max_clients = 2;
        let refused = |peer| limiter.refused(&request("/x", peer, "")).is_ok();
        let peers = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"];
        assert_eq!(peers.map(refused), [true, true, true, false]);
        // What needs no token is not refused for what they do
        let open = request("/metrics", "198.51.100.1", "");
        assert!(limiter.check(&open).is_ok());
        for peer in ["198.51.100.2", "198.51.100.3"] {
            let mut request = request("/x", peer, "");
            let user = AuthUser::new("ana".to_string(), crate::auth::Role::Viewer);
            request.extensions_mut().insert(user);
            assert!(limiter.check(&request).is_ok());
            assert_eq!(limiter.get_status(&format!("ip:{peer}")), Some((1, 1)));
        }
    }

    #[test]
    fn invalid_settings_are_rejected() {
        assert!(RateLimitConfig::default().validate().is_ok());
        let zero_window = RateLimitConfig {
            window_seconds: 0,
            ..RateLimitConfig::default()
        };
        assert!(zero_window.validate().is_err());
        let bad_proxy = RateLimitConfig {
            trusted_proxies: vec!["not-a-cidr".to_string()],
            ..RateLimitConfig::default()
        };
        assert!(bad_proxy.validate().is_err());
        let single = RateLimitConfig {
            trusted_proxies: vec!["192.0.2.10".to_string(), "2001:db8::/32".to_string()],
            ..RateLimitConfig::default()
        };
        assert!(single.validate().is_ok());
    }

    #[tokio::test]
    async fn reload_changes_the_limit() {
        let limiter = RateLimiter::new(config(1));
        let request = request("/x", "192.0.2.50", "");
        assert!(limiter.check(&request).is_ok());
        assert!(limiter.check(&request).is_err());
        limiter.reload(config(10));
        assert!(limiter.check(&request).is_ok());
    }

    #[tokio::test]
    async fn middleware_answers_429_once_the_limit_is_hit() {
        let limiter = Arc::new(RateLimiter::new(config(1)));
        let app = axum::Router::new()
            .route("/test", axum::routing::get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                limiter,
                rate_limit_middleware,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/test", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let first = reqwest::get(&url).await.unwrap();
        assert_eq!(first.status(), reqwest::StatusCode::OK);
        assert_eq!(first.text().await.unwrap(), "ok");

        let second = reqwest::get(&url).await.unwrap();
        assert_eq!(second.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        let wait = second.headers()["retry-after"]
            .to_str()
            .unwrap()
            .to_string();
        assert!((1..=60).contains(&wait.parse::<u64>().unwrap()), "{wait}");
        let error: serde_json::Value = second.json().await.unwrap();
        let message = format!("Too many requests: try again in {wait} s");
        assert_eq!(error["error"], message);
    }
}
