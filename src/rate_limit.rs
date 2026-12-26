use anyhow::Result;
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use dashmap::DashMap;
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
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

struct Settings {
    config: RateLimitConfig,
    trusted: Vec<IpNet>,
}

/// Rate limiter state
#[derive(Clone)]
pub struct RateLimiter {
    settings: Arc<RwLock<Settings>>,
    // Store request counts per key
    buckets: Arc<DashMap<String, (u32, Instant)>>,
}

impl RateLimiter {
    /// Invalid `trusted_proxies` entries are ignored here (`RateLimitConfig::validate`
    /// rejects them at startup).
    pub fn new(config: RateLimitConfig) -> Self {
        let buckets = Arc::new(DashMap::new());
        let trusted = parse_proxies(&config.trusted_proxies).unwrap_or_default();
        let settings = Arc::new(RwLock::new(Settings { config, trusted }));

        // Background cleanup of expired windows (reads the current window each time)
        let cleanup_buckets = buckets.clone();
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
                cleanup_buckets.retain(|_, (_, timestamp)| now.duration_since(*timestamp) < window);
            }
        });

        Self { settings, buckets }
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
        let forwarded = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .collect::<Vec<_>>();
        Some(
            forwarded
                .into_iter()
                .rev()
                .find(|ip| !trusted(ip))
                .unwrap_or(peer),
        )
    }

    /// Extract rate limit key from request
    fn extract_key(
        settings: &Settings,
        headers: &HeaderMap,
        extensions: &axum::http::Extensions,
        peer: Option<IpAddr>,
    ) -> String {
        if matches!(settings.config.key_type.as_str(), "user" | "token") {
            if let Some(user) = extensions.get::<crate::auth::AuthUser>() {
                return format!("user:{}", user.username);
            }
            // Fall back to the client address
        }
        match Self::client_ip(settings, headers, peer) {
            Some(ip) => format!("ip:{}", ip),
            None => "ip:unknown".to_string(),
        }
    }

    /// Check if request should be rate limited. `peer` is the TCP peer of the
    /// connection (`None` when the server does not provide it, e.g. in tests).
    pub async fn check_rate_limit(
        &self,
        headers: &HeaderMap,
        extensions: &axum::http::Extensions,
        path: &str,
    ) -> Result<()> {
        let peer = extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        self.check(headers, extensions, path, peer)
    }

    fn check(
        &self,
        headers: &HeaderMap,
        extensions: &axum::http::Extensions,
        path: &str,
        peer: Option<IpAddr>,
    ) -> Result<()> {
        let (key, max_requests, window) = {
            let settings = self
                .settings
                .read()
                .map_err(|_| anyhow::anyhow!("rate limiter settings poisoned"))?;
            if !settings.config.enabled
                || settings
                    .config
                    .excluded_paths
                    .iter()
                    .any(|excluded| path.starts_with(excluded))
            {
                return Ok(());
            }
            (
                Self::extract_key(&settings, headers, extensions, peer),
                settings.config.max_requests,
                Duration::from_secs(settings.config.window_seconds),
            )
        };
        let now = Instant::now();

        let mut entry = self.buckets.entry(key).or_insert((0, now));
        let (count, window_start) = entry.value_mut();

        // Reset count if window expired
        if now.duration_since(*window_start) >= window {
            *count = 0;
            *window_start = now;
        }

        *count += 1;

        if *count > max_requests {
            return Err(anyhow::anyhow!("Rate limit exceeded"));
        }

        Ok(())
    }

    /// Get current rate limit status for a key
    pub fn get_status(&self, key: &str) -> Option<(u32, u32)> {
        let max = self
            .settings
            .read()
            .map(|s| s.config.max_requests)
            .unwrap_or(0);
        self.buckets.get(key).map(|entry| {
            let (count, _) = entry.value();
            (*count, max)
        })
    }
}

/// Rate limiting middleware
pub async fn rate_limit_middleware(
    State(rate_limiter): State<Arc<RateLimiter>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let limited = rate_limiter
        .check_rate_limit(request.headers(), request.extensions(), &path)
        .await
        .is_err();
    if limited {
        warn!("Rate limit exceeded for path: {}", path);
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }

    next.run(request).await
}

/// Rate limiter state for use with Axum State
pub type RateLimitState = Arc<RateLimiter>;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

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

    #[tokio::test]
    async fn test_rate_limiter_basic() {
        let limiter = RateLimiter::new(config(5));
        let headers = HeaderMap::new();
        let extensions = axum::http::Extensions::new();

        // First 5 requests should succeed
        for _ in 0..5 {
            assert!(limiter
                .check_rate_limit(&headers, &extensions, "/test")
                .await
                .is_ok());
        }

        // 6th request should fail
        assert!(limiter
            .check_rate_limit(&headers, &extensions, "/test")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_rate_limiter_excluded_paths() {
        let limiter = RateLimiter::new(RateLimitConfig {
            excluded_paths: vec!["/health".to_string()],
            ..config(1)
        });
        let headers = HeaderMap::new();
        let extensions = axum::http::Extensions::new();

        // Health path should be excluded
        assert!(limiter
            .check_rate_limit(&headers, &extensions, "/health")
            .await
            .is_ok());
        assert!(limiter
            .check_rate_limit(&headers, &extensions, "/health")
            .await
            .is_ok());

        // Other paths should be rate limited
        assert!(limiter
            .check_rate_limit(&headers, &extensions, "/test")
            .await
            .is_ok());
        assert!(limiter
            .check_rate_limit(&headers, &extensions, "/test")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn each_peer_has_its_own_bucket_and_forwarded_for_is_ignored_by_default() {
        let limiter = RateLimiter::new(config(1));
        let ext = axum::http::Extensions::new();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());

        assert!(limiter
            .check(&HeaderMap::new(), &ext, "/x", Some(a))
            .is_ok());
        // Same peer, a made-up X-Forwarded-For: still the peer's bucket
        assert!(limiter.check(&spoofed, &ext, "/x", Some(a)).is_err());
        // Another peer is not affected
        assert!(limiter
            .check(&HeaderMap::new(), &ext, "/x", Some(b))
            .is_ok());
    }

    #[tokio::test]
    async fn a_trusted_proxy_forwards_the_client_address() {
        let limiter = RateLimiter::new(RateLimitConfig {
            trusted_proxies: vec!["10.0.0.0/8".to_string()],
            ..config(1)
        });
        let ext = axum::http::Extensions::new();
        let proxy: IpAddr = "10.1.2.3".parse().unwrap();
        let with = |xff: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", xff.parse().unwrap());
            h
        };
        // The client prepends a fake entry; the proxy appends the real one
        assert!(limiter
            .check(&with("198.51.100.1, 203.0.113.7"), &ext, "/x", Some(proxy))
            .is_ok());
        assert!(limiter
            .check(&with("203.0.113.7"), &ext, "/x", Some(proxy))
            .is_err());
        assert!(limiter
            .check(&with("203.0.113.8, 10.9.9.9"), &ext, "/x", Some(proxy))
            .is_ok());
        assert_eq!(limiter.get_status("ip:203.0.113.7"), Some((2, 1)));
        assert_eq!(limiter.get_status("ip:203.0.113.8"), Some((1, 1)));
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
        let ext = axum::http::Extensions::new();
        let peer: IpAddr = "192.0.2.50".parse().unwrap();
        assert!(limiter
            .check(&HeaderMap::new(), &ext, "/x", Some(peer))
            .is_ok());
        assert!(limiter
            .check(&HeaderMap::new(), &ext, "/x", Some(peer))
            .is_err());
        limiter.reload(config(10));
        assert!(limiter
            .check(&HeaderMap::new(), &ext, "/x", Some(peer))
            .is_ok());
    }

    #[tokio::test]
    async fn middleware_answers_429_with_an_empty_body_once_the_limit_is_hit() {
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
        assert_eq!(second.text().await.unwrap(), "");
    }
}
