//! Links from the web UI to Grafana and Prometheus.
//!
//! The UI needs two things to show these tools without the user typing URLs:
//!
//! * the URL the **browser** must open (`url`); when it is empty the UI uses
//!   the host it was loaded from with the service's default port
//!   (`http://<host>:3000` for Grafana, `http://<host>:9090` for Prometheus);
//! * whether the service is up and can be embedded in a frame. Netwatch probes
//!   a fixed health path on `internal_url` (the address reachable from the
//!   Netwatch process, e.g. `http://grafana:3000` inside Docker Compose),
//!   falling back to `url` and then to `http://127.0.0.1:<default port>`.
//!
//! URLs come only from the operator's configuration or environment, never from
//! API requests, and the probe uses fixed paths, a short timeout, no redirects
//! and returns no response body. That is why it does not go through
//! `SsrfPolicy` (which, by default, blocks the loopback addresses these
//! services usually listen on).

use std::time::Duration;

use reqwest::header::{HeaderMap, CONTENT_SECURITY_POLICY, X_FRAME_OPTIONS};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Probe timeout for each service.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Max length accepted for a configured URL.
const MAX_URL_LEN: usize = 512;

/// `observability:` config section.
#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(default)]
pub struct ObservabilityConfig {
    pub grafana: ServiceLinkConfig,
    pub prometheus: ServiceLinkConfig,
}

/// Browser and internal URL of one service. Empty strings mean "not set".
#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(default)]
pub struct ServiceLinkConfig {
    /// URL opened by the browser (e.g. `http://localhost:3000`).
    pub url: String,
    /// URL Netwatch probes for health (e.g. `http://grafana:3000`).
    pub internal_url: String,
}

#[derive(Debug, Error, PartialEq)]
pub enum ObservabilityError {
    #[error("observability.{service}.{field}: {reason}")]
    InvalidUrl {
        service: &'static str,
        field: &'static str,
        reason: String,
    },
}

/// A known service the UI can embed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Service {
    Grafana,
    Prometheus,
}

/// A page inside a service the UI offers as a shortcut.
#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct ServicePage {
    pub label: &'static str,
    pub path: &'static str,
}

impl Service {
    pub const ALL: [Service; 2] = [Service::Grafana, Service::Prometheus];

    pub fn id(self) -> &'static str {
        match self {
            Service::Grafana => "grafana",
            Service::Prometheus => "prometheus",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Service::Grafana => "Grafana",
            Service::Prometheus => "Prometheus",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Service::Grafana => 3000,
            Service::Prometheus => 9090,
        }
    }

    /// Unauthenticated health endpoint.
    pub fn health_path(self) -> &'static str {
        match self {
            Service::Grafana => "/api/health",
            Service::Prometheus => "/-/healthy",
        }
    }

    /// Shortcuts shown in the UI. Grafana dashboards are the ones provisioned
    /// from `grafana/dashboards/` (`uid` field); `kiosk` hides Grafana's menus.
    pub fn pages(self) -> Vec<ServicePage> {
        match self {
            Service::Grafana => vec![
                ServicePage {
                    label: "Resumen de red",
                    path: "/d/netwatch-overview?orgId=1&kiosk",
                },
                ServicePage {
                    label: "Incidentes y operaciones",
                    path: "/d/netwatch-operations?orgId=1&kiosk",
                },
                ServicePage {
                    label: "Todos los dashboards",
                    path: "/dashboards",
                },
                ServicePage {
                    label: "Explorar métricas",
                    path: "/explore",
                },
            ],
            Service::Prometheus => vec![
                ServicePage {
                    label: "Consultas",
                    path: "/graph",
                },
                ServicePage {
                    label: "Alertas",
                    path: "/alerts",
                },
                ServicePage {
                    label: "Targets",
                    path: "/targets",
                },
                ServicePage {
                    label: "Reglas",
                    path: "/rules",
                },
            ],
        }
    }

    /// Hint shown when the service cannot be embedded.
    fn embedding_hint(self) -> &'static str {
        match self {
            Service::Grafana => {
                "Grafana prohíbe mostrarse en un marco (X-Frame-Options). \
                 Define GF_SECURITY_ALLOW_EMBEDDING=true en Grafana (compose.yaml ya lo hace) \
                 y recrea el contenedor."
            }
            Service::Prometheus => {
                "Prometheus prohíbe mostrarse en un marco. Quita la cabecera \
                 X-Frame-Options / frame-ancestors de su --web.config.file."
            }
        }
    }

    pub fn link(self, cfg: &ObservabilityConfig) -> &ServiceLinkConfig {
        match self {
            Service::Grafana => &cfg.grafana,
            Service::Prometheus => &cfg.prometheus,
        }
    }

    fn link_mut(self, cfg: &mut ObservabilityConfig) -> &mut ServiceLinkConfig {
        match self {
            Service::Grafana => &mut cfg.grafana,
            Service::Prometheus => &mut cfg.prometheus,
        }
    }

    fn env_prefix(self) -> &'static str {
        match self {
            Service::Grafana => "NETWATCH_GRAFANA",
            Service::Prometheus => "NETWATCH_PROMETHEUS",
        }
    }
}

impl ObservabilityConfig {
    /// Applies `NETWATCH_{GRAFANA,PROMETHEUS}_{URL,INTERNAL_URL}` overrides
    /// (an empty value clears the field).
    pub fn apply_env_overrides(&mut self, get: impl Fn(&str) -> Option<String>) {
        for service in Service::ALL {
            let prefix = service.env_prefix();
            let link = service.link_mut(self);
            if let Some(v) = get(&format!("{prefix}_URL")) {
                link.url = v;
            }
            if let Some(v) = get(&format!("{prefix}_INTERNAL_URL")) {
                link.internal_url = v;
            }
        }
    }

    /// Validates and normalizes every URL (trims and drops a trailing `/`).
    pub fn validate(&mut self) -> Result<(), ObservabilityError> {
        for service in Service::ALL {
            let link = service.link_mut(self);
            link.url = normalize_url(service.id(), "url", &link.url)?;
            link.internal_url = normalize_url(service.id(), "internal_url", &link.internal_url)?;
        }
        Ok(())
    }
}

/// Empty stays empty; otherwise it must be an absolute http(s) URL without
/// credentials, query or fragment. A path (reverse proxy sub-path) is allowed.
pub fn normalize_url(
    service: &'static str,
    field: &'static str,
    raw: &str,
) -> Result<String, ObservabilityError> {
    let invalid = |reason: &str| ObservabilityError::InvalidUrl {
        service,
        field,
        reason: reason.to_string(),
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > MAX_URL_LEN {
        return Err(invalid("too long"));
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| invalid(&e.to_string()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(invalid("scheme must be http or https"));
    }
    if parsed.host_str().is_none() {
        return Err(invalid("missing host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid("must not contain credentials"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(invalid("must not contain query or fragment"));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Result of probing one service.
#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct Probe {
    /// `up`, `down` or `error` (answers, but not with 2xx).
    pub status: &'static str,
    /// `Some(false)` when the response forbids framing; `None` if unknown.
    pub embeddable: Option<bool>,
    /// Short human-readable explanation (no URLs, no response bodies).
    pub detail: String,
}

/// What `GET /api/v1/observability` returns per service.
#[derive(Debug, Serialize, Clone)]
pub struct ServiceView {
    pub id: &'static str,
    pub name: &'static str,
    /// Configured browser URL, or `null` to use `<UI host>:<default_port>`.
    pub url: Option<String>,
    pub default_port: u16,
    pub pages: Vec<ServicePage>,
    pub health: Probe,
}

/// Target probed for a service: internal_url, else url, else loopback.
pub fn probe_base(service: Service, link: &ServiceLinkConfig) -> String {
    if !link.internal_url.is_empty() {
        link.internal_url.clone()
    } else if !link.url.is_empty() {
        link.url.clone()
    } else {
        format!("http://127.0.0.1:{}", service.default_port())
    }
}

/// Whether response headers allow a cross-origin frame.
pub fn frame_allowed(headers: &HeaderMap) -> bool {
    if let Some(v) = headers.get(X_FRAME_OPTIONS).and_then(|v| v.to_str().ok()) {
        let v = v.trim().to_ascii_lowercase();
        if v == "deny" || v == "sameorigin" {
            return false;
        }
    }
    if let Some(csp) = headers
        .get(CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
    {
        for directive in csp.split(';') {
            let mut parts = directive.split_whitespace();
            if parts
                .next()
                .is_some_and(|d| d.eq_ignore_ascii_case("frame-ancestors"))
            {
                let sources: Vec<String> = parts.map(|s| s.to_ascii_lowercase()).collect();
                if sources.iter().any(|s| s == "'none'" || s == "'self'") && sources.len() == 1 {
                    return false;
                }
            }
        }
    }
    true
}

/// HTTP client for probes: short timeout, no redirects, no proxy.
pub fn probe_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .connect_timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
}

pub async fn probe(client: &reqwest::Client, service: Service, base: &str) -> Probe {
    let target = format!("{base}{}", service.health_path());
    match client.get(&target).send().await {
        Ok(resp) => {
            let embeddable = frame_allowed(resp.headers());
            let code = resp.status();
            if code.is_success() {
                Probe {
                    status: "up",
                    embeddable: Some(embeddable),
                    detail: if embeddable {
                        format!("{} responde correctamente.", service.name())
                    } else {
                        service.embedding_hint().to_string()
                    },
                }
            } else {
                Probe {
                    status: "error",
                    embeddable: Some(embeddable),
                    detail: format!(
                        "{} responde HTTP {} en {}.",
                        service.name(),
                        code.as_u16(),
                        service.health_path()
                    ),
                }
            }
        }
        Err(e) => Probe {
            status: "down",
            embeddable: None,
            detail: format!(
                "{}. ¿Está arrancado? (docker compose --profile observability up -d)",
                // A closed port of Windows takes this long to say so
                if e.is_timeout() {
                    format!(
                        "{} no responde en {} s desde Netwatch",
                        service.name(),
                        PROBE_TIMEOUT.as_secs()
                    )
                } else {
                    format!("Netwatch no puede conectar con {}", service.name())
                }
            ),
        },
    }
}

/// Probes every service concurrently and builds the API view.
pub async fn services_view(
    client: &reqwest::Client,
    cfg: &ObservabilityConfig,
) -> Vec<ServiceView> {
    let futures = Service::ALL.map(|service| {
        let link = service.link(cfg).clone();
        async move {
            let health = probe(client, service, &probe_base(service, &link)).await;
            ServiceView {
                id: service.id(),
                name: service.name(),
                url: (!link.url.is_empty()).then_some(link.url),
                default_port: service.default_port(),
                pages: service.pages(),
                health,
            }
        }
    });
    futures::future::join_all(futures).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn normalize_accepts_and_trims() {
        assert_eq!(normalize_url("grafana", "url", "").unwrap(), "");
        assert_eq!(normalize_url("grafana", "url", "  ").unwrap(), "");
        assert_eq!(
            normalize_url("grafana", "url", " http://localhost:3000/ ").unwrap(),
            "http://localhost:3000"
        );
        assert_eq!(
            normalize_url("grafana", "url", "https://ops.example.com/grafana/").unwrap(),
            "https://ops.example.com/grafana"
        );
    }

    #[test]
    fn normalize_rejects_unsafe_urls() {
        for bad in [
            "javascript:alert(1)",
            "ftp://host",
            "http://user:pass@host:3000",
            "http://host:3000/?a=1",
            "http://host:3000/#x",
            "localhost:3000",
            "not a url",
        ] {
            assert!(normalize_url("grafana", "url", bad).is_err(), "{bad}");
        }
        let long = format!("http://h/{}", "a".repeat(600));
        assert!(normalize_url("grafana", "url", &long).is_err());
    }

    #[test]
    fn env_overrides_and_validate() {
        let mut cfg = ObservabilityConfig::default();
        cfg.apply_env_overrides(|k| match k {
            "NETWATCH_GRAFANA_URL" => Some("http://gf.lan:3000/".into()),
            "NETWATCH_PROMETHEUS_INTERNAL_URL" => Some("http://prometheus:9090".into()),
            _ => None,
        });
        cfg.validate().unwrap();
        assert_eq!(cfg.grafana.url, "http://gf.lan:3000");
        assert_eq!(cfg.prometheus.internal_url, "http://prometheus:9090");
        assert_eq!(cfg.prometheus.url, "");

        let mut bad = ObservabilityConfig::default();
        bad.prometheus.url = "file:///etc/passwd".into();
        let err = bad.validate().unwrap_err().to_string();
        assert!(err.starts_with("observability.prometheus.url"), "{err}");
    }

    #[test]
    fn probe_base_fallbacks() {
        let mut link = ServiceLinkConfig::default();
        assert_eq!(probe_base(Service::Grafana, &link), "http://127.0.0.1:3000");
        assert_eq!(
            probe_base(Service::Prometheus, &link),
            "http://127.0.0.1:9090"
        );
        link.url = "http://gf.lan:3000".into();
        assert_eq!(probe_base(Service::Grafana, &link), "http://gf.lan:3000");
        link.internal_url = "http://grafana:3000".into();
        assert_eq!(probe_base(Service::Grafana, &link), "http://grafana:3000");
    }

    #[test]
    fn frame_headers() {
        let mut h = HeaderMap::new();
        assert!(frame_allowed(&h));
        h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("deny"));
        assert!(!frame_allowed(&h));
        h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
        assert!(!frame_allowed(&h));

        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"),
        );
        assert!(!frame_allowed(&h));
        h.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("frame-ancestors 'self' http://localhost:8080"),
        );
        assert!(frame_allowed(&h));
    }
}
