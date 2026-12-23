use crate::auth::{extract_bearer_token, AuthState};
use crate::auth::{AuthUser, Role};
use crate::capacity_planning::{CapacityConfig, CapacityPlanner};
use crate::config::Config;
use crate::incidents::{confirm_root_cause, IncidentStore};
use crate::monitoring::metrics::{
    HEALTH_CHECK_FAILURES_TOTAL, HEALTH_CHECK_LATENCY_SECONDS, HEALTH_CHECK_TOTAL,
};
use crate::monitoring::validation::validation_error_result;
use crate::monitoring::HealthCheckResult;
use crate::rate_limit::{rate_limit_middleware, RateLimitState};
use crate::root_cause::RootCauseAnalyzer;
use crate::ssrf::SsrfState;
use crate::storage::{
    get_check_results, get_devices, get_events, get_interfaces, get_routes, CheckResult,
    CheckResultsFilter, DeviceRow, DevicesFilter, EventV2, EventsFilter, InterfaceRow,
    InterfacesFilter, PaginatedResponse, RouteRow, RoutesFilter, Storage,
};
use chrono::{DateTime, Utc};

/// Uniform error response for all API errors
#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// Device response with optional MAC based on role
#[derive(Serialize)]
pub struct DeviceResponse {
    pub id: String,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    pub device_type: Option<String>,
    pub source: Option<String>,
    pub confidence: Option<String>,
    pub observed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Interface response with optional MAC based on role
#[derive(Serialize)]
pub struct InterfaceResponse {
    pub id: String,
    pub device_id: String,
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    pub mtu: Option<i64>,
    pub state: Option<String>,
    pub source: Option<String>,
    pub confidence: Option<String>,
    pub observed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_seen: Option<String>,
    /// Whether the interface is considered present (not absent)
    pub present: bool,
}

fn filter_device_row(row: DeviceRow, role: &Role) -> DeviceResponse {
    let show_mac = matches!(role, Role::Administrator | Role::Operator);
    DeviceResponse {
        id: row.id,
        hostname: row.hostname,
        ip: row.ip,
        mac: if show_mac { row.mac } else { None },
        device_type: row.device_type,
        source: row.source,
        confidence: row.confidence,
        observed_at: row.observed_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

fn filter_interface_row(
    row: InterfaceRow,
    role: &Role,
    absence_threshold_seconds: i64,
) -> InterfaceResponse {
    let show_mac = matches!(role, Role::Administrator | Role::Operator);
    // Compute present based on last_seen and absence threshold
    let present = row
        .last_seen
        .as_ref()
        .and_then(|ls| ls.parse::<DateTime<Utc>>().ok())
        .map(|last_seen| {
            last_seen > (Utc::now() - chrono::Duration::seconds(absence_threshold_seconds))
        })
        .unwrap_or(false);
    InterfaceResponse {
        id: row.id,
        device_id: row.device_id,
        name: row.name,
        mac: if show_mac { row.mac } else { None },
        mtu: row.mtu,
        state: row.state,
        source: row.source,
        confidence: row.confidence,
        observed_at: row.observed_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
        last_seen: row.last_seen,
        present,
    }
}
use crate::alertmanager::{
    format_telegram_message, AlertmanagerPayload, ReceivedAlerts, TELEGRAM_MAX_CHARS,
};
use crate::notifications::{SendOptions, TelegramNotifier, TelegramSendError};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::{
    extract::{DefaultBodyLimit, Path, Request, State},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::Value;
use std::sync::Arc;
use tracing::warn;

/// Combined application state for all handlers
#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub ssrf_state: Arc<SsrfState>,
    pub auth_state: Arc<AuthState>,
    pub rate_limiter: RateLimitState,
    pub config: Arc<Config>,
    /// Telegram notifier used by `/api/v1/telegram/*` and webhook forwarding
    /// (`None` when Telegram is not configured).
    pub telegram: Option<Arc<TelegramNotifier>>,
    /// Last notifications received on the Alertmanager webhook (memory only).
    pub received_alerts: Arc<ReceivedAlerts>,
    /// Client for Grafana/Prometheus health probes (`None` if it failed to build).
    pub observability_client: Option<reqwest::Client>,
    /// Incident notifications for transitions made through the API (ack/resolve/close).
    pub notifications: Option<Arc<crate::notifications::NotificationManager>>,
    /// Packet captures (`None` unless `capture.enabled`).
    pub captures: Option<crate::capture::Captures>,
}

impl AppState {
    pub fn new(
        storage: Arc<Storage>,
        ssrf_state: Arc<SsrfState>,
        auth_state: Arc<AuthState>,
        rate_limiter: RateLimitState,
        config: Arc<Config>,
    ) -> Self {
        Self {
            storage,
            ssrf_state,
            auth_state,
            rate_limiter,
            config,
            telegram: None,
            received_alerts: Arc::new(ReceivedAlerts::default()),
            observability_client: crate::observability::probe_client()
                .map_err(|e| tracing::warn!("observability probe client unavailable: {e}"))
                .ok(),
            notifications: None,
            captures: None,
        }
    }

    /// Attaches the packet captures.
    pub fn with_captures(mut self, captures: Option<crate::capture::Captures>) -> Self {
        self.captures = captures;
        self
    }

    /// Attaches the notification manager used for incident transitions.
    pub fn with_notifications(
        mut self,
        notifications: Option<Arc<crate::notifications::NotificationManager>>,
    ) -> Self {
        self.notifications = notifications;
        self
    }

    /// Attaches the Telegram notifier (from `NotificationManager::telegram_notifier`).
    pub fn with_telegram(mut self, telegram: Option<Arc<TelegramNotifier>>) -> Self {
        self.telegram = telegram;
        self
    }
}

pub async fn health_handler() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

// Query parameters for inventory endpoints
#[derive(Deserialize)]
pub struct InventoryQueryParams {
    // Pagination
    limit: Option<i64>,
    offset: Option<i64>,
    // Ordering (whitelisted)
    order_by: Option<String>,
    order_dir: Option<String>,
    // Exact-match filters only
    id: Option<String>,
    ip: Option<String>,
    hostname: Option<String>,
    device_type: Option<String>,
    name: Option<String>,
    destination: Option<String>,
    interface: Option<String>,
    gateway: Option<String>,
    // Presence filter (exact match: true|false)
    present: Option<String>,
}

/// Devices handler with pagination - returns { items, total, limit, offset }
pub async fn devices_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<InventoryQueryParams>,
    request: Request,
) -> Result<Json<PaginatedResponse<DeviceResponse>>, (StatusCode, Json<ErrorResponse>)> {
    // Validate limit and offset - return 400 for invalid values
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "limit must be between 1 and 500".to_string(),
            }),
        ));
    }
    let offset = params.offset.unwrap_or(0);
    if offset < 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "offset must be non-negative".to_string(),
            }),
        ));
    }

    // Get user role from request extensions (set by auth middleware)
    let role = request
        .extensions()
        .get::<AuthUser>()
        .map(|u| u.role) // Role implements Copy
        .unwrap_or(Role::Viewer);

    let filter = DevicesFilter {
        id: params.id,
        ip: params.ip,
        hostname: params.hostname,
        device_type: params.device_type,
        limit,
        offset,
        order_by: params.order_by,
        order_dir: params.order_dir,
    };

    let result = get_devices(&state.storage.pool, filter)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get devices: {}", e);
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            )
        })?;

    let filtered = PaginatedResponse {
        items: result
            .items
            .into_iter()
            .map(|r| filter_device_row(r, &role))
            .collect(),
        total: result.total,
        limit: result.limit,
        offset: result.offset,
    };

    Ok(Json(filtered))
}

/// GET /api/v1/vlans - 802.1Q VLANs reported by SNMP devices (Q-BRIDGE-MIB) and the VLAN
/// interfaces of this host (`/proc/net/vlan/config`), grouped by VLAN id (Viewer)
pub async fn vlans_handler(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let devices = crate::snmp_store::list_vlans(&state.storage.pool)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list VLANs: {}", e);
            api_error(StatusCode::SERVICE_UNAVAILABLE, "Internal server error")
        })?;
    let local = crate::discovery::vlans::discover_local_vlans()
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("Failed to read the local VLAN interfaces: {}", e);
            Vec::new()
        });
    let mut by_id: std::collections::BTreeMap<u16, (Vec<Value>, Vec<Value>)> =
        std::collections::BTreeMap::new();
    let mut names: std::collections::BTreeMap<u16, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for vlan in devices {
        if !vlan.name.is_empty() {
            names
                .entry(vlan.vlan_id)
                .or_default()
                .insert(vlan.name.clone());
        }
        by_id.entry(vlan.vlan_id).or_default().0.push(json!({
            "target_id": vlan.target_id,
            "name": vlan.name,
            "egress_if_indexes": vlan.egress_if_indexes,
            "untagged_if_indexes": vlan.untagged_if_indexes,
            "pvid_if_indexes": vlan.pvid_if_indexes,
            "observed_at": vlan.observed_at,
        }));
    }
    for vlan in local {
        by_id.entry(vlan.vlan_id).or_default().1.push(json!({
            "interface": vlan.interface,
            "parent": vlan.parent,
        }));
    }
    let items: Vec<Value> = by_id
        .into_iter()
        .map(|(vlan_id, (devices, local_interfaces))| {
            json!({
                "vlan_id": vlan_id,
                "names": names.remove(&vlan_id).unwrap_or_default(),
                "devices": devices,
                "local_interfaces": local_interfaces,
            })
        })
        .collect();
    Ok(Json(json!({ "total": items.len(), "items": items })))
}

/// Topology nodes of one type with the edges that touch them (subnets, gateways).
async fn topology_items(
    state: &AppState,
    node_type: crate::topology::TopologyNodeType,
) -> Result<
    (
        Vec<crate::topology::TopologyNode>,
        Vec<crate::topology::TopologyEdge>,
    ),
    ApiError,
> {
    let store = crate::topology_store::TopologyStore::new(state.storage.pool.clone());
    let unavailable = |e: anyhow::Error| {
        tracing::error!("Failed to load topology: {}", e);
        api_error(StatusCode::SERVICE_UNAVAILABLE, "Internal server error")
    };
    let mut nodes: Vec<_> = store
        .list_nodes()
        .await
        .map_err(unavailable)?
        .into_iter()
        .filter(|n| n.node_type == node_type)
        .collect();
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let edges = store.list_edges().await.map_err(unavailable)?;
    Ok((nodes, edges))
}

/// GET /api/v1/subnets - subnets of the local interfaces (topology discovery)
pub async fn subnets_handler(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    use crate::topology::{TopologyEdgeType, TopologyNodeType};
    let (nodes, edges) = topology_items(&state, TopologyNodeType::Subnet).await?;
    let items: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let links: Vec<&crate::topology::TopologyEdge> = edges
                .iter()
                .filter(|e| e.target == n.id && e.edge_type == TopologyEdgeType::ConnectedTo)
                .collect();
            json!({
                "id": n.id,
                "cidr": n.properties.get("cidr").cloned().unwrap_or_else(|| json!(n.label)),
                "evidence": n.properties.get("evidence"),
                "confidence": links.iter().map(|e| e.confidence).fold(0.0, f64::max),
                "interfaces": links.iter().map(|e| e.source.clone()).collect::<Vec<_>>(),
                "observed_at": n.observed_at,
            })
        })
        .collect();
    Ok(Json(json!({ "total": items.len(), "items": items })))
}

/// GET /api/v1/gateways - next hops of the routing table, with their last check
pub async fn gateways_handler(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    use crate::topology::{TopologyEdgeType, TopologyNodeType};
    let (nodes, edges) = topology_items(&state, TopologyNodeType::Gateway).await?;
    let mut items = Vec::with_capacity(nodes.len());
    for n in &nodes {
        let serves: Vec<String> = edges
            .iter()
            .filter(|e| e.source == n.id && e.edge_type == TopologyEdgeType::GatewayOf)
            .map(|e| e.target.clone())
            .collect();
        let dependents: Vec<String> = edges
            .iter()
            .filter(|e| e.target == n.id && e.edge_type == TopologyEdgeType::DependsOn)
            .map(|e| e.source.clone())
            .collect();
        let last_check: Option<(bool, Option<i64>, Option<f64>, String)> = sqlx::query_as(
            "SELECT success, latency_ms, packet_loss_pct, observed_at FROM check_results \
             WHERE entity_id = ? ORDER BY observed_at DESC LIMIT 1",
        )
        .bind(&n.id)
        .fetch_optional(&state.storage.pool)
        .await
        .map_err(|e| {
            tracing::error!("Failed to load gateway check: {}", e);
            api_error(StatusCode::SERVICE_UNAVAILABLE, "Internal server error")
        })?;
        items.push(json!({
            "id": n.id,
            "ip": n.properties.get("ip").cloned().unwrap_or_else(|| json!(n.label)),
            "interface": n.properties.get("interface"),
            "default": !serves.is_empty(),
            "state": n.state.to_string(),
            "serves": serves,
            "dependents": dependents,
            "observed_at": n.observed_at,
            "last_check": last_check.map(|(success, latency_ms, loss, at)| json!({
                "success": success,
                "latency_ms": latency_ms,
                "packet_loss_pct": loss,
                "observed_at": at,
            })),
        }));
    }
    Ok(Json(json!({ "total": items.len(), "items": items })))
}

/// Alias for devices_handler - GET /api/v1/hosts
pub async fn hosts_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<InventoryQueryParams>,
    request: Request,
) -> Result<Json<PaginatedResponse<DeviceResponse>>, (StatusCode, Json<ErrorResponse>)> {
    devices_handler(State(state), axum::extract::Query(params), request).await
}

/// Interfaces handler with pagination - reads from DB, returns { items, total, limit, offset }
pub async fn interfaces_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<InventoryQueryParams>,
    request: Request,
) -> Result<Json<PaginatedResponse<InterfaceResponse>>, (StatusCode, Json<ErrorResponse>)> {
    // Validate limit and offset - return 400 for invalid values
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "limit must be between 1 and 500".to_string(),
            }),
        ));
    }
    let offset = params.offset.unwrap_or(0);
    if offset < 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "offset must be non-negative".to_string(),
            }),
        ));
    }

    // Validate present filter
    let present = match params.present.as_deref() {
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(v) => {
            // Truncate value in error message to 32 chars to avoid log injection
            let display_value = if v.len() > 32 {
                format!("{}...", &v[..29])
            } else {
                v.to_string()
            };
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("Invalid present filter value: {}", display_value),
                }),
            ));
        }
        None => None,
    };

    // Get user role from request extensions (set by auth middleware)
    let role = request
        .extensions()
        .get::<AuthUser>()
        .map(|u| u.role) // Role implements Copy
        .unwrap_or(Role::Viewer);

    // Get absence threshold from config (discovery interval * absence_multiplier)
    let absence_threshold =
        state.config.discovery.interval * state.config.discovery.absence_multiplier;

    let filter = InterfacesFilter {
        device_id: params.id, // reuse id param for device_id filter
        name: params.name,
        present,
        limit,
        offset,
        order_by: params.order_by,
        order_dir: params.order_dir,
    };

    let result = get_interfaces(&state.storage.pool, filter, absence_threshold as i64)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get interfaces: {}", e);
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            )
        })?;

    let filtered = PaginatedResponse {
        items: result
            .items
            .into_iter()
            .map(|r| filter_interface_row(r, &role, absence_threshold as i64))
            .collect(),
        total: result.total,
        limit: result.limit,
        offset: result.offset,
    };

    Ok(Json(filtered))
}

/// Routes handler with pagination - reads from DB, returns { items, total, limit, offset }
pub async fn routes_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<InventoryQueryParams>,
    _request: Request,
) -> Result<Json<PaginatedResponse<RouteRow>>, (StatusCode, Json<ErrorResponse>)> {
    // Validate limit and offset - return 400 for invalid values
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "limit must be between 1 and 500".to_string(),
            }),
        ));
    }
    let offset = params.offset.unwrap_or(0);
    if offset < 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "offset must be non-negative".to_string(),
            }),
        ));
    }

    // Validate present filter
    let present = match params.present.as_deref() {
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(v) => {
            // Truncate value in error message to 32 chars to avoid log injection
            let display_value = if v.len() > 32 {
                format!("{}...", &v[..29])
            } else {
                v.to_string()
            };
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("Invalid present filter value: {}", display_value),
                }),
            ));
        }
        None => None,
    };

    // Get absence threshold from config (discovery interval * absence_multiplier)
    let absence_threshold =
        state.config.discovery.interval * state.config.discovery.absence_multiplier;

    let filter = RoutesFilter {
        destination: params.destination,
        interface: params.interface,
        gateway: params.gateway,
        present,
        limit,
        offset,
        order_by: params.order_by,
        order_dir: params.order_dir,
    };

    let result = get_routes(&state.storage.pool, filter, absence_threshold as i64)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get routes: {}", e);
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            )
        })?;

    let filtered = PaginatedResponse {
        items: result
            .items
            .into_iter()
            .map(|mut r| {
                // Compute present based on last_seen and absence threshold
                let threshold = Utc::now() - chrono::Duration::seconds(absence_threshold as i64);
                r.present = r
                    .last_seen
                    .parse::<DateTime<Utc>>()
                    .map(|last_seen| last_seen > threshold)
                    .unwrap_or(false);
                r
            })
            .collect(),
        total: result.total,
        limit: result.limit,
        offset: result.offset,
    };

    Ok(Json(filtered))
}

#[derive(Deserialize)]
pub struct PingRequest {
    target: String,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    /// 2-20 sends a burst and adds a `quality` object (packet loss, jitter) to the response
    #[serde(default)]
    count: Option<u32>,
}

fn default_timeout_ms() -> u64 {
    2000
}

pub async fn ping_handler(
    State(state): State<AppState>,
    Json(req): Json<PingRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.count.is_some_and(|c| !(2..=20).contains(&c)) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "count must be between 2 and 20",
        ));
    }
    let policy = state.ssrf_state.policy();
    let res = crate::monitoring::icmp::ping_with_ssrf(policy, &req.target, req.timeout_ms)
        .await
        .unwrap_or_else(|e| validation_error_result(&req.target, "icmp", req.timeout_ms, e));
    // Update metrics
    let proto = res.protocol.as_str();
    HEALTH_CHECK_TOTAL.with_label_values(&[proto]).inc();
    if !res.success {
        HEALTH_CHECK_FAILURES_TOTAL
            .with_label_values(&[proto])
            .inc();
    }
    if let Some(latency) = res.latency_ms {
        let latency_seconds = latency as f64 / 1000.0;
        HEALTH_CHECK_LATENCY_SECONDS
            .with_label_values(&[proto])
            .observe(latency_seconds);
    }
    let mut body = json!(res);
    if let (Some(count), true) = (req.count, res.evidence != "ssrf_validation") {
        match crate::monitoring::icmp::ping_quality(
            Some(policy),
            &req.target,
            count,
            req.timeout_ms,
        )
        .await
        {
            Ok(q) => body["quality"] = json!(q),
            Err(e) => body["quality_error"] = json!(e.to_string()),
        }
    }
    Ok(Json(body))
}

#[derive(Deserialize)]
pub struct TcpRequest {
    host: String,
    port: u16,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

pub async fn tcp_handler(
    State(state): State<AppState>,
    Json(req): Json<TcpRequest>,
) -> Json<HealthCheckResult> {
    let policy = state.ssrf_state.policy();
    let res =
        crate::monitoring::tcp::check_tcp_with_ssrf(policy, &req.host, req.port, req.timeout_ms)
            .await
            .unwrap_or_else(|e| {
                validation_error_result(
                    &format!("{}:{}", req.host, req.port),
                    "tcp",
                    req.timeout_ms,
                    e,
                )
            });
    // Update metrics
    let proto = res.protocol.as_str();
    HEALTH_CHECK_TOTAL.with_label_values(&[proto]).inc();
    if !res.success {
        HEALTH_CHECK_FAILURES_TOTAL
            .with_label_values(&[proto])
            .inc();
    }
    if let Some(latency) = res.latency_ms {
        let latency_seconds = latency as f64 / 1000.0;
        HEALTH_CHECK_LATENCY_SECONDS
            .with_label_values(&[proto])
            .observe(latency_seconds);
    }
    Json(res)
}

/// Body of `POST /api/v1/incidents/{id}/hypothesis/confirm`. An `actor` field sent
/// by older clients is ignored: the actor is the authenticated user.
#[derive(Deserialize)]
pub struct ConfirmHypothesisRequest {
    hypothesis_id: String,
    confirmed: bool,
}

/// Longest incident or hypothesis id accepted in a path or body.
const MAX_ID_LEN: usize = 128;

fn valid_id(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= MAX_ID_LEN
}

pub async fn hypotheses_handler(State(state): State<AppState>) -> Json<Value> {
    let incident_store = IncidentStore::new(state.storage.pool.clone());
    let _incidents = incident_store.list_open().await.unwrap_or_default();
    let topology_store = crate::topology_store::TopologyStore::new(state.storage.pool.clone());
    let analyzer = RootCauseAnalyzer::new(Arc::new(topology_store), state.storage.clone());
    let hypotheses = analyzer
        .analyze(chrono::Utc::now() - chrono::Duration::hours(24), None)
        .await
        .unwrap_or_default();
    Json(json!({"hypotheses": hypotheses}))
}

pub async fn hypothesis_detail_handler(
    State(state): State<AppState>,
    Path(hypothesis_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    use crate::incidents::IncidentStore;
    if !valid_id(&hypothesis_id) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid hypothesis id"));
    }
    let incident_store = IncidentStore::new(state.storage.pool.clone());
    match incident_store.find_by_hypothesis_id(&hypothesis_id).await {
        Ok(Some(incident)) => {
            let hypothesis = crate::root_cause::Hypothesis {
                id: incident.root_cause_hypothesis_id.unwrap_or_default(),
                entity_id: incident.entity_id,
                entity_type: incident.entity_type,
                entity_label: incident.title,
                confidence: 0.7,
                evidence: vec![],
                dependency_path: vec![],
                time_window_start: incident.created_at,
                time_window_end: incident.updated_at,
                created_at: incident.created_at,
                confirmed: incident.root_cause_confirmed,
                confirmed_by: incident.root_cause_confirmed_by,
                confirmed_at: incident.root_cause_confirmed_at,
                is_root_cause: incident.root_cause_confirmed,
            };
            Ok(Json(json!(hypothesis)))
        }
        Ok(None) => Err(api_error(StatusCode::NOT_FOUND, "hypothesis not found")),
        Err(e) => {
            tracing::error!(error = %e, "hypothesis lookup failed");
            Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage error",
            ))
        }
    }
}

/// POST /api/v1/incidents/{id}/hypothesis/confirm (Operator). Records who confirmed
/// or rejected the root cause: the authenticated user, never a name from the body.
pub async fn confirm_hypothesis_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Path(incident_id): Path<String>,
    Json(req): Json<ConfirmHypothesisRequest>,
) -> Result<Json<Value>, ApiError> {
    use crate::incidents::{IncidentError, IncidentStore};
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    if !valid_id(&incident_id) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid incident id"));
    }
    if !valid_id(&req.hypothesis_id) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "hypothesis_id must be 1-128 characters",
        ));
    }
    let incident_store = IncidentStore::new(state.storage.pool.clone());
    match confirm_root_cause(
        &incident_store,
        &incident_id,
        &req.hypothesis_id,
        req.confirmed,
        actor.clone(),
    )
    .await
    {
        Ok(()) => Ok(Json(json!({
            "status": "ok",
            "message": "hypothesis confirmation recorded",
            "confirmed": req.confirmed,
            "confirmed_by": actor,
        }))),
        Err(IncidentError::NotFound(_)) => {
            Err(api_error(StatusCode::NOT_FOUND, "incident not found"))
        }
        Err(e) => {
            tracing::error!(error = %e, "hypothesis confirmation failed");
            Err(api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage error",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct CapacityReportRequest {
    #[serde(default = "default_markdown")]
    pub format: String,
}

fn default_markdown() -> String {
    "markdown".to_string()
}

/// Capacity planning report handler
pub async fn capacity_report_handler(
    State(state): State<AppState>,
    Json(req): Json<CapacityReportRequest>,
) -> Json<Value> {
    let config = CapacityConfig::default();
    let mut planner = CapacityPlanner::new(state.storage.clone(), config);
    match planner.analyze_capacity().await {
        Ok(report) => match req.format.as_str() {
            "json" => match report.to_json() {
                Ok(json_str) => Json(
                    serde_json::from_str(&json_str)
                        .unwrap_or(json!({"error": "Failed to parse JSON"})),
                ),
                Err(e) => Json(json!({"error": e.to_string()})),
            },
            _ => Json(json!({"report": report.to_markdown()})),
        },
        Err(e) => Json(json!({"error": e.to_string()})),
    }
}

/// POST /api/v1/alerts/webhook - Alertmanager webhook receiver.
///
/// Stores the notification in the in-memory buffer and, when
/// `telegram.forward_alertmanager` is enabled, forwards it to Telegram. A failed
/// forward answers 502 so Alertmanager retries the delivery.
pub async fn alertmanager_webhook_handler(
    State(state): State<AppState>,
    Json(mut payload): Json<AlertmanagerPayload>,
) -> Result<Json<Value>, ApiError> {
    payload.bound();
    tracing::info!(
        status = %payload.status,
        alerts = payload.alerts.len(),
        receiver = %payload.receiver,
        "Received Alertmanager webhook"
    );
    let text = format_telegram_message(&payload);
    let alerts = payload.alerts.len();
    let id = state.received_alerts.push(payload);

    let forwarder = state
        .telegram
        .as_ref()
        .filter(|t| t.forwards_alertmanager());
    let Some(telegram) = forwarder else {
        return Ok(Json(
            json!({"status": "ok", "id": id, "alerts": alerts, "forwarded": false}),
        ));
    };
    match telegram.send_once(&text, &SendOptions::default()).await {
        Ok(()) => {
            state.received_alerts.set_forwarded(id, true);
            Ok(Json(
                json!({"status": "ok", "id": id, "alerts": alerts, "forwarded": true}),
            ))
        }
        Err(e) => {
            state.received_alerts.set_forwarded(id, false);
            tracing::error!("Failed to forward Alertmanager notification: {}", e);
            Err(api_error(
                StatusCode::BAD_GATEWAY,
                "failed to forward notification to Telegram",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct ReceivedAlertsParams {
    limit: Option<usize>,
}

/// GET /api/v1/alerts/received - last notifications received on the webhook.
pub async fn received_alerts_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<ReceivedAlertsParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(20);
    if !(1..=crate::alertmanager::DEFAULT_RECEIVED_CAPACITY).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 50",
        ));
    }
    let items = state.received_alerts.recent(limit);
    Ok(Json(json!({
        "items": items,
        "total": state.received_alerts.len(),
        "limit": limit,
        "offset": 0
    })))
}

/// GET /api/v1/telegram/status - whether messages can be sent (no secrets).
/// `GET /api/v1/observability`: browser URLs, shortcuts and live health of
/// Grafana and Prometheus, so the UI can embed them without typing URLs.
pub async fn observability_handler(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let Some(client) = state.observability_client.as_ref() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Observability probes unavailable",
        ));
    };
    let services = crate::observability::services_view(client, &state.config.observability).await;
    Ok(Json(json!({ "services": services })))
}

pub async fn telegram_status_handler(State(state): State<AppState>) -> Json<Value> {
    match state.telegram.as_ref().filter(|t| t.is_enabled()) {
        Some(t) => Json(json!({
            "configured": true,
            "chat": t.masked_chat_id(),
            "parse_mode": t.parse_mode(),
            "forward_alertmanager": t.forwards_alertmanager(),
            "max_chars": TELEGRAM_MAX_CHARS,
        })),
        None => Json(json!({
            "configured": false,
            "forward_alertmanager": false,
            "max_chars": TELEGRAM_MAX_CHARS,
        })),
    }
}

#[derive(Deserialize)]
pub struct TelegramMessageRequest {
    text: String,
    /// "text" (default, escaped) or "html" (Telegram HTML subset).
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    disable_notification: bool,
}

#[derive(Deserialize, Default)]
pub struct TelegramAlertParams {
    #[serde(default)]
    dry_run: bool,
}

fn telegram_for_send(state: &AppState) -> Result<&Arc<TelegramNotifier>, ApiError> {
    state
        .telegram
        .as_ref()
        .filter(|t| t.is_enabled())
        .ok_or_else(|| {
            api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Telegram is not configured (telegram.enabled, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID)",
        )
        })
}

fn telegram_error(e: TelegramSendError) -> ApiError {
    match e {
        TelegramSendError::Rejected(_) => api_error(StatusCode::BAD_REQUEST, &e.to_string()),
        _ => api_error(StatusCode::BAD_GATEWAY, &e.to_string()),
    }
}

/// POST /api/v1/telegram/messages - custom message to the configured chat (Operator).
pub async fn telegram_message_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Json(req): Json<TelegramMessageRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    let raw = req.text.trim();
    if raw.is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "text must not be empty"));
    }
    let chars = raw.chars().count();
    if chars > TELEGRAM_MAX_CHARS {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "text must be at most 4096 characters",
        ));
    }
    let text = match req.format.as_deref().unwrap_or("text") {
        "text" => crate::alertmanager::html_escape(raw),
        "html" => raw.to_string(),
        _ => {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "format must be one of: text, html",
            ))
        }
    };
    let telegram = telegram_for_send(&state)?;
    let opts = SendOptions {
        parse_mode: Some("HTML".to_string()),
        disable_notification: req.disable_notification,
    };
    telegram
        .send_once(&text, &opts)
        .await
        .map_err(telegram_error)?;
    tracing::info!(actor = %actor, chars, "Custom Telegram message sent");
    Ok(Json(json!({"status": "sent", "chars": chars})))
}

/// POST /api/v1/telegram/alertmanager - format an Alertmanager payload and send
/// it to Telegram (Operator). With `?dry_run=true` it only returns the text
/// (any authenticated user, works without Telegram configured).
pub async fn telegram_alertmanager_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<TelegramAlertParams>,
    user: Option<axum::Extension<AuthUser>>,
    Json(mut payload): Json<AlertmanagerPayload>,
) -> Result<Json<Value>, ApiError> {
    payload.bound();
    if payload.alerts.is_empty() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "payload must contain at least one alert",
        ));
    }
    let text = format_telegram_message(&payload);
    if params.dry_run {
        return Ok(Json(json!({"status": "preview", "text": text})));
    }
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    let telegram = telegram_for_send(&state)?;
    let opts = SendOptions {
        parse_mode: Some("HTML".to_string()),
        disable_notification: false,
    };
    telegram
        .send_once(&text, &opts)
        .await
        .map_err(telegram_error)?;
    tracing::info!(actor = %actor, alerts = payload.alerts.len(), "Alertmanager message sent to Telegram");
    Ok(Json(json!({"status": "sent", "text": text})))
}

/// Query parameters for checks and events pagination
#[derive(Deserialize)]
pub struct PaginationParams {
    limit: Option<i64>,
    offset: Option<i64>,
    entity_id: Option<String>,
    entity_type: Option<String>,
    protocol: Option<String>,
    success: Option<bool>,
    since: Option<String>,
    until: Option<String>,
    event_type: Option<String>,
}

/// Checks handler with pagination - returns { items, total, limit, offset }
pub async fn checks_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<PaginationParams>,
) -> Result<Json<PaginatedResponse<CheckResult>>, (StatusCode, Json<ErrorResponse>)> {
    // Validate limit and offset - return 400 for invalid values
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "limit must be between 1 and 500".to_string(),
            }),
        ));
    }
    let offset = params.offset.unwrap_or(0);
    if offset < 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "offset must be non-negative".to_string(),
            }),
        ));
    }

    let since = params.since.and_then(|s| {
        chrono::DateTime::parse_from_rfc3339(&s)
            .ok()
            .map(|dt| dt.with_timezone(&chrono::Utc))
    });
    let until = params.until.and_then(|s| {
        chrono::DateTime::parse_from_rfc3339(&s)
            .ok()
            .map(|dt| dt.with_timezone(&chrono::Utc))
    });

    let filter = CheckResultsFilter {
        entity_id: params.entity_id,
        entity_type: params.entity_type,
        protocol: params.protocol,
        success: params.success,
        since,
        until,
        limit,
        offset,
    };

    match get_check_results(&state.storage.pool, filter).await {
        Ok(result) => Ok(Json(result)),
        Err(e) => {
            tracing::error!("Failed to get checks: {}", e);
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            ))
        }
    }
}

/// Events handler with pagination - returns { items, total, limit, offset }
pub async fn events_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<PaginationParams>,
) -> Result<Json<PaginatedResponse<EventV2>>, (StatusCode, Json<ErrorResponse>)> {
    // Validate limit and offset - return 400 for invalid values
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "limit must be between 1 and 500".to_string(),
            }),
        ));
    }
    let offset = params.offset.unwrap_or(0);
    if offset < 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "offset must be non-negative".to_string(),
            }),
        ));
    }

    let since = params.since.and_then(|s| {
        chrono::DateTime::parse_from_rfc3339(&s)
            .ok()
            .map(|dt| dt.with_timezone(&chrono::Utc))
    });
    let until = params.until.and_then(|s| {
        chrono::DateTime::parse_from_rfc3339(&s)
            .ok()
            .map(|dt| dt.with_timezone(&chrono::Utc))
    });

    let filter = EventsFilter {
        entity_id: params.entity_id,
        entity_type: params.entity_type,
        event_type: params.event_type,
        since,
        until,
        limit,
        offset,
    };

    match get_events(&state.storage.pool, filter).await {
        Ok(result) => Ok(Json(result)),
        Err(e) => {
            tracing::error!("Failed to get events: {}", e);
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Internal server error".to_string(),
                }),
            ))
        }
    }
}

type ApiError = (StatusCode, Json<ErrorResponse>);

fn api_error(status: StatusCode, msg: &str) -> ApiError {
    (
        status,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

/// Resolves the acting user for mutating endpoints: requires at least `required`
/// when auth is enabled; with auth disabled the actor is "anonymous".
async fn authorize(
    state: &AppState,
    user: Option<&AuthUser>,
    required: Role,
) -> Result<String, ApiError> {
    match user {
        Some(u) if u.can_access(required) => Ok(u.username.clone()),
        Some(_) => Err(api_error(StatusCode::FORBIDDEN, "Forbidden")),
        None if state.auth_state.is_enabled().await => {
            Err(api_error(StatusCode::UNAUTHORIZED, "Unauthorized"))
        }
        None => Ok("anonymous".to_string()),
    }
}

#[derive(Deserialize)]
pub struct IncidentListParams {
    limit: Option<u32>,
    offset: Option<u32>,
    state: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct IncidentActionRequest {
    reason: Option<String>,
}

pub async fn incidents_list_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<IncidentListParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 500",
        ));
    }
    let offset = params.offset.unwrap_or(0);
    let state_filter = match params.state.as_deref() {
        None => None,
        Some(s) => Some(s.parse::<crate::incidents::IncidentState>().map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "state must be one of: open, acknowledged, resolved, closed",
            )
        })?),
    };
    let store = IncidentStore::new(state.storage.pool.clone());
    match store
        .list_filtered(state_filter.as_ref(), limit, offset)
        .await
    {
        Ok((items, total)) => Ok(Json(
            json!({"items": items, "total": total, "limit": limit, "offset": offset}),
        )),
        Err(e) => {
            tracing::error!("Failed to list incidents: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

pub async fn incident_detail_handler(
    State(state): State<AppState>,
    Path(incident_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let store = IncidentStore::new(state.storage.pool.clone());
    match store.find_by_id(&incident_id).await {
        Ok(Some(incident)) => Ok(Json(json!(incident))),
        Ok(None) => Err(api_error(StatusCode::NOT_FOUND, "incident not found")),
        Err(e) => {
            tracing::error!("Failed to load incident: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

async fn incident_transition(
    state: AppState,
    incident_id: String,
    user: Option<AuthUser>,
    body: Option<IncidentActionRequest>,
    to: crate::incidents::IncidentState,
) -> Result<Json<Value>, ApiError> {
    use crate::incidents::IncidentError;
    let actor = authorize(&state, user.as_ref(), Role::Operator).await?;
    let reason = body.and_then(|b| b.reason);
    if reason.as_ref().is_some_and(|r| r.len() > 1000) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "reason must be at most 1000 characters",
        ));
    }
    let store = IncidentStore::new(state.storage.pool.clone());
    let mut incident = match store.find_by_id(&incident_id).await {
        Ok(Some(i)) => i,
        Ok(None) => return Err(api_error(StatusCode::NOT_FOUND, "incident not found")),
        Err(e) => {
            tracing::error!("Failed to load incident: {}", e);
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ));
        }
    };
    match incident.transition(to.clone(), Some(actor), reason) {
        Ok(()) => {}
        Err(IncidentError::InvalidTransition { from, to }) => {
            return Err(api_error(
                StatusCode::CONFLICT,
                &format!("invalid state transition: {} -> {}", from, to),
            ));
        }
        Err(e) => {
            tracing::error!("Incident transition failed: {}", e);
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ));
        }
    }
    if let Err(e) = store.update(&incident).await {
        tracing::error!("Failed to persist incident: {}", e);
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Internal server error",
        ));
    }
    // Same notifications as the engine's automatic transitions (queued, never blocks).
    if let Some(nm) = &state.notifications {
        use crate::incidents::IncidentState;
        let notification = crate::incidents::notification_for(&incident);
        let sent = match to {
            IncidentState::Acknowledged => nm.notify_incident_acknowledged(&notification).await,
            IncidentState::Resolved => nm.notify_incident_resolved(&notification).await,
            IncidentState::Closed => nm.notify_incident_closed(&notification).await,
            IncidentState::Open => Ok(()),
        };
        if let Err(e) = sent {
            tracing::error!("Failed to queue incident notification: {}", e);
        }
    }
    Ok(Json(json!(incident)))
}

pub async fn incident_acknowledge_handler(
    State(state): State<AppState>,
    Path(incident_id): Path<String>,
    user: Option<axum::Extension<AuthUser>>,
    body: Option<Json<IncidentActionRequest>>,
) -> Result<Json<Value>, ApiError> {
    incident_transition(
        state,
        incident_id,
        user.map(|e| e.0),
        body.map(|b| b.0),
        crate::incidents::IncidentState::Acknowledged,
    )
    .await
}

pub async fn incident_resolve_handler(
    State(state): State<AppState>,
    Path(incident_id): Path<String>,
    user: Option<axum::Extension<AuthUser>>,
    body: Option<Json<IncidentActionRequest>>,
) -> Result<Json<Value>, ApiError> {
    incident_transition(
        state,
        incident_id,
        user.map(|e| e.0),
        body.map(|b| b.0),
        crate::incidents::IncidentState::Resolved,
    )
    .await
}

pub async fn incident_close_handler(
    State(state): State<AppState>,
    Path(incident_id): Path<String>,
    user: Option<axum::Extension<AuthUser>>,
    body: Option<Json<IncidentActionRequest>>,
) -> Result<Json<Value>, ApiError> {
    incident_transition(
        state,
        incident_id,
        user.map(|e| e.0),
        body.map(|b| b.0),
        crate::incidents::IncidentState::Closed,
    )
    .await
}

/// The nodes of a topology as `user` may see them: without the `mac` property for
/// viewers, like the inventory.
fn visible_nodes(
    user: Option<axum::Extension<AuthUser>>,
    mut nodes: Vec<crate::topology::TopologyNode>,
) -> Vec<crate::topology::TopologyNode> {
    let role = user.map_or(Role::Viewer, |u| u.role);
    if !matches!(role, Role::Administrator | Role::Operator) {
        for node in &mut nodes {
            node.properties.remove("mac");
        }
    }
    nodes
}

/// GET /api/v1/topology - persisted topology graph as { nodes, edges }
pub async fn topology_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
) -> Result<Json<Value>, ApiError> {
    let store = crate::topology_store::TopologyStore::new(state.storage.pool.clone());
    let nodes = store.list_nodes().await;
    let edges = store.list_edges().await;
    match (nodes, edges) {
        (Ok(nodes), Ok(edges)) => Ok(Json(json!({
            "nodes": visible_nodes(user, nodes),
            "edges": edges,
        }))),
        (Err(e), _) | (_, Err(e)) => {
            tracing::error!("Failed to load topology: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct SilenceCreateRequest {
    entity_id: Option<String>,
    entity_type: Option<String>,
    subnet: Option<String>,
    tag: Option<String>,
    reason: String,
    starts_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    duration_minutes: Option<i64>,
    recurrence: Option<crate::silences::Recurrence>,
}

#[derive(Deserialize)]
pub struct SilenceListParams {
    limit: Option<u32>,
    offset: Option<u32>,
    active: Option<bool>,
}

fn silence_error(e: crate::silences::SilenceError) -> ApiError {
    use crate::silences::SilenceError;
    match e {
        SilenceError::Invalid(msg) => api_error(StatusCode::BAD_REQUEST, &msg),
        SilenceError::NotFound(_) => api_error(StatusCode::NOT_FOUND, "silence not found"),
        SilenceError::AlreadyCancelled(_) => {
            api_error(StatusCode::CONFLICT, "silence already cancelled")
        }
        other => {
            tracing::error!("Silence store error: {}", other);
            api_error(StatusCode::SERVICE_UNAVAILABLE, "Internal server error")
        }
    }
}

/// POST /api/v1/silences - schedule a maintenance silence (Operator)
pub async fn silence_create_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Json(req): Json<SilenceCreateRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    let starts_at = req.starts_at;
    let expires_at = match (req.expires_at, req.duration_minutes) {
        (Some(at), None) => at,
        (None, _) if req.recurrence.is_some() => {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "a recurring silence needs expires_at (end of its validity)",
            ))
        }
        (_, Some(_)) if req.recurrence.is_some() => {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "a recurring silence uses expires_at, not duration_minutes",
            ))
        }
        (None, Some(minutes)) if minutes > 0 => {
            starts_at.unwrap_or_else(Utc::now)
                + chrono::Duration::try_minutes(minutes).ok_or_else(|| {
                    api_error(StatusCode::BAD_REQUEST, "duration_minutes is too large")
                })?
        }
        _ => {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "provide exactly one of expires_at or a positive duration_minutes",
            ))
        }
    };
    let store = crate::silences::SilenceStore::new(state.storage.pool.clone());
    let silence = store
        .create(crate::silences::NewSilence {
            entity_id: req.entity_id,
            entity_type: req.entity_type,
            subnet: req.subnet,
            tag: req.tag,
            reason: req.reason,
            created_by: actor,
            starts_at,
            expires_at,
            recurrence: req.recurrence,
        })
        .await
        .map_err(silence_error)?;
    Ok((StatusCode::CREATED, Json(json!(silence))))
}

/// GET /api/v1/silences - history of silences (Viewer); `active=true` keeps current ones
pub async fn silence_list_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<SilenceListParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 500",
        ));
    }
    let offset = params.offset.unwrap_or(0);
    let store = crate::silences::SilenceStore::new(state.storage.pool.clone());
    let (items, total) = store
        .list(params.active.unwrap_or(false), Utc::now(), limit, offset)
        .await
        .map_err(silence_error)?;
    Ok(Json(
        json!({"items": items, "total": total, "limit": limit, "offset": offset}),
    ))
}

/// DELETE /api/v1/silences/:id - cancel a silence early; the record is kept for audit (Operator)
pub async fn silence_cancel_handler(
    State(state): State<AppState>,
    Path(silence_id): Path<String>,
    user: Option<axum::Extension<AuthUser>>,
) -> Result<Json<Value>, ApiError> {
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    let store = crate::silences::SilenceStore::new(state.storage.pool.clone());
    let silence = store
        .cancel(&silence_id, &actor)
        .await
        .map_err(silence_error)?;
    Ok(Json(json!(silence)))
}

#[derive(Deserialize)]
pub struct SloParams {
    entity_id: String,
    /// Target as a percentage, e.g. 99.9
    target: f64,
    window: Option<String>,
    protocol: Option<String>,
    exclude_maintenance: Option<bool>,
}

fn parse_window(w: &str) -> Option<chrono::Duration> {
    match w {
        "1h" => Some(chrono::Duration::hours(1)),
        "6h" => Some(chrono::Duration::hours(6)),
        "24h" => Some(chrono::Duration::hours(24)),
        "7d" => Some(chrono::Duration::days(7)),
        "30d" => Some(chrono::Duration::days(30)),
        _ => None,
    }
}

fn slo_error(e: crate::slo::SloError) -> ApiError {
    match e {
        crate::slo::SloError::Invalid(msg) => api_error(StatusCode::BAD_REQUEST, &msg),
        other => {
            tracing::error!("SLO computation failed: {}", other);
            api_error(StatusCode::SERVICE_UNAVAILABLE, "Internal server error")
        }
    }
}

/// GET /api/v1/slo - availability, error budget and burn rate for one entity (Viewer)
pub async fn slo_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<SloParams>,
) -> Result<Json<Value>, ApiError> {
    use crate::slo::{classify_burn, compute_slo, SloQuery};
    if params.entity_id.trim().is_empty() || params.entity_id.len() > 200 {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid entity_id"));
    }
    let window_name = params.window.as_deref().unwrap_or("24h");
    let window = parse_window(window_name).ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            "window must be one of: 1h, 6h, 24h, 7d, 30d",
        )
    })?;
    let target = params.target / 100.0;
    let exclude = params.exclude_maintenance.unwrap_or(true);
    let now = Utc::now();
    let pool = &state.storage.pool;
    let labels = crate::silences::EntityLabels::from_config(&state.config);
    let run = |window: chrono::Duration| {
        compute_slo(
            pool,
            SloQuery {
                entity_id: &params.entity_id,
                protocol: params.protocol.as_deref(),
                target,
                window,
                now,
                exclude_maintenance: exclude,
                labels: Some(&labels),
            },
        )
    };
    let report = run(window).await.map_err(slo_error)?;
    let short = run(chrono::Duration::hours(1)).await.map_err(slo_error)?;
    let long = run(chrono::Duration::hours(6)).await.map_err(slo_error)?;
    let rate = |r: &crate::slo::SloReport| r.error_budget.map(|b| b.consumed_ratio);
    let status = match (rate(&short), rate(&long)) {
        (Some(s), Some(l)) => Some(classify_burn(s, l)),
        _ => None,
    };
    Ok(Json(json!({
        "window": window_name,
        "report": report,
        "burn": {
            "rate_1h": rate(&short),
            "rate_6h": rate(&long),
            "status": status,
        },
    })))
}

#[derive(Deserialize)]
pub struct SnmpInterfaceParams {
    target_id: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Deserialize)]
pub struct SnmpDeviceParams {
    site: Option<String>,
    tag: Option<String>,
}

/// GET /api/v1/snmp/devices - latest SNMP poll per configured target (Viewer)
pub async fn snmp_devices_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<SnmpDeviceParams>,
) -> Result<Json<Value>, ApiError> {
    match crate::snmp_store::list_devices(
        &state.storage.pool,
        params.site.as_deref(),
        params.tag.as_deref(),
    )
    .await
    {
        Ok(items) => Ok(Json(json!({"items": items}))),
        Err(e) => {
            tracing::error!("Failed to list SNMP devices: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

/// GET /api/v1/snmp/interfaces - interface state, counters and bit rates (Viewer)
pub async fn snmp_interfaces_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<SnmpInterfaceParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 500",
        ));
    }
    let offset = params.offset.unwrap_or(0);
    if offset < 0 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "offset must be non-negative",
        ));
    }
    if params.target_id.as_ref().is_some_and(|t| t.len() > 64) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid target_id"));
    }
    match crate::snmp_store::list_interfaces(
        &state.storage.pool,
        params.target_id.as_deref(),
        limit,
        offset,
    )
    .await
    {
        Ok((items, total)) => Ok(Json(
            json!({"items": items, "total": total, "limit": limit, "offset": offset}),
        )),
        Err(e) => {
            tracing::error!("Failed to list SNMP interfaces: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct SnmpTrapParams {
    target_id: Option<String>,
    source: Option<String>,
    trap_oid: Option<String>,
    since: Option<DateTime<Utc>>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// GET /api/v1/snmp/traps - SNMP traps and informs received, newest first (Viewer)
pub async fn snmp_traps_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<SnmpTrapParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(50);
    if !(1..=500).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 500",
        ));
    }
    let offset = params.offset.unwrap_or(0);
    if offset < 0 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "offset must be non-negative",
        ));
    }
    if params.target_id.as_ref().is_some_and(|t| t.len() > 64) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid target_id"));
    }
    let source = match params.source.as_deref() {
        Some(s) => Some(
            s.parse::<std::net::IpAddr>()
                .map_err(|_| api_error(StatusCode::BAD_REQUEST, "source must be an IP address"))?
                .to_string(),
        ),
        None => None,
    };
    let oid_ok = |o: &str| {
        !o.is_empty() && o.len() <= 256 && o.chars().all(|c| c.is_ascii_digit() || c == '.')
    };
    if params.trap_oid.as_deref().is_some_and(|o| !oid_ok(o)) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "trap_oid must be a dotted OID",
        ));
    }
    let filter = crate::snmp_traps::TrapFilter {
        target_id: params.target_id,
        source,
        trap_oid: params.trap_oid,
        since: params.since,
    };
    match crate::snmp_traps::list(&state.storage.pool, &filter, limit, offset).await {
        Ok((items, total)) => Ok(Json(
            json!({"items": items, "total": total, "limit": limit, "offset": offset}),
        )),
        Err(e) => {
            tracing::error!("Failed to list SNMP notifications: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct SnmpHistoryParams {
    target_id: String,
    if_index: i64,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: Option<i64>,
}

/// GET /api/v1/snmp/interfaces/history - traffic points of one interface, newest first (Viewer)
pub async fn snmp_history_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<SnmpHistoryParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(200);
    if !(1..=1000).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 1000",
        ));
    }
    if params.target_id.is_empty() || params.target_id.len() > 64 {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid target_id"));
    }
    match crate::snmp_store::list_history(
        &state.storage.pool,
        &params.target_id,
        params.if_index,
        params.since,
        params.until,
        limit,
    )
    .await
    {
        Ok((items, total)) => Ok(Json(
            json!({"items": items, "total": total, "limit": limit}),
        )),
        Err(e) => {
            tracing::error!("Failed to list SNMP history: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct TrafficTopParams {
    window: Option<String>,
    by: Option<String>,
    direction: Option<String>,
    target_id: Option<String>,
    limit: Option<usize>,
}

/// GET /api/v1/traffic/top - interface ranking from SNMP history (Viewer)
pub async fn traffic_top_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<TrafficTopParams>,
) -> Result<Json<Value>, ApiError> {
    let window_name = params.window.as_deref().unwrap_or("1h");
    let window = match window_name {
        "1h" | "6h" | "24h" | "7d" => parse_window(window_name),
        _ => None,
    }
    .ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            "window must be one of: 1h, 6h, 24h, 7d",
        )
    })?;
    let by = params
        .by
        .as_deref()
        .unwrap_or("avg_bps")
        .parse::<crate::traffic::SortBy>()
        .map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "by must be one of: avg_bps, peak_bps, p95_bps, volume",
            )
        })?;
    let direction = params
        .direction
        .as_deref()
        .unwrap_or("total")
        .parse::<crate::traffic::Direction>()
        .map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "direction must be one of: in, out, total",
            )
        })?;
    let limit = params.limit.unwrap_or(10);
    if !(1..=100).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 100",
        ));
    }
    if params.target_id.as_ref().is_some_and(|t| t.len() > 64) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid target_id"));
    }
    match crate::traffic::top_interfaces(
        &state.storage.pool,
        Utc::now(),
        window,
        params.target_id.as_deref(),
        by,
        direction,
        limit,
    )
    .await
    {
        Ok((items, truncated)) => Ok(Json(json!({
            "window": window_name,
            "by": params.by.as_deref().unwrap_or("avg_bps"),
            "direction": params.direction.as_deref().unwrap_or("total"),
            "truncated": truncated,
            "items": items,
        }))),
        Err(e) => {
            tracing::error!("Traffic ranking failed: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct CapacityInterfaceParams {
    window: Option<String>,
    threshold: Option<f64>,
    target_id: Option<String>,
}

/// GET /api/v1/capacity/interfaces - utilization trend and time to threshold per interface (Viewer)
pub async fn capacity_interfaces_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<CapacityInterfaceParams>,
) -> Result<Json<Value>, ApiError> {
    let window_name = params.window.as_deref().unwrap_or("7d");
    let window = match window_name {
        "24h" | "7d" | "30d" => parse_window(window_name),
        _ => None,
    }
    .ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            "window must be one of: 24h, 7d, 30d",
        )
    })?;
    let threshold = params.threshold.unwrap_or(80.0);
    if !(1.0..=100.0).contains(&threshold) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "threshold must be between 1 and 100 (percent)",
        ));
    }
    if params.target_id.as_ref().is_some_and(|t| t.len() > 64) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid target_id"));
    }
    match crate::capacity_interfaces::interface_capacity(
        &state.storage.pool,
        Utc::now(),
        window,
        threshold,
        params.target_id.as_deref(),
    )
    .await
    {
        Ok(items) => Ok(Json(json!({
            "window": window_name,
            "threshold_pct": threshold,
            "model": "linear least squares on hourly average utilization (busier direction); 95% interval from the slope's standard error (normal approximation)",
            "items": items,
        }))),
        Err(e) => {
            tracing::error!("Interface capacity failed: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct CapacityDeviceParams {
    window: Option<String>,
    cpu_threshold: Option<f64>,
    memory_threshold: Option<f64>,
    target_id: Option<String>,
}

/// GET /api/v1/capacity/devices - CPU and memory trend and time to threshold per SNMP device
/// (Viewer)
pub async fn capacity_devices_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<CapacityDeviceParams>,
) -> Result<Json<Value>, ApiError> {
    let window_name = params.window.as_deref().unwrap_or("7d");
    let window = match window_name {
        "24h" | "7d" | "30d" => parse_window(window_name),
        _ => None,
    }
    .ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            "window must be one of: 24h, 7d, 30d",
        )
    })?;
    let defaults = crate::capacity_devices::Thresholds::default();
    let thresholds = crate::capacity_devices::Thresholds {
        cpu_pct: params.cpu_threshold.unwrap_or(defaults.cpu_pct),
        memory_pct: params.memory_threshold.unwrap_or(defaults.memory_pct),
    };
    if ![thresholds.cpu_pct, thresholds.memory_pct]
        .iter()
        .all(|t| (1.0..=100.0).contains(t))
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "cpu_threshold and memory_threshold must be between 1 and 100 (percent)",
        ));
    }
    if params.target_id.as_ref().is_some_and(|t| t.len() > 64) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid target_id"));
    }
    match crate::capacity_devices::device_capacity(
        &state.storage.pool,
        Utc::now(),
        window,
        thresholds,
        params.target_id.as_deref(),
    )
    .await
    {
        Ok(items) => Ok(Json(json!({
            "window": window_name,
            "cpu_threshold_pct": thresholds.cpu_pct,
            "memory_threshold_pct": thresholds.memory_pct,
            "model": "linear least squares on hourly averages of CPU load and memory used (percent of total); 95% interval from the slope's standard error (normal approximation)",
            "items": items,
        }))),
        Err(e) => {
            tracing::error!("Device capacity failed: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct SnmpDeviceHistoryParams {
    target_id: String,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: Option<i64>,
}

/// GET /api/v1/snmp/devices/history - CPU and memory points of one device, newest first (Viewer)
pub async fn snmp_device_history_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<SnmpDeviceHistoryParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(200);
    if !(1..=1000).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 1000",
        ));
    }
    if params.target_id.is_empty() || params.target_id.len() > 64 {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid target_id"));
    }
    match crate::snmp_store::list_device_history(
        &state.storage.pool,
        &params.target_id,
        params.since,
        params.until,
        limit,
    )
    .await
    {
        Ok((items, total)) => Ok(Json(
            json!({"items": items, "total": total, "limit": limit}),
        )),
        Err(e) => {
            tracing::error!("Failed to list SNMP device history: {}", e);
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Internal server error",
            ))
        }
    }
}

// ---- Flow records (Objective 6) --------------------------------------------

#[derive(Deserialize)]
pub struct FlowTopParams {
    window: Option<String>,
    group: Option<String>,
    by: Option<String>,
    exporter: Option<String>,
    address: Option<String>,
    protocol: Option<String>,
    port: Option<u16>,
    limit: Option<i64>,
}

/// An optional IP address parameter.
fn ip_param(name: &str, value: Option<&str>) -> Result<Option<std::net::IpAddr>, ApiError> {
    value
        .map(|v| {
            v.parse().map_err(|_| {
                api_error(
                    StatusCode::BAD_REQUEST,
                    &format!("{name} must be an IP address"),
                )
            })
        })
        .transpose()
}

/// GET /api/v1/flows/top - who and what the traffic belongs to (Operator: who talks to
/// whom is personal data)
pub async fn flows_top_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    axum::extract::Query(params): axum::extract::Query<FlowTopParams>,
) -> Result<Json<Value>, ApiError> {
    use crate::flows::{GroupBy, TrafficFilter, Unit};
    authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    let bad = |message: &str| api_error(StatusCode::BAD_REQUEST, message);
    let window_name = params.window.as_deref().unwrap_or("1h");
    let window = match window_name {
        "15m" => Some(chrono::Duration::minutes(15)),
        "1h" | "6h" | "24h" | "7d" => parse_window(window_name),
        _ => None,
    }
    .ok_or_else(|| bad("window must be one of: 15m, 1h, 6h, 24h, 7d"))?;
    let group_name = params.group.as_deref().unwrap_or("src");
    let group = GroupBy::parse(group_name)
        .ok_or_else(|| bad(&format!("group must be one of: {}", GroupBy::NAMES)))?;
    let by = params.by.as_deref().unwrap_or("bytes");
    let unit = Unit::parse(by).ok_or_else(|| bad("by must be one of: bytes, packets, flows"))?;
    let protocol = params
        .protocol
        .as_deref()
        .map(|p| {
            crate::flows::parse_protocol(p)
                .ok_or_else(|| bad("protocol must be a name (tcp, udp, icmp...) or a number"))
        })
        .transpose()?;
    let limit = params.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(bad("limit must be between 1 and 100"));
    }
    let filter = TrafficFilter {
        exporter: ip_param("exporter", params.exporter.as_deref())?,
        address: ip_param("address", params.address.as_deref())?,
        protocol,
        port: params.port,
    };
    let top = crate::flows::top(
        &state.storage.pool,
        Utc::now(),
        window,
        group,
        unit,
        &filter,
        &crate::flows::snmp_names(&state.config.snmp),
        limit,
    )
    .await
    .map_err(|e| storage_failure("Failed to rank the traffic", e))?;
    Ok(Json(json!({
        "enabled": state.config.flows.enabled,
        "window": window_name,
        "group": group_name,
        "by": by,
        "total": top.total,
        "other": top.other,
        "items": top.items,
    })))
}

#[derive(Deserialize)]
pub struct FlowFindingParams {
    rule_id: Option<String>,
    source: Option<String>,
    active: Option<bool>,
    since: Option<DateTime<Utc>>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// GET /api/v1/flows/findings - what the traffic rules found (Operator)
pub async fn flow_findings_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    axum::extract::Query(params): axum::extract::Query<FlowFindingParams>,
) -> Result<Json<Value>, ApiError> {
    authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    let limit = params.limit.unwrap_or(50);
    let offset = params.offset.unwrap_or(0);
    if !(1..=500).contains(&limit) || offset < 0 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 500 and offset must not be negative",
        ));
    }
    let filter = crate::flows::FindingFilter {
        rule_id: params.rule_id,
        // Stored in canonical form (IPv6 has several spellings)
        source: ip_param("source", params.source.as_deref())?.map(|ip| ip.to_string()),
        active: params.active,
        since: params.since,
    };
    let (items, total) = crate::flows::list_findings(&state.storage.pool, &filter, limit, offset)
        .await
        .map_err(|e| storage_failure("Failed to list the traffic findings", e))?;
    Ok(Json(json!({
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

/// GET /api/v1/flows/rules - the detectors with their data source, threshold and tuning
/// (Operator)
pub async fn flow_rules_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
) -> Result<Json<Value>, ApiError> {
    authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    let items = crate::flows::describe_rules(&state.config.flows);
    Ok(Json(json!({
        "enabled": state.config.flows.enabled,
        "total": items.len(),
        "items": items,
    })))
}

// ---- Packet captures (Objective 6) ----------------------------------------

/// Body of `POST /api/v1/captures`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureBody {
    interface: String,
    duration_seconds: u64,
    /// `capture.max_bytes` unless a smaller one is given
    max_bytes: Option<u64>,
    host: Option<std::net::IpAddr>,
    port: Option<u16>,
    protocol: Option<crate::capture::Protocol>,
    #[serde(default)]
    payload: bool,
    /// Why; it is kept with the capture
    reason: String,
}

#[derive(Deserialize)]
pub struct CaptureListParams {
    limit: Option<i64>,
    offset: Option<i64>,
}

fn capture_refusal(refusal: crate::capture::Refusal) -> ApiError {
    use crate::capture::Refusal;
    let status = match &refusal {
        Refusal::Invalid(_) => StatusCode::BAD_REQUEST,
        Refusal::NotAllowed(_) => StatusCode::FORBIDDEN,
        Refusal::NotFound => StatusCode::NOT_FOUND,
        Refusal::Conflict(_) => StatusCode::CONFLICT,
        Refusal::Failed(e) => return storage_failure("Packet capture failed", format!("{e:#}")),
    };
    api_error(status, &refusal.to_string())
}

fn captures_of(state: &AppState) -> Result<&crate::capture::Captures, ApiError> {
    state.captures.as_ref().ok_or_else(|| {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Packet captures are turned off (capture.enabled)",
        )
    })
}

/// POST /api/v1/captures - starts a packet capture (Administrator). It goes on in the
/// background: 202 with its row
pub async fn capture_start_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Json(body): Json<CaptureBody>,
) -> Result<(StatusCode, Json<crate::capture::CaptureRecord>), ApiError> {
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Administrator).await?;
    let captures = captures_of(&state)?;
    let request = crate::capture::CaptureRequest {
        interface: body.interface,
        filter: crate::capture::Filter {
            host: body.host,
            port: body.port,
            protocol: body.protocol,
        },
        seconds: body.duration_seconds,
        max_bytes: body.max_bytes.unwrap_or(captures.config().max_bytes),
        payload: body.payload,
    };
    let record = captures
        .start(request, &body.reason, &actor)
        .await
        .map_err(capture_refusal)?;
    Ok((StatusCode::ACCEPTED, Json(record)))
}

/// GET /api/v1/captures - what can be captured and the captures, newest first (Administrator)
pub async fn capture_list_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    axum::extract::Query(params): axum::extract::Query<CaptureListParams>,
) -> Result<Json<Value>, ApiError> {
    authorize(&state, user.as_ref().map(|e| &e.0), Role::Administrator).await?;
    let limit = params.limit.unwrap_or(50);
    let offset = params.offset.unwrap_or(0);
    if !(1..=500).contains(&limit) || offset < 0 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 500 and offset must not be negative",
        ));
    }
    let (items, total) = crate::capture::list(&state.storage.pool, limit, offset)
        .await
        .map_err(|e| storage_failure("Failed to list the captures", e))?;
    let config = &state.config.capture;
    Ok(Json(json!({
        "enabled": state.captures.is_some(),
        "interfaces": config.interfaces,
        "max_duration_seconds": config.max_duration_seconds,
        "max_bytes": config.max_bytes,
        "allow_payload": config.allow_payload,
        "retention_hours": config.retention_hours,
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

/// GET /api/v1/captures/:id (Administrator)
pub async fn capture_detail_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Path(id): Path<String>,
) -> Result<Json<crate::capture::CaptureRecord>, ApiError> {
    authorize(&state, user.as_ref().map(|e| &e.0), Role::Administrator).await?;
    crate::capture::find(&state.storage.pool, &id)
        .await
        .map_err(|e| storage_failure("Failed to read a capture", e))?
        .map(Json)
        .ok_or_else(|| capture_refusal(crate::capture::Refusal::NotFound))
}

/// POST /api/v1/captures/:id/stop - ends a capture before its time (Administrator)
pub async fn capture_stop_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Path(id): Path<String>,
) -> Result<Json<crate::capture::CaptureRecord>, ApiError> {
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Administrator).await?;
    let record = captures_of(&state)?
        .stop(&id)
        .await
        .map_err(capture_refusal)?;
    tracing::info!(user = %actor, capture = %id, "Packet capture stopped");
    Ok(Json(record))
}

/// DELETE /api/v1/captures/:id - deletes the packets; the row stays (Administrator)
pub async fn capture_delete_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Path(id): Path<String>,
) -> Result<Json<crate::capture::CaptureRecord>, ApiError> {
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Administrator).await?;
    let record = captures_of(&state)?
        .delete(&id, &actor)
        .await
        .map_err(capture_refusal)?;
    tracing::info!(user = %actor, capture = %id, "Packet capture deleted");
    Ok(Json(record))
}

/// GET /api/v1/captures/:id/pcap - the file (Administrator)
pub async fn capture_file_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    use tokio::io::AsyncReadExt;
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Administrator).await?;
    let (record, file) = captures_of(&state)?
        .read(&id)
        .await
        .map_err(capture_refusal)?;
    tracing::info!(user = %actor, capture = %id, "Packet capture downloaded");
    let chunks = futures::stream::try_unfold(file, |mut file| async move {
        let mut chunk = vec![0; 64 * 1024];
        let read = file.read(&mut chunk).await?;
        chunk.truncate(read);
        Ok::<_, std::io::Error>((read > 0).then_some((chunk, file)))
    });
    let name = format!("netwatch-{}-{}.pcap", record.interface, record.id);
    Response::builder()
        .header(header::CONTENT_TYPE, "application/vnd.tcpdump.pcap")
        .header(header::CONTENT_LENGTH, record.bytes)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(axum::body::Body::from_stream(chunks))
        .map_err(|e| storage_failure("Failed to send a capture", e))
}

// ---- Multi-site (Objective 9) ---------------------------------------------

/// What agents send is taken only while `collector.enabled`, and only with a token of
/// role `agent` whose username is the agent id in the body.
fn check_agent(
    state: &AppState,
    user: Option<axum::Extension<AuthUser>>,
    agent_id: &str,
) -> Result<(), ApiError> {
    if !state.config.collector.enabled {
        return Err(api_error(
            StatusCode::NOT_FOUND,
            "this instance takes nothing from agents (collector.enabled)",
        ));
    }
    let Some(axum::Extension(user)) = user else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "an agent token is required (auth.enabled)",
        ));
    };
    if user.role != Role::Agent {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "only tokens with role agent can send to the collector",
        ));
    }
    if user.username != agent_id {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "agent_id does not match the token",
        ));
    }
    Ok(())
}

/// The format version and the site of a batch or a topology.
fn check_envelope(schema: u32, site_id: &str) -> Result<(), ApiError> {
    let known = crate::multisite::SCHEMA_VERSION;
    if schema != known {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            &format!("unsupported schema {schema} (this collector reads {known})"),
        ));
    }
    if !crate::multisite::valid_ident(site_id) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "site_id must be 1-64 characters out of A-Z a-z 0-9 . _ -",
        ));
    }
    Ok(())
}

fn storage_failure(what: &str, e: impl std::fmt::Display) -> ApiError {
    tracing::error!("{what}: {e}");
    api_error(StatusCode::SERVICE_UNAVAILABLE, "Internal server error")
}

fn collector_failure(what: &str, e: crate::multisite::CollectorError) -> ApiError {
    match e {
        crate::multisite::CollectorError::NotRegistered(_) => api_error(
            StatusCode::CONFLICT,
            "agent not registered: POST /api/v1/agents/register first",
        ),
        crate::multisite::CollectorError::Database(e) => storage_failure(what, e),
    }
}

/// POST /api/v1/agents/register - an agent announces itself (role agent)
pub async fn agent_register_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Json(info): Json<crate::multisite::AgentInfo>,
) -> Result<Json<crate::multisite::RegisterAnswer>, ApiError> {
    check_agent(&state, user, &info.agent_id)?;
    info.validate()
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))?;
    let now = Utc::now();
    crate::multisite::register(&state.storage.pool, &info, now)
        .await
        .map_err(|e| storage_failure("Failed to register an agent", e))?;
    tracing::info!(
        agent_id = %info.agent_id,
        site_id = %info.site_id,
        version = info.version.as_deref().unwrap_or("?"),
        "Agent registered"
    );
    Ok(Json(crate::multisite::RegisterAnswer {
        agent_id: info.agent_id,
        site_id: info.site_id,
        registered_at: now,
        schema: crate::multisite::SCHEMA_VERSION,
        max_batch: state.config.collector.max_batch,
    }))
}

/// POST /api/v1/agents/heartbeat - an agent is alive (role agent); 404 if unknown
pub async fn agent_heartbeat_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Json(info): Json<crate::multisite::AgentInfo>,
) -> Result<Json<Value>, ApiError> {
    check_agent(&state, user, &info.agent_id)?;
    info.validate()
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))?;
    let known = crate::multisite::heartbeat(&state.storage.pool, &info, Utc::now())
        .await
        .map_err(|e| storage_failure("Failed to record a heartbeat", e))?;
    if !known {
        return Err(api_error(
            StatusCode::NOT_FOUND,
            "agent not registered: POST /api/v1/agents/register first",
        ));
    }
    Ok(Json(json!({"status": "ok"})))
}

/// POST /api/v1/agents/ingest - check results and events of one agent (role agent)
pub async fn agent_ingest_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Json(batch): Json<crate::multisite::Batch>,
) -> Result<Json<crate::multisite::IngestSummary>, ApiError> {
    check_agent(&state, user, &batch.agent_id)?;
    check_envelope(batch.schema, &batch.site_id)?;
    let max = state.config.collector.max_batch;
    if batch.results.len() + batch.events.len() > max {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            &format!("at most {max} results and events per request (collector.max_batch)"),
        ));
    }
    let now = Utc::now();
    let (results, events, mut summary) =
        crate::multisite::parse_batch(batch.results, batch.events, now);
    let (new_results, new_events) = crate::multisite::ingest(
        &state.storage.pool,
        &batch.agent_id,
        &batch.site_id,
        &results,
        &events,
        now,
    )
    .await
    .map_err(|e| collector_failure("Failed to store a batch of an agent", e))?;
    summary.results.accepted = new_results.accepted;
    summary.results.duplicates = new_results.duplicates;
    summary.events.accepted = new_events.accepted;
    summary.events.duplicates = new_events.duplicates;
    summary.count_into(&crate::multisite::COLLECTOR_ITEMS_TOTAL);
    Ok(Json(summary))
}

/// PUT /api/v1/agents/topology - the whole topology of one agent (role agent)
pub async fn agent_topology_put_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    Json(report): Json<crate::multisite::TopologyReport>,
) -> Result<Json<Value>, ApiError> {
    check_agent(&state, user, &report.agent_id)?;
    check_envelope(report.schema, &report.site_id)?;
    report
        .validate()
        .map_err(|e| api_error(StatusCode::BAD_REQUEST, &e))?;
    crate::multisite::store_topology(&state.storage.pool, &report, Utc::now())
        .await
        .map_err(|e| collector_failure("Failed to store the topology of an agent", e))?;
    Ok(Json(json!({
        "nodes": report.nodes.len(),
        "edges": report.edges.len(),
    })))
}

/// GET /api/v1/agents - registered agents and whether they are alive (Viewer)
pub async fn agents_list_handler(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let collector = &state.config.collector;
    let items =
        crate::multisite::list_agents(&state.storage.pool, Utc::now(), collector.stale_after())
            .await
            .map_err(|e| storage_failure("Failed to list agents", e))?;
    Ok(Json(json!({
        "total": items.len(),
        "stale_after_seconds": collector.stale_after_seconds,
        "items": items,
    })))
}

#[derive(Deserialize)]
pub struct AgentTopologyParams {
    agent_id: String,
}

/// GET /api/v1/agents/topology?agent_id= - the last topology of an agent, in the
/// format of /api/v1/topology (Viewer; without MAC addresses for viewers)
pub async fn agent_topology_handler(
    State(state): State<AppState>,
    user: Option<axum::Extension<AuthUser>>,
    axum::extract::Query(params): axum::extract::Query<AgentTopologyParams>,
) -> Result<Json<crate::multisite::AgentTopology>, ApiError> {
    let mut topology = crate::multisite::get_topology(&state.storage.pool, &params.agent_id)
        .await
        .map_err(|e| storage_failure("Failed to load the topology of an agent", e))?
        .ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "no topology from this agent (see GET /api/v1/agents)",
            )
        })?;
    topology.nodes = visible_nodes(user, topology.nodes);
    Ok(Json(topology))
}

#[derive(Deserialize)]
pub struct RemoteParams {
    agent_id: Option<String>,
    site_id: Option<String>,
    target: Option<String>,
    protocol: Option<String>,
    event_type: Option<String>,
    entity_id: Option<String>,
    since: Option<DateTime<Utc>>,
    limit: Option<u32>,
    offset: Option<u32>,
}

fn optional_filter(
    name: &str,
    value: Option<String>,
    max: usize,
) -> Result<Option<String>, ApiError> {
    match value {
        Some(v) if v.is_empty() => Ok(None),
        Some(v) if v.len() > max => Err(api_error(
            StatusCode::BAD_REQUEST,
            &format!("{name} is longer than {max} characters"),
        )),
        other => Ok(other),
    }
}

impl RemoteParams {
    fn filter(self) -> Result<crate::multisite::RemoteFilter, ApiError> {
        let limit = self.limit.unwrap_or(50);
        if !(1..=500).contains(&limit) {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "limit must be between 1 and 500",
            ));
        }
        Ok(crate::multisite::RemoteFilter {
            agent_id: optional_filter("agent_id", self.agent_id, 64)?,
            site_id: optional_filter("site_id", self.site_id, 64)?,
            target: optional_filter("target", self.target, 512)?,
            protocol: optional_filter("protocol", self.protocol, 16)?,
            event_type: optional_filter("event_type", self.event_type, 64)?,
            entity_id: optional_filter("entity_id", self.entity_id, 256)?,
            since: self.since,
            limit,
            offset: self.offset.unwrap_or(0),
        })
    }
}

fn remote_page(
    items: impl Serialize,
    total: i64,
    filter: &crate::multisite::RemoteFilter,
) -> Json<Value> {
    Json(json!({
        "items": items,
        "total": total,
        "limit": filter.limit,
        "offset": filter.offset,
    }))
}

/// GET /api/v1/agents/results - check results of the agents, newest first (Viewer)
pub async fn remote_results_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<RemoteParams>,
) -> Result<Json<Value>, ApiError> {
    let filter = params.filter()?;
    let (items, total) = crate::multisite::list_results(&state.storage.pool, &filter)
        .await
        .map_err(|e| storage_failure("Failed to list remote results", e))?;
    Ok(remote_page(items, total, &filter))
}

/// GET /api/v1/agents/events - events of the agents, newest first (Viewer)
pub async fn remote_events_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<RemoteParams>,
) -> Result<Json<Value>, ApiError> {
    let filter = params.filter()?;
    let (items, total) = crate::multisite::list_events(&state.storage.pool, &filter)
        .await
        .map_err(|e| storage_failure("Failed to list remote events", e))?;
    Ok(remote_page(items, total, &filter))
}

#[derive(Deserialize)]
pub struct SiteCompareParams {
    window: Option<String>,
    target: Option<String>,
    protocol: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

/// GET /api/v1/sites/compare - each target as every site sees it (Viewer)
pub async fn sites_compare_handler(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<SiteCompareParams>,
) -> Result<Json<Value>, ApiError> {
    let window = params.window.unwrap_or_else(|| "1h".to_string());
    let minutes = match window.as_str() {
        "15m" => 15,
        "1h" => 60,
        "6h" => 360,
        "24h" => 1440,
        "7d" => 10080,
        _ => {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "window must be 15m, 1h, 6h, 24h or 7d",
            ))
        }
    };
    let limit = params.limit.unwrap_or(500);
    if !(1..=1000).contains(&limit) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "limit must be between 1 and 1000",
        ));
    }
    let target = optional_filter("target", params.target, 512)?;
    let protocol = optional_filter("protocol", params.protocol, 16)?;
    let since = Utc::now() - chrono::Duration::minutes(minutes);
    let items = crate::multisite::compare(
        &state.storage.pool,
        since,
        target.as_deref(),
        protocol.as_deref(),
    )
    .await
    .map_err(|e| storage_failure("Failed to compare sites", e))?;
    let total = items.len();
    let targets = items
        .iter()
        .map(|v| (&v.target, &v.protocol))
        .collect::<std::collections::HashSet<_>>()
        .len();
    let offset = params.offset.unwrap_or(0);
    let items: Vec<_> = items.into_iter().skip(offset).take(limit).collect();
    Ok(Json(json!({
        "window": window,
        "since": since.to_rfc3339(),
        "targets": targets,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items,
    })))
}

pub fn router(app_state: AppState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/api/v1/devices", get(devices_handler))
        .route("/api/v1/hosts", get(hosts_handler))
        .route("/api/v1/vlans", get(vlans_handler))
        .route("/api/v1/subnets", get(subnets_handler))
        .route("/api/v1/gateways", get(gateways_handler))
        .route("/api/v1/events", get(events_handler))
        .route("/api/v1/checks", get(checks_handler))
        .route("/api/v1/interfaces", get(interfaces_handler))
        .route("/api/v1/routes", get(routes_handler))
        .route("/api/v1/monitor/ping", post(ping_handler))
        .route("/api/v1/monitor/tcp", post(tcp_handler))
        .route("/api/v1/topology", get(topology_handler))
        .route("/api/v1/incidents", get(incidents_list_handler))
        .route(
            "/api/v1/incidents/:incident_id",
            get(incident_detail_handler),
        )
        .route(
            "/api/v1/incidents/:incident_id/acknowledge",
            post(incident_acknowledge_handler),
        )
        .route(
            "/api/v1/incidents/:incident_id/resolve",
            post(incident_resolve_handler),
        )
        .route(
            "/api/v1/incidents/:incident_id/close",
            post(incident_close_handler),
        )
        .route("/api/v1/incidents/hypotheses", get(hypotheses_handler))
        .route(
            "/api/v1/incidents/hypotheses/:hypothesis_id",
            get(hypothesis_detail_handler),
        )
        .route(
            "/api/v1/incidents/:incident_id/hypothesis/confirm",
            post(confirm_hypothesis_handler),
        )
        .route(
            "/api/v1/silences",
            get(silence_list_handler).post(silence_create_handler),
        )
        .route(
            "/api/v1/silences/:silence_id",
            axum::routing::delete(silence_cancel_handler),
        )
        .route("/api/v1/slo", get(slo_handler))
        .route("/api/v1/traffic/top", get(traffic_top_handler))
        .route("/api/v1/flows/top", get(flows_top_handler))
        .route("/api/v1/flows/findings", get(flow_findings_handler))
        .route("/api/v1/flows/rules", get(flow_rules_handler))
        .route(
            "/api/v1/captures",
            get(capture_list_handler).post(capture_start_handler),
        )
        .route(
            "/api/v1/captures/:capture_id",
            get(capture_detail_handler).delete(capture_delete_handler),
        )
        .route(
            "/api/v1/captures/:capture_id/stop",
            post(capture_stop_handler),
        )
        .route(
            "/api/v1/captures/:capture_id/pcap",
            get(capture_file_handler),
        )
        .route(
            "/api/v1/capacity/interfaces",
            get(capacity_interfaces_handler),
        )
        .route("/api/v1/capacity/devices", get(capacity_devices_handler))
        .route("/api/v1/snmp/devices", get(snmp_devices_handler))
        .route("/api/v1/snmp/interfaces", get(snmp_interfaces_handler))
        .route("/api/v1/snmp/interfaces/history", get(snmp_history_handler))
        .route("/api/v1/snmp/traps", get(snmp_traps_handler))
        .route(
            "/api/v1/snmp/devices/history",
            get(snmp_device_history_handler),
        )
        .route("/api/v1/capacity/report", post(capacity_report_handler))
        .route("/api/v1/alerts/webhook", post(alertmanager_webhook_handler))
        .route("/api/v1/alerts/received", get(received_alerts_handler))
        .route("/api/v1/observability", get(observability_handler))
        .route("/api/v1/agents", get(agents_list_handler))
        .route("/api/v1/agents/register", post(agent_register_handler))
        .route("/api/v1/agents/heartbeat", post(agent_heartbeat_handler))
        .route(
            "/api/v1/agents/ingest",
            post(agent_ingest_handler)
                .layer(DefaultBodyLimit::max(crate::multisite::MAX_BODY_BYTES)),
        )
        .route(
            "/api/v1/agents/topology",
            get(agent_topology_handler)
                .put(agent_topology_put_handler)
                .layer(DefaultBodyLimit::max(crate::multisite::MAX_BODY_BYTES)),
        )
        .route("/api/v1/agents/results", get(remote_results_handler))
        .route("/api/v1/agents/events", get(remote_events_handler))
        .route("/api/v1/sites/compare", get(sites_compare_handler))
        .route("/api/v1/telegram/status", get(telegram_status_handler))
        .route("/api/v1/telegram/messages", post(telegram_message_handler))
        .route(
            "/api/v1/telegram/alertmanager",
            post(telegram_alertmanager_handler),
        )
        .layer(axum::middleware::from_fn_with_state(
            app_state.rate_limiter.clone(),
            rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            app_state.auth_state.clone(),
            auth_middleware,
        ))
        .with_state(app_state)
        .merge(
            Router::new()
                .route("/", get(ui_index))
                .route("/ui/app.js", get(ui_script))
                .route("/ui/style.css", get(ui_style)),
        )
}

async fn ui_index() -> impl axum::response::IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; frame-src http: https:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        include_str!("../web/index.html"),
    )
}

async fn ui_script() -> impl axum::response::IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!("../web/app.js"),
    )
}

async fn ui_style() -> impl axum::response::IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        include_str!("../web/style.css"),
    )
}

async fn auth_middleware(
    State(auth_state): State<Arc<AuthState>>,
    mut request: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    if !auth_state.is_enabled().await {
        return Ok(next.run(request).await);
    }
    let path = request.uri().path();
    if auth_state.is_public_path(path).await {
        return Ok(next.run(request).await);
    }
    let header_name = auth_state.token_header().await;
    let token = extract_bearer_token(request.headers(), &header_name).ok_or_else(|| {
        warn!("Missing or invalid Authorization header for path: {}", path);
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Unauthorized".to_string(),
            }),
        )
    })?;
    let user = auth_state.validate_token(&token).await.ok_or_else(|| {
        warn!("Invalid token for path: {}", path);
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Unauthorized".to_string(),
            }),
        )
    })?;
    // Agent tokens (multi-site) reach the ingest endpoints and nothing else
    if user.role == Role::Agent && !crate::multisite::agent_may_call(request.method(), path) {
        warn!("Agent token used outside the ingest endpoints: {}", path);
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Forbidden: agent tokens can only send to /api/v1/agents/*".to_string(),
            }),
        ));
    }
    request.extensions_mut().insert(user);
    Ok(next.run(request).await)
}
