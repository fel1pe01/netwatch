//! REST handlers of the topology: the graph and its exports, its history, and the neighbours of
//! this host and of the SNMP devices. Viewers get no MAC address in any of them, except for the
//! one that the address of an IPv6 gateway may be made from: that address is what its checks and
//! its incidents are called by.

use crate::api::{api_error, page, storage_failure, ApiError, AppState};
use crate::auth::{AuthUser, Role};
use crate::discovery::source::SystemDiscoverySource;
use crate::drift;
use crate::mac;
use crate::neighbor_store::{self, NeighborFilter};
use crate::topology::{TopologyGraph, TopologyNode, TopologyNodeType, TopologySnapshot};
use crate::topology_builder::structural_diff;
use crate::topology_store::TopologyStore;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) type User = Option<Extension<AuthUser>>;

pub(crate) fn sees_macs(user: &User) -> bool {
    mac::visible_to(user.as_ref().map_or(Role::Viewer, |u| u.role))
}

/// The nodes of a topology as `user` may see them. Their ids never have a MAC address.
pub(crate) fn visible_nodes(user: &User, mut nodes: Vec<TopologyNode>) -> Vec<TopologyNode> {
    if sees_macs(user) {
        return nodes;
    }
    for node in &mut nodes {
        node.properties.remove("mac");
        if node.node_type == TopologyNodeType::Gateway {
            continue;
        }
        let shown = |value: &Value| !value.as_str().is_some_and(mac::reveals_mac);
        node.properties.retain(|_, value| shown(value));
        if mac::reveals_mac(&node.label) {
            node.label = node.id.clone();
        }
    }
    nodes
}

fn bad_request(message: &str) -> ApiError {
    api_error(StatusCode::BAD_REQUEST, message)
}

#[derive(Deserialize)]
pub struct TopologyParams {
    format: Option<String>,
}

/// GET /api/v1/topology - persisted topology graph as { nodes, edges }, or as a Mermaid or
/// Graphviz drawing (Viewer)
pub async fn topology_handler(
    State(state): State<AppState>,
    user: User,
    Query(params): Query<TopologyParams>,
) -> Result<Response, ApiError> {
    let failure = |e: anyhow::Error| storage_failure("Failed to load topology", e);
    let draw: Option<fn(&TopologyGraph) -> String> = match params.format.as_deref() {
        None | Some("json") => None,
        Some("mermaid") => Some(TopologyGraph::to_mermaid),
        Some("dot") => Some(TopologyGraph::to_dot),
        Some(_) => return Err(bad_request("format must be one of: json, mermaid, dot")),
    };
    let store = TopologyStore::new(state.storage.pool.clone());
    let (nodes, edges) = store.graph().await.map_err(failure)?;
    let nodes = visible_nodes(&user, nodes);
    let Some(draw) = draw else {
        return Ok(Json(json!({"nodes": nodes, "edges": edges})).into_response());
    };
    // Names and states, without properties
    let graph = TopologyGraph::from_parts(nodes, edges).map_err(failure)?;
    let plain_text = [(header::CONTENT_TYPE, "text/plain; charset=utf-8")];
    Ok((plain_text, draw(&graph)).into_response())
}

/// GET /api/v1/inventory/drift - what differs from the expected inventory now, as JSON or
/// Markdown (Viewer)
pub async fn inventory_drift_handler(
    State(state): State<AppState>,
    user: User,
    Query(params): Query<TopologyParams>,
) -> Result<Response, ApiError> {
    let markdown = match params.format.as_deref() {
        None | Some("json") => false,
        Some("markdown") => true,
        Some(_) => return Err(bad_request("format must be one of: json, markdown")),
    };
    let pool = &state.storage.pool;
    let report = drift::report(pool, &SystemDiscoverySource, &state.config, Utc::now()).await;
    let mut report = report.map_err(|e| storage_failure("Failed to compare the inventory", e))?;
    if !sees_macs(&user) {
        report = report.without_macs();
    }
    if markdown {
        let kind = [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")];
        return Ok((kind, report.to_markdown()).into_response());
    }
    Ok(Json(report).into_response())
}

#[derive(Deserialize)]
pub struct PageParams {
    limit: Option<i64>,
    offset: Option<i64>,
}

/// GET /api/v1/topology/snapshots - the versions of the graph kept, newest first (Viewer)
pub async fn topology_snapshots_handler(
    State(state): State<AppState>,
    Query(params): Query<PageParams>,
) -> Result<Json<Value>, ApiError> {
    let (limit, offset) = page(params.limit, params.offset)?;
    let store = TopologyStore::new(state.storage.pool.clone());
    let (items, total) = store
        .list_snapshots(limit, offset)
        .await
        .map_err(|e| storage_failure("Failed to list the topology snapshots", e))?;
    Ok(Json(
        json!({"items": items, "total": total, "limit": limit, "offset": offset}),
    ))
}

#[derive(Deserialize)]
pub struct TopologyDiffParams {
    from: String,
    to: Option<String>,
}

/// GET /api/v1/topology/diff - what changed from one snapshot to another, or to the current
/// graph (Viewer)
pub async fn topology_diff_handler(
    State(state): State<AppState>,
    user: User,
    Query(params): Query<TopologyDiffParams>,
) -> Result<Json<Value>, ApiError> {
    let failure = |e: anyhow::Error| storage_failure("Failed to compare topologies", e);
    let store = TopologyStore::new(state.storage.pool.clone());
    let snapshot = |id: String| {
        let store = &store;
        async move {
            let found = store.get_snapshot(&id).await.map_err(failure)?;
            found.ok_or_else(|| {
                api_error(
                    StatusCode::NOT_FOUND,
                    "no such snapshot (see GET /api/v1/topology/snapshots)",
                )
            })
        }
    };
    let old = snapshot(params.from).await?;
    let new = match params.to {
        Some(id) => snapshot(id).await?,
        None => {
            let (nodes, edges) = store.graph().await.map_err(failure)?;
            TopologySnapshot {
                id: "current".to_string(),
                timestamp: Utc::now(),
                nodes,
                edges,
            }
        }
    };
    // What a viewer does not see is not compared either: it would show as a change of nothing
    let (old_nodes, new_nodes) = (
        visible_nodes(&user, old.nodes),
        visible_nodes(&user, new.nodes),
    );
    let diff = structural_diff((&old_nodes, &old.edges), (&new_nodes, &new.edges));
    Ok(Json(json!({
        "from": {"id": old.id, "timestamp": old.timestamp},
        "to": {"id": new.id, "timestamp": new.timestamp},
        "diff": diff,
    })))
}

#[derive(Deserialize)]
pub struct NeighborParams {
    interface: Option<String>,
    present: Option<bool>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// GET /api/v1/neighbors - who this host has seen through ARP and IPv6 neighbour discovery,
/// the last ones first (Viewer)
pub async fn neighbors_handler(
    State(state): State<AppState>,
    user: User,
    Query(params): Query<NeighborParams>,
) -> Result<Json<Value>, ApiError> {
    let (limit, offset) = page(params.limit, params.offset)?;
    if params.interface.as_ref().is_some_and(|i| i.len() > 64) {
        return Err(bad_request("invalid interface"));
    }
    let discovery = &state.config.discovery;
    let absent_after = discovery
        .interval
        .saturating_mul(discovery.absence_multiplier);
    let since = Utc::now()
        - chrono::Duration::seconds(i64::try_from(absent_after).unwrap_or(0).min(31_536_000));
    let filter = NeighborFilter {
        interface: params.interface,
        present: params.present.map(|present| (present, since)),
    };
    let (rows, total) = neighbor_store::list(&state.storage.pool, &filter, limit, offset)
        .await
        .map_err(|e| storage_failure("Failed to list the neighbours", e))?;
    let since = since.to_rfc3339();
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut item = json!(row);
            item["present"] = json!(row.last_seen >= since);
            if !sees_macs(&user) {
                (item["mac"], item["previous_mac"]) = (Value::Null, Value::Null);
                if mac::reveals_mac(&row.address) {
                    item["address"] = Value::Null;
                }
            }
            item
        })
        .collect();
    Ok(Json(
        json!({"items": items, "total": total, "limit": limit, "offset": offset}),
    ))
}

#[derive(Deserialize)]
pub struct LldpParams {
    target_id: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// GET /api/v1/snmp/neighbors - what is plugged to the ports of the SNMP devices, as they know
/// through LLDP (Viewer)
pub async fn snmp_neighbors_handler(
    State(state): State<AppState>,
    user: User,
    Query(params): Query<LldpParams>,
) -> Result<Json<Value>, ApiError> {
    let (limit, offset) = page(params.limit, params.offset)?;
    if params.target_id.as_ref().is_some_and(|t| t.len() > 64) {
        return Err(bad_request("invalid target_id"));
    }
    let target_id = params.target_id.as_deref();
    let (mut items, total) =
        crate::snmp_store::list_lldp_neighbors(&state.storage.pool, target_id, limit, offset)
            .await
            .map_err(|e| storage_failure("Failed to list the LLDP neighbours", e))?;
    if !sees_macs(&user) {
        for item in &mut items {
            mac::hide_in([
                &mut item.chassis_id,
                &mut item.port_id,
                &mut item.port_descr,
                &mut item.sys_name,
                &mut item.sys_descr,
            ]);
            if mac::reveals_mac(&item.local_port) {
                item.local_port = format!("port {}", item.local_port_num);
            }
        }
    }
    Ok(Json(
        json!({"items": items, "total": total, "limit": limit, "offset": offset}),
    ))
}
