//! REST handlers of what the incidents mean: their probable causes, their report and the
//! timeline of what happened.

use crate::anomaly::{self, AnomalyFilter, AnomalyKind};
use crate::api::{
    api_error, authorize, optional_filter, page, parse_window, storage_failure, valid_id, ApiError,
    AppState,
};
use crate::auth::Role;
use crate::incident_report::{build_report, ReportOptions};
use crate::incidents::{confirm_root_cause, Incident, IncidentError, IncidentStore};
use crate::root_cause::{analyze, of_incident};
use crate::silences::EntityLabels;
use crate::timeline::{self, Period};
use crate::topology_api::User;
use crate::topology_store::TopologyStore;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

fn bad_request(message: &str) -> ApiError {
    api_error(StatusCode::BAD_REQUEST, message)
}

fn not_found(message: &str) -> ApiError {
    api_error(StatusCode::NOT_FOUND, message)
}

async fn incident(state: &AppState, id: &str) -> Result<Incident, ApiError> {
    if !valid_id(id) {
        return Err(bad_request("invalid incident id"));
    }
    let store = IncidentStore::new(state.storage.pool.clone());
    let found = store.find_by_id(id).await;
    let found = found.map_err(|e| storage_failure("Failed to read an incident", e))?;
    found.ok_or_else(|| not_found("incident not found"))
}

#[derive(Deserialize)]
pub struct HypothesesParams {
    window: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

impl HypothesesParams {
    fn since(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>, ApiError> {
        let window = parse_window(self.window.as_deref().unwrap_or("24h"));
        let window =
            window.ok_or_else(|| bad_request("window must be one of: 1h, 6h, 24h, 7d, 30d"))?;
        Ok(now - window)
    }
}

/// GET /api/v1/incidents/hypotheses - what probably caused the outages of the window, first what
/// still lasts (Viewer)
pub async fn hypotheses_handler(
    State(state): State<AppState>,
    Query(params): Query<HypothesesParams>,
) -> Result<Json<Value>, ApiError> {
    let now = Utc::now();
    let since = params.since(now)?;
    let (limit, offset) = page(params.limit, params.offset)?;
    let analysis = analyze(&state.storage.pool, since, now).await;
    let analysis = analysis.map_err(|e| storage_failure("Root cause analysis failed", e))?;
    let total = analysis.hypotheses.len();
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let count = usize::try_from(limit).unwrap_or_default();
    let hypotheses = analysis.hypotheses.into_iter().skip(start).take(count);
    let hypotheses: Vec<_> = hypotheses.collect();
    Ok(Json(json!({
        "hypotheses": hypotheses,
        "total": total,
        "limit": limit,
        "offset": offset,
        "since": since,
        "truncated": analysis.truncated,
    })))
}

/// GET /api/v1/incidents/hypotheses/{hypothesis_id} - one of that list, or one that an operator
/// confirmed or rejected, whenever that was (Viewer)
pub async fn hypothesis_detail_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HypothesesParams>,
) -> Result<Json<Value>, ApiError> {
    if !valid_id(&id) {
        return Err(bad_request("invalid hypothesis id"));
    }
    let now = Utc::now();
    let found = analyze(&state.storage.pool, params.since(now)?, now).await;
    let found = found.map_err(|e| storage_failure("Root cause analysis failed", e))?;
    if let Some(hypothesis) = found.hypotheses.into_iter().find(|h| h.id == id) {
        return Ok(Json(json!(hypothesis)));
    }
    let store = IncidentStore::new(state.storage.pool.clone());
    let decided = store.decisions_about(&[&id]).await;
    let decided = decided.map_err(|e| storage_failure("Failed to read a decided cause", e))?;
    match decided.first() {
        Some(hypothesis) => Ok(Json(json!(hypothesis))),
        None => Err(not_found("hypothesis not found")),
    }
}

/// GET /api/v1/incidents/{incident_id}/hypotheses - the probable causes of an incident (Viewer)
pub async fn incident_hypotheses_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let incident = incident(&state, &id).await?;
    let analysis = of_incident(&state.storage.pool, &incident, Utc::now()).await;
    let analysis = analysis.map_err(|e| storage_failure("Root cause analysis failed", e))?;
    Ok(Json(json!({
        "incident_id": incident.id,
        "hypotheses": analysis.hypotheses,
    })))
}

/// Body of `POST /api/v1/incidents/{id}/hypothesis/confirm`. An `actor` field sent
/// by older clients is ignored: the actor is the authenticated user.
#[derive(Deserialize)]
pub struct ConfirmHypothesisRequest {
    hypothesis_id: String,
    confirmed: bool,
}

/// POST /api/v1/incidents/{id}/hypothesis/confirm (Operator). Records who confirmed
/// or rejected the root cause: the authenticated user, never a name from the body.
pub async fn confirm_hypothesis_handler(
    State(state): State<AppState>,
    user: User,
    Path(incident_id): Path<String>,
    Json(req): Json<ConfirmHypothesisRequest>,
) -> Result<Json<Value>, ApiError> {
    let actor = authorize(&state, user.as_ref().map(|e| &e.0), Role::Operator).await?;
    if !valid_id(&incident_id) {
        return Err(bad_request("invalid incident id"));
    }
    if !valid_id(&req.hypothesis_id) {
        return Err(bad_request("hypothesis_id must be 1-128 characters"));
    }
    let store = IncidentStore::new(state.storage.pool.clone());
    let decided = confirm_root_cause(
        &store,
        &incident_id,
        &req.hypothesis_id,
        req.confirmed,
        &actor,
    );
    match decided.await {
        Ok(hypothesis) => Ok(Json(json!({
            "status": "ok",
            "message": "hypothesis confirmation recorded",
            "confirmed": req.confirmed,
            "confirmed_by": actor,
            "hypothesis": hypothesis,
        }))),
        Err(IncidentError::NotFound(_)) => Err(not_found("incident not found")),
        Err(IncidentError::UnknownHypothesis(_)) => Err(not_found(
            "not one of the probable causes of this incident now \
             (see GET /api/v1/incidents/{id}/hypotheses)",
        )),
        Err(e) => Err(storage_failure("Hypothesis confirmation failed", e)),
    }
}

#[derive(Deserialize)]
pub struct ReportParams {
    format: Option<String>,
    before_minutes: Option<i64>,
    after_minutes: Option<i64>,
}

/// GET /api/v1/incidents/{incident_id}/report - the same as `netwatch incident report` (Viewer)
pub async fn incident_report_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<ReportParams>,
) -> Result<Response, ApiError> {
    let markdown = match params.format.as_deref() {
        None | Some("json") => false,
        Some("markdown") => true,
        Some(_) => return Err(bad_request("format must be one of: json, markdown")),
    };
    if !valid_id(&id) {
        return Err(bad_request("invalid incident id"));
    }
    let usual = ReportOptions::default();
    let minutes = |given: Option<i64>, usual: Duration| match given {
        None => Ok(usual),
        Some(minutes) if (0..=1440).contains(&minutes) => Ok(Duration::minutes(minutes)),
        Some(_) => Err(bad_request(
            "before_minutes and after_minutes must be between 0 and 1440",
        )),
    };
    let options = ReportOptions {
        before: minutes(params.before_minutes, usual.before)?,
        after: minutes(params.after_minutes, usual.after)?,
        labels: EntityLabels::from_config(&state.config),
    };
    let report = build_report(&state.storage, &id, &options, Utc::now()).await;
    let report = report.map_err(|e| match e.downcast_ref() {
        Some(IncidentError::NotFound(_)) => not_found("incident not found"),
        _ => storage_failure("Failed to build an incident report", e),
    })?;
    if markdown {
        let plain_text = [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")];
        return Ok((plain_text, report.to_markdown()).into_response());
    }
    Ok(Json(report).into_response())
}

#[derive(Deserialize)]
pub struct TimelineParams {
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    entity_id: Option<String>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
pub struct AnomalyParams {
    entity_id: Option<String>,
    kind: Option<String>,
    active: Option<bool>,
    false_positive: Option<bool>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// GET /api/v1/anomalies - unusual latencies, the last ones first (Viewer)
pub async fn anomalies_handler(
    State(state): State<AppState>,
    Query(params): Query<AnomalyParams>,
) -> Result<Json<Value>, ApiError> {
    let (limit, offset) = page(params.limit, params.offset)?;
    let kind = optional_filter("kind", params.kind, 32)?;
    let kind = kind.map(|kind| {
        let known = AnomalyKind::parse(&kind);
        known.ok_or_else(|| bad_request("kind must be one of: spike, drift, pattern_break"))
    });
    let filter = AnomalyFilter {
        entity_id: optional_filter("entity_id", params.entity_id, 256)?,
        kind: kind.transpose()?,
        active: params.active,
        false_positive: params.false_positive,
    };
    let found = anomaly::list(&state.storage.pool, &filter, limit, offset).await;
    let (items, total) = found.map_err(|e| storage_failure("Failed to list the anomalies", e))?;
    Ok(Json(
        json!({"items": items, "total": total, "limit": limit, "offset": offset}),
    ))
}

/// GET /api/v1/alerts/rules - the alert rules of the configuration and where they fire (Viewer)
pub async fn alert_rules_handler(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let config = &state.config.alert;
    let status = crate::alerts::status(&state.storage.pool, &config.rules).await;
    let (rules, truncated) =
        status.map_err(|e| storage_failure("Failed to read what the rules found", e))?;
    Ok(Json(json!({
        "enabled": config.enabled.unwrap_or(true),
        "interval": config.interval.unwrap_or(60),
        "total": rules.len(),
        "items": rules,
        "truncated": truncated,
    })))
}

#[derive(Deserialize)]
pub struct FeedbackRequest {
    false_positive: bool,
}

/// POST /api/v1/anomalies/{id}/feedback - whether it was a false positive (Operator)
pub async fn anomaly_feedback_handler(
    State(state): State<AppState>,
    user: User,
    Path(id): Path<String>,
    Json(request): Json<FeedbackRequest>,
) -> Result<Json<Value>, ApiError> {
    let user = user.as_ref().map(|user| &user.0);
    let actor = authorize(&state, user, Role::Operator).await?;
    if !valid_id(&id) {
        return Err(bad_request("invalid anomaly id"));
    }
    let pool = &state.storage.pool;
    let said = anomaly::give_feedback(pool, &id, request.false_positive, &actor, Utc::now()).await;
    let said = said.map_err(|e| storage_failure("Failed to store the feedback", e))?;
    let said = said.ok_or_else(|| not_found("anomaly not found"))?;
    Ok(Json(json!({"status": "ok", "anomaly": said})))
}

/// GET /api/v1/timeline - outages, anomalies, alerts, changes, incidents and silences in one
/// list, the last ones first (Viewer)
pub async fn timeline_handler(
    State(state): State<AppState>,
    Query(params): Query<TimelineParams>,
) -> Result<Json<Value>, ApiError> {
    let (limit, _) = page(params.limit, None)?;
    let to = params.until.unwrap_or_else(Utc::now);
    let day_before = || to.checked_sub_signed(Duration::hours(24));
    let from = params.since.or_else(day_before);
    let from = from.ok_or_else(|| bad_request("until is out of range"))?;
    if from >= to {
        return Err(bad_request("since must be before until"));
    }
    let pool = &state.storage.pool;
    let entity = optional_filter("entity_id", params.entity_id, 256)?;
    let about = match entity {
        None => None,
        Some(entity) => {
            let graph = TopologyStore::new(pool.clone()).graph().await;
            let graph = graph.map_err(|e| storage_failure("Failed to load topology", e))?;
            let labels = EntityLabels::from_config(&state.config);
            Some(timeline::about(&labels, &graph, &entity, None))
        }
    };
    let period = Period {
        from,
        to,
        about: about.as_deref(),
        except_incident: None,
        began: None,
        limit,
        names: true,
    };
    let found = timeline::read(pool, &period).await;
    let found = found.map_err(|e| storage_failure("Failed to read the timeline", e))?;
    let count = usize::try_from(limit).unwrap_or_default();
    let more = !found.truncated.is_empty() || found.entries.len() > count;
    let items: Vec<_> = found.entries.into_iter().rev().take(count).collect();
    Ok(Json(json!({
        "items": items,
        "since": from,
        "until": to,
        "limit": limit,
        "truncated": more,
    })))
}
