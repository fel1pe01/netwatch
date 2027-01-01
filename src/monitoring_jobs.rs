use crate::certificates::ExpiryWatch;
use crate::check_recorder::{CheckOutcome, CheckRecorder};
use crate::config::{web_url, Config, SyntheticCheck, SyntheticCheckType};
use crate::discovery::routing::RouteEntry;
use crate::discovery::source::{DiscoverySource, SystemDiscoverySource};
use crate::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use crate::monitoring::metrics::{
    SYNTHETIC_CHECK_PHASE_DURATION_SECONDS, SYNTHETIC_CHECK_TOTAL,
    SYNTHETIC_CHECK_TOTAL_DURATION_SECONDS,
};
use crate::monitoring::{
    run_dns_check, run_http_check, run_icmp_check, run_tcp_check, run_tls_check, CheckPhases,
    DnsCheck, HealthCheckResult, HttpCheck, PingQuality, StartTls, TcpCheck, TlsCheck,
};
use crate::scheduler::{all_of, Job, Scheduler};
use crate::ssrf::SsrfPolicy;
use crate::storage::{
    has_passed_a_check, CheckResultMessage, Storage, UpsertInterfaceMessage, UpsertRouteMessage,
};
use crate::topology_builder::{gateway_node_id, watched_routes};
use crate::unwatched::{alerting_gateways, Gateways};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use futures::future::{join_all, BoxFuture};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Mutex};

/// Register monitoring jobs from configuration. Returns the default gateways that are pinged, if
/// they are, as their job finds them.
pub async fn register_monitoring_jobs(
    scheduler: &mut Scheduler,
    storage: Arc<Storage>,
    event_bus: Arc<EventBus>,
    check_result_tx: mpsc::Sender<CheckResultMessage>,
    config: &Config,
    ssrf_policy: Arc<SsrfPolicy>,
) -> Result<Option<Gateways>> {
    let recorder = Arc::new(CheckRecorder::new(
        (&config.scheduler).into(),
        check_result_tx.clone(),
        event_bus.clone(),
    ));

    // Register synthetic checks from config
    if config.synthetic_checks.enabled.unwrap_or(true) {
        let interval = Duration::from_secs(config.synthetic_checks.interval.unwrap_or(60));

        for check in &config.synthetic_checks.checks {
            if !check.enabled {
                continue;
            }

            let recorder = recorder.clone();
            let probe = Arc::new(
                Probe::new(check)
                    .map_err(|e| anyhow::anyhow!("synthetic check {}: {e}", check.id))?,
            );
            let policy = ssrf_policy.clone();
            let job_name = format!("synthetic_check_{}", check.id);
            let entity_id = check.id.clone();
            recorder
                .restore(&storage.pool, &entity_id, &EntityType::Service)
                .await?;
            let expiry = ExpiryWatch::new(check, &storage.pool, event_bus.clone()).await?;
            let expiry = Arc::new(expiry.map(Mutex::new));

            let job = Job {
                name: job_name.clone(),
                interval,
                task: Arc::new(move || {
                    let recorder = recorder.clone();
                    let probe = probe.clone();
                    let policy = policy.clone();
                    let entity_id = entity_id.clone();
                    let expiry = expiry.clone();
                    Box::pin(async move {
                        let Found {
                            result: res,
                            phases,
                            quality,
                            valid_until,
                        } = probe.run(&policy).await;
                        let proto = &res.protocol;

                        // Record synthetic check metrics
                        for (phase, ms) in phases.labelled() {
                            if let Some(ms) = ms {
                                SYNTHETIC_CHECK_PHASE_DURATION_SECONDS
                                    .with_label_values(&[proto.as_str(), phase])
                                    .observe(ms / 1000.0);
                            }
                        }
                        let result_label = if res.success { "success" } else { "failure" };
                        SYNTHETIC_CHECK_TOTAL
                            .with_label_values(&[proto.as_str(), result_label])
                            .inc();
                        if let Some(latency) = res.latency_ms {
                            let latency_seconds = latency as f64 / 1000.0;
                            SYNTHETIC_CHECK_TOTAL_DURATION_SECONDS
                                .with_label_values(&[proto])
                                .observe(latency_seconds);
                        }
                        let mut outcome = CheckOutcome::from(res);
                        outcome.quality = quality;
                        outcome.phases = (!phases.is_empty()).then_some(phases);
                        recorder
                            .record(&entity_id, &EntityType::Service, outcome)
                            .await;

                        if let (Some(watch), Some(valid_until)) = (&*expiry, valid_until) {
                            watch.lock().await.look(valid_until, Utc::now()).await?;
                        }
                        Ok(())
                    })
                }),
            };
            scheduler.add_check(job);
        }
    }

    // Gateways of the default routes (entity type Gateway, id gateway-<ip>, the
    // topology node of the gateway): their incidents suppress those of what depends on
    // them (topology GatewayOf / DependsOn edges).
    let mut gateways = None;
    if config.discovery.enabled && config.discovery.monitor_gateways {
        let interval = Duration::from_secs(config.discovery.gateway_check_interval.max(5));
        let (tell, now) = watch::channel(BTreeSet::new());
        gateways = Some(now);
        let checks = Arc::new(GatewayChecks {
            storage: storage.clone(),
            recorder: recorder.clone(),
            bus: event_bus.clone(),
            known: Mutex::default(),
            tell,
        });
        scheduler.add_check(Job {
            name: "gateway_checks".to_string(),
            interval,
            task: Arc::new(move || {
                let checks = checks.clone();
                Box::pin(async move {
                    let routes = crate::discovery::routing::discover_routes()
                        .await
                        .context("the routing table is unreadable")?;
                    checks.run(routes).await
                })
            }),
        });
    }

    // Backward compatibility: register legacy health check jobs if no synthetic checks configured
    let has_synthetic_checks = !config.synthetic_checks.checks.is_empty();
    // The self-check pings 127.0.0.1 through the main policy. With loopback
    // blocked (the default) it can only fail, and after the failure threshold
    // it opened a false "local is down" incident.
    let loopback_allowed =
        ssrf_policy.is_ip_allowed(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !has_synthetic_checks && config.health.interval > 0 && !loopback_allowed {
        tracing::info!(
            "Loopback self-check (health_check_icmp) not scheduled: the SSRF policy blocks \
             127.0.0.1. Configure synthetic_checks, or set ssrf.allow_loopback to enable it"
        );
    }

    if !has_synthetic_checks && config.health.interval > 0 && loopback_allowed {
        let interval = Duration::from_secs(config.health.interval);

        let policy = ssrf_policy.clone(); // Use MAIN policy (not internal)
        let entity_id = "local".to_string();
        recorder
            .restore(&storage.pool, &entity_id, &EntityType::Device)
            .await?;

        let job = Job {
            name: "health_check_icmp".to_string(),
            interval,
            task: Arc::new(move || {
                let recorder = recorder.clone();
                let policy = policy.clone();
                let entity_id = entity_id.clone();
                Box::pin(async move {
                    let (res, _) = run_icmp_check(Some(&policy), "127.0.0.1", 1, 2000).await;
                    recorder
                        .record(&entity_id, &EntityType::Device, res.into())
                        .await;

                    Ok(())
                })
            }),
        };
        scheduler.add_check(job);
    }

    // Register discovery persistence job (runs on startup and then periodically)
    if config.discovery.enabled && config.discovery.interval > 0 {
        let interval = Duration::from_secs(config.discovery.interval);
        let storage = storage.clone();
        let check_result_tx = check_result_tx.clone();
        let discovery_source = Arc::new(SystemDiscoverySource);

        let task =
            create_discovery_persist_task(storage, check_result_tx, discovery_source, event_bus);

        let job = Job {
            name: "discovery_persist".to_string(),
            interval,
            task,
        };
        scheduler.add_job(job);
    }

    Ok(gateways)
}

/// The job that pings the default gateways.
struct GatewayChecks {
    storage: Arc<Storage>,
    recorder: Arc<CheckRecorder>,
    bus: Arc<EventBus>,
    known: Mutex<KnownGateways>,
    /// Which ones they are now
    tell: watch::Sender<BTreeSet<String>>,
}

impl GatewayChecks {
    async fn run(&self, routes: Vec<RouteEntry>) -> Result<()> {
        let pool = &self.storage.pool;
        let routes = watched_routes(pool, routes).await?;
        let mut known = self.known.lock().await;
        if known.left.is_none() {
            known.left = Some(alerting_gateways(pool).await?);
        }
        let gateways = known.update(&routes);
        // Before their alerts end, or a rule could open one more
        self.tell.send_replace(known.ids().into_iter().collect());
        for gateway in known.replaced() {
            crate::unwatched::end_of_gateway(pool, &self.bus, &gateway).await?;
            known.left.get_or_insert_default().remove(&gateway);
        }
        for entity_id in known.never_seen() {
            self.recorder
                .restore(pool, &entity_id, &EntityType::Gateway)
                .await?;
            let answered = has_passed_a_check(pool, &entity_id).await?;
            known.answered.insert(entity_id, answered);
        }
        // At once: the silence of one must not delay the others. No SSRF policy: the address is
        // the kernel's next hop for the default route, not user input (the policy refuses
        // private addresses, which gateways usually are).
        let pings = gateways.iter().map(|ip| run_icmp_check(None, ip, 3, 1000));
        let results = join_all(pings).await;
        for (gateway, (res, quality)) in gateways.iter().zip(results) {
            let entity_id = gateway_node_id(gateway);
            if !known.says_something(&entity_id, res.success) {
                tracing::debug!(
                    "{} has never answered a ping: its silence is no outage",
                    entity_id
                );
                continue;
            }
            let mut outcome = CheckOutcome::from(res);
            outcome.quality = quality;
            self.recorder
                .record(&entity_id, &EntityType::Gateway, outcome)
                .await;
        }
        Ok(())
    }
}

/// What the gateway job remembers between runs.
#[derive(Default)]
struct KnownGateways {
    /// The default gateways of the last run that found any.
    current: BTreeSet<String>,
    /// Entity id -> whether it has ever answered a ping.
    answered: HashMap<String, bool>,
    /// Those that were one before: nothing looks at them any more, and their alerts have to end.
    /// `None` until the ones that a previous run of the process announced are read.
    left: Option<BTreeSet<String>>,
}

impl KnownGateways {
    /// The gateways to ping now. A link that goes down can take the default route with it: when
    /// a family (IPv4 or IPv6) has none left, its gateways of before are still the ones to look
    /// at.
    fn update(&mut self, routes: &[RouteEntry]) -> Vec<String> {
        for ipv6 in [false, true] {
            let of_family = |gateway: &String| gateway.contains(':') == ipv6;
            let mut found = routes
                .iter()
                .filter(|r| r.is_default())
                .filter_map(|r| r.gateway.clone())
                .filter(of_family)
                .peekable();
            if found.peek().is_some() {
                let (before, others) = std::mem::take(&mut self.current)
                    .into_iter()
                    .partition(of_family);
                self.current = others;
                self.current.extend(found);
                self.left
                    .get_or_insert_default()
                    .extend::<BTreeSet<_>>(before);
            }
        }
        let ids = self.ids();
        self.answered.retain(|id, _| ids.contains(id));
        self.current.iter().cloned().collect()
    }

    /// Those whose place another one of their family has taken. The rest may be back when their
    /// link is.
    fn replaced(&self) -> Vec<String> {
        let taken = |gateway: &&String| {
            let ipv6 = gateway.contains(':');
            !self.current.contains(*gateway) && self.current.iter().any(|g| g.contains(':') == ipv6)
        };
        let left = self.left.iter().flatten();
        left.filter(taken).cloned().collect()
    }

    fn ids(&self) -> Vec<String> {
        self.current.iter().map(|ip| gateway_node_id(ip)).collect()
    }

    /// The ones whose past is not known yet.
    fn never_seen(&self) -> Vec<String> {
        let mut ids = self.ids();
        ids.retain(|id| !self.answered.contains_key(id));
        ids
    }

    /// Whether the result of a ping says something about the gateway. Many routers, and those of
    /// the public clouds, never answer: taking that for an outage would open a false incident
    /// and blame the gateway for whatever fails behind it.
    fn says_something(&mut self, entity_id: &str, success: bool) -> bool {
        let answered = self.answered.entry(entity_id.to_string()).or_default();
        *answered |= success;
        *answered
    }
}

// Discovery persist task struct
struct DiscoveryPersistTask {
    storage: Arc<Storage>,
    check_result_tx: mpsc::Sender<CheckResultMessage>,
    discovery_source: Arc<dyn DiscoverySource>,
    event_bus: Arc<EventBus>,
    /// The routes of the previous run (`None` until there is one).
    routes: Arc<tokio::sync::Mutex<Option<BTreeSet<String>>>>,
}

impl DiscoveryPersistTask {
    fn run(&self) -> BoxFuture<'static, Result<()>> {
        let storage = self.storage.clone();
        let check_result_tx = self.check_result_tx.clone();
        let discovery_source = self.discovery_source.clone();
        let event_bus = self.event_bus.clone();
        let known_routes = self.routes.clone();
        let now = Utc::now();
        Box::pin(async move {
            let interfaces_result = discovery_source.discover_interfaces().await;
            let routes_result = discovery_source.discover_routes().await;

            let now_str = now.to_rfc3339();
            // What works is stored, also if the rest does not
            let mut failed = Vec::new();

            match interfaces_result {
                Ok(interfaces) => {
                    for iface in interfaces {
                        let candidate_id = iface.ipv4.clone().unwrap_or_else(|| iface.name.clone());
                        let device = upsert_device(
                            &storage,
                            &candidate_id,
                            &iface.name,
                            &iface.ipv4,
                            &iface.ipv6,
                            &iface.mac,
                            crate::discovery::interfaces::kind(&iface.name),
                            &now,
                        )
                        .await;
                        let device_id = match device {
                            Ok(id) => id,
                            Err(e) => {
                                failed.push(Err(e.context(format!("device {candidate_id}"))));
                                candidate_id
                            }
                        };

                        // Send interface upsert through writer actor
                        let interface_msg = UpsertInterfaceMessage {
                            id: iface.name.clone(),
                            device_id: device_id.clone(),
                            name: iface.name.clone(),
                            mac: iface.mac.clone(),
                            mtu: iface.mtu.map(|v| v as i64),
                            state: iface.oper_state.clone(),
                            source: "discovery".to_string(),
                            confidence: "high".to_string(),
                            observed_at: Some(now_str.clone()),
                            created_at: now_str.clone(),
                            updated_at: now_str.clone(),
                            last_seen: now_str.clone(),
                        };
                        check_result_tx
                            .send(CheckResultMessage::UpsertInterface(interface_msg))
                            .await
                            .context("the writer has stopped")?;
                    }
                }
                Err(e) => failed.push(Err(e.context("interfaces"))),
            }

            match routes_result {
                Ok(routes) => {
                    let announced =
                        announce_routes(&storage.pool, &event_bus, &known_routes, &routes).await;
                    failed.push(announced.context("changes of routes"));
                    for route in routes {
                        // Send route upsert through writer actor
                        let route_msg = UpsertRouteMessage {
                            id: route_id(&route),
                            destination: route.destination.clone(),
                            gateway: route.gateway.clone(),
                            interface: route.interface.clone(),
                            metric: route.metric.map(|v| v as i64),
                            mask: route.mask.clone(),
                            family: route.family().to_string(),
                            last_seen: now_str.clone(),
                            created_at: now_str.clone(),
                            updated_at: now_str.clone(),
                        };
                        check_result_tx
                            .send(CheckResultMessage::UpsertRoute(route_msg))
                            .await
                            .context("the writer has stopped")?;
                    }
                }
                Err(e) => failed.push(Err(e.context("routes"))),
            }

            all_of(failed)
        })
    }
}

/// Everything that identifies a route. The migration of the ids writes the same.
fn route_id(route: &RouteEntry) -> String {
    [
        route.destination.as_str(),
        route.mask.as_deref().unwrap_or_default(),
        &route.interface,
        route.gateway.as_deref().unwrap_or_default(),
        &route.metric.map(|m| m.to_string()).unwrap_or_default(),
    ]
    .join("|")
}

/// Publishes what changed in the routes since the previous run, if there was one.
async fn announce_routes(
    pool: &sqlx::SqlitePool,
    event_bus: &EventBus,
    known: &tokio::sync::Mutex<Option<BTreeSet<String>>>,
    routes: &[RouteEntry],
) -> Result<()> {
    let mut known = known.lock().await;
    let text = |routes: &[RouteEntry]| -> BTreeSet<String> {
        routes.iter().map(RouteEntry::to_string).collect()
    };
    let change = match known.as_ref() {
        Some(known) => route_change(known, &text(routes)),
        None => {
            let stored = last_stored_routes(pool).await?;
            // Up to 2026-12-24 only the routes of IPv4 were stored: the others are not new
            let mut comparable = routes.to_vec();
            if !stored.iter().any(|r| r.family() == "ipv6") {
                comparable.retain(|r| r.family() != "ipv6");
            }
            match stored.is_empty() {
                true => None,
                false => route_change(&text(&stored), &text(&comparable)),
            }
        }
    };
    if let Some(event) = change {
        // With an error, the next run compares again with what was known
        event_bus.emit(event).await?;
    }
    *known = Some(text(routes));
    Ok(())
}

/// The routes that the last run before the start of this process stored.
async fn last_stored_routes(pool: &sqlx::SqlitePool) -> Result<Vec<RouteEntry>> {
    type Row = (String, Option<String>, String, Option<i64>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT destination, gateway, interface, metric, mask FROM routes \
         WHERE last_seen = (SELECT MAX(last_seen) FROM routes)",
    )
    .fetch_all(pool)
    .await?;
    let routes =
        rows.into_iter().map(
            |(destination, gateway, interface, metric, mask)| RouteEntry {
                destination,
                gateway,
                interface,
                metric: metric.and_then(|m| u32::try_from(m).ok()),
                mask,
                evidence: "routing_table",
            },
        );
    Ok(routes.collect())
}

/// Routes named in an event, of the new ones and of the ones that are gone. The summary has the
/// total.
const MAX_NAMED_ROUTES: usize = 50;

/// What to announce about the routes that are new or gone, if there are any.
fn route_change(known: &BTreeSet<String>, found: &BTreeSet<String>) -> Option<Event> {
    let added: Vec<&String> = found.difference(known).collect();
    let removed: Vec<&String> = known.difference(found).collect();
    if added.is_empty() && removed.is_empty() {
        return None;
    }
    let summary = format!("+{} -{} routes", added.len(), removed.len());
    tracing::info!("Routes changed: {summary}");
    let some = |routes: &[&String]| -> Vec<String> {
        let some = routes.iter().take(MAX_NAMED_ROUTES);
        some.map(|route| route.to_string()).collect()
    };
    let evidence = EventEvidence {
        raw: Some(serde_json::json!({"added": some(&added), "removed": some(&removed)})),
        ..Default::default()
    };
    let event = Event::new(
        EventType::RouteChanged,
        "local".to_string(),
        EntityType::System,
        Severity::Info,
        "discovery".to_string(),
        evidence,
    );
    Some(event.with_metadata("summary".to_string(), summary.into()))
}

/// Create the discovery persist task
pub fn create_discovery_persist_task(
    storage: Arc<Storage>,
    check_result_tx: mpsc::Sender<CheckResultMessage>,
    discovery_source: Arc<dyn DiscoverySource>,
    event_bus: Arc<EventBus>,
) -> Arc<dyn Fn() -> BoxFuture<'static, Result<()>> + Send + Sync> {
    let task = DiscoveryPersistTask {
        storage,
        check_result_tx,
        discovery_source,
        event_bus,
        routes: Default::default(),
    };
    Arc::new(move || task.run())
}
/// Upserts the device of a discovered interface and returns the id it is
/// stored under. `devices.ip` is unique: a device already registered with the
/// interface's IPv4 (the built-in `local` device holds 127.0.0.1, SNMP adds
/// its targets) is reused, and an interface without IPv4 stores NULL, not "".
/// Both used to fail on every run, and the interface was then rejected by its
/// foreign key.
#[allow(clippy::too_many_arguments, unused_variables)]
async fn upsert_device(
    storage: &Storage,
    device_id: &str,
    hostname: &str,
    ipv4: &Option<String>,
    _ipv6: &Option<String>,
    mac: &Option<String>,
    device_type: &str,
    now: &DateTime<Utc>,
) -> Result<String> {
    let ip = ipv4.as_deref().filter(|ip| !ip.is_empty());
    let mac = mac.as_deref().unwrap_or("");
    let now_str = now.to_rfc3339();

    if let Some(ip) = ip {
        let existing: Option<String> =
            sqlx::query_scalar("SELECT id FROM devices WHERE ip = ? AND id != ?")
                .bind(ip)
                .bind(device_id)
                .fetch_optional(&storage.pool)
                .await?;
        if let Some(existing) = existing {
            sqlx::query("UPDATE devices SET last_seen = ?, updated_at = ? WHERE id = ?")
                .bind(&now_str)
                .bind(&now_str)
                .bind(&existing)
                .execute(&storage.pool)
                .await?;
            return Ok(existing);
        }
    }

    sqlx::query(
        r#"
        INSERT INTO devices (id, hostname, ip, mac, device_type, source, confidence, observed_at, created_at, updated_at, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            hostname = excluded.hostname,
            ip = excluded.ip,
            mac = excluded.mac,
            device_type = excluded.device_type,
            source = excluded.source,
            confidence = excluded.confidence,
            observed_at = excluded.observed_at,
            updated_at = excluded.updated_at,
            last_seen = excluded.last_seen
        "#,
    )
    .bind(device_id)
    .bind(hostname)
    .bind(ip)
    .bind(mac)
    .bind(device_type)
    .bind("discovery")
    .bind("high")
    .bind(&now_str)
    .bind(&now_str)
    .bind(&now_str)
    .bind(&now_str)
    .execute(&storage.pool)
    .await?;

    Ok(device_id.to_string())
}

/// What a synthetic check does, ready to run.
enum Probe {
    Http(HttpCheck),
    Dns(DnsCheck),
    Tcp(TcpCheck),
    Tls(TlsCheck),
    Icmp {
        target: String,
        count: u32,
        timeout_ms: u64,
    },
}

/// What a run of a probe finds out.
struct Found {
    result: HealthCheckResult,
    phases: CheckPhases,
    /// `icmp` only
    quality: Option<PingQuality>,
    /// `tls` only: when the certificate expires
    valid_until: Option<DateTime<Utc>>,
}

impl Probe {
    fn new(check: &SyntheticCheck) -> std::result::Result<Self, String> {
        let host = check.target.clone();
        let timeout_ms = check.timeout_ms();
        let http = |scheme: &str| {
            Self::Http(HttpCheck {
                url: web_url(scheme, &host),
                timeout_ms,
                expected_status: check.expected_status,
                expected_body: check.expected_body.clone(),
                headers: check.headers.clone().unwrap_or_default(),
                ca_file: check.ca_file.clone(),
            })
        };
        Ok(match check.check_type {
            SyntheticCheckType::Http => http("http"),
            SyntheticCheckType::Https => http("https"),
            SyntheticCheckType::Dns => Self::Dns(check.dns()?),
            SyntheticCheckType::Tcp => Self::Tcp(TcpCheck {
                host,
                port: check.port.unwrap_or(80),
                timeout_ms,
                expected_banner: check.expected_body.clone(),
            }),
            SyntheticCheckType::Tls => Self::Tls(TlsCheck {
                host,
                port: check
                    .port
                    .unwrap_or(check.starttls.map_or(443, StartTls::default_port)),
                timeout_ms,
                check_expiry_days: check.check_expiry_days,
                verify_hostname: check.verify_hostname.unwrap_or(true),
                ca_file: check.ca_file.clone(),
                starttls: check.starttls,
            }),
            SyntheticCheckType::Icmp => Self::Icmp {
                target: host,
                count: check.count.unwrap_or(crate::config::DEFAULT_ICMP_COUNT),
                timeout_ms,
            },
        })
    }

    async fn run(&self, policy: &SsrfPolicy) -> Found {
        let (mut quality, mut valid_until) = (None, None);
        let (result, phases) = match self {
            Self::Http(check) => {
                let (res, timings) = run_http_check(policy, check).await;
                (res, timings.phases)
            }
            Self::Dns(check) => run_dns_check(policy, check).await,
            Self::Tcp(check) => run_tcp_check(Some(policy), check).await,
            Self::Tls(check) => {
                let (res, phases, date) = run_tls_check(policy, check).await;
                valid_until = date;
                (res, phases)
            }
            Self::Icmp {
                target,
                count,
                timeout_ms,
            } => {
                let (res, of_the_burst) =
                    run_icmp_check(Some(policy), target, *count, *timeout_ms).await;
                quality = of_the_burst;
                (res, CheckPhases::default())
            }
        };
        Found {
            result,
            phases,
            quality,
            valid_until,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incidents::{Incident, IncidentEngine, IncidentSeverity, IncidentStore};
    use crate::state_tracker::StateTrackerConfig;

    fn route(destination: &str, gateway: Option<&str>, mask: Option<&str>) -> RouteEntry {
        RouteEntry {
            destination: destination.to_string(),
            gateway: gateway.map(str::to_string),
            interface: "eth0".to_string(),
            metric: None,
            mask: mask.map(str::to_string),
            evidence: "routing_table",
        }
    }

    /// The router changes twice, and the first time netwatch was not running.
    #[tokio::test]
    async fn the_alerts_of_a_gateway_end_when_another_one_takes_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = Arc::new(Storage::connect(path.to_str().unwrap()).await.unwrap());
        let store = Arc::new(IncidentStore::new(storage.pool.clone()));
        let bus = Arc::new(EventBus::new());
        let mut rx = bus.subscribe();
        let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
        let (tx, _results) = mpsc::channel(100);
        let (tell, now) = watch::channel(BTreeSet::new());
        let checks = GatewayChecks {
            storage: storage.clone(),
            recorder: Arc::new(CheckRecorder::new(
                StateTrackerConfig::default(),
                tx,
                bus.clone(),
            )),
            bus: bus.clone(),
            known: Mutex::default(),
            tell,
        };
        // A rule fires for a gateway, and an objective of it is not met. As long as it does not
        // say its type, it is of a device
        let alerts = async |id: &str, kind: &str| {
            for (key, kind) in [
                (format!("alert:down:{id}:icmp"), kind),
                (format!("slo_burn:{id}:any"), "Device"),
            ] {
                let incident = Incident::new(
                    key,
                    id.to_string(),
                    kind.to_string(),
                    IncidentSeverity::Warning,
                    id.to_string(),
                    None,
                    Vec::new(),
                    HashMap::new(),
                    None,
                );
                store.create(&incident).await.unwrap();
            }
        };
        let mut then = async || {
            while let Ok(event) = rx.try_recv() {
                engine.process_event(event).await.unwrap();
            }
            let active = store.list_active().await.unwrap();
            active.into_iter().map(|i| i.entity_id).collect::<Vec<_>>()
        };
        let by = |gateway| vec![route("0.0.0.0", Some(gateway), None)];
        alerts("gateway-127.0.0.9", "Gateway").await;
        // Two checks of the configuration, which can have any id
        alerts("gateway-home", "Service").await;
        store
            .create(&Incident::new(
                "check_failed:gateway-127.0.0.8".to_string(),
                "gateway-127.0.0.8".to_string(),
                "Service".to_string(),
                IncidentSeverity::Warning,
                "the router of before".to_string(),
                None,
                Vec::new(),
                HashMap::new(),
                None,
            ))
            .await
            .unwrap();
        checks.run(by("127.0.0.1")).await.unwrap();
        let mut others = then().await;
        others.sort();
        assert_eq!(
            others,
            ["gateway-127.0.0.8", "gateway-home", "gateway-home"]
        );
        sqlx::query("DELETE FROM incidents")
            .execute(&storage.pool)
            .await
            .unwrap();
        assert_eq!(*now.borrow(), ["gateway-127.0.0.1".to_string()].into());

        alerts("gateway-127.0.0.1", "Gateway").await;
        checks.run(by("127.0.0.1")).await.unwrap();
        // Its link is down
        checks.run(Vec::new()).await.unwrap();
        assert_eq!(then().await.len(), 2);
        assert_eq!(*now.borrow(), ["gateway-127.0.0.1".to_string()].into());
        checks.run(by("127.0.0.2")).await.unwrap();
        assert_eq!(then().await, Vec::<String>::new());
        assert_eq!(*now.borrow(), ["gateway-127.0.0.2".to_string()].into());
    }

    #[test]
    fn the_last_known_gateways_are_checked_while_there_is_no_default_route() {
        let mut known = KnownGateways::default();
        let lan = route("10.0.0.0", None, Some("255.255.255.0/24"));
        let vpn = route("10.8.0.0", Some("10.0.0.9"), Some("255.255.255.0/24"));
        assert!(known.update(std::slice::from_ref(&lan)).is_empty());
        let default = route("0.0.0.0", Some("10.0.0.1"), None);
        assert_eq!(known.update(&[default, vpn, lan]), ["10.0.0.1"]);
        assert_eq!(known.update(&[]), ["10.0.0.1"]);
        let other = route("0.0.0.0", Some("10.0.0.2"), None);
        assert_eq!(known.update(&[other]), ["10.0.0.2"]);
        // The way out of IPv6 does not replace the one of IPv4
        let v6 = route("::", Some("fe80::1%eth0"), None);
        assert_eq!(known.update(&[v6]), ["10.0.0.2", "fe80::1%eth0"]);
        let another_v6 = route("::", Some("fe80::2%eth0"), None);
        assert_eq!(known.update(&[another_v6]), ["10.0.0.2", "fe80::2%eth0"]);
        // What is known of the ones that left is forgotten
        assert_eq!(known.never_seen().len(), 2);
        known.answered.insert("gateway-10.0.0.2".to_string(), true);
        known.answered.insert("gateway-10.0.0.1".to_string(), true);
        known.update(&[]);
        assert_eq!(known.never_seen(), ["gateway-fe80::2%eth0"]);
        assert_eq!(known.answered.len(), 1);
    }

    #[test]
    fn a_gateway_is_replaced_when_there_is_another_one() {
        let mut known = KnownGateways {
            // What the previous run of the process left announced
            left: Some(["10.0.0.9", "fe80::9%eth0"].map(String::from).into()),
            ..KnownGateways::default()
        };
        let by = |gateway| route("0.0.0.0", Some(gateway), None);
        known.update(&[]);
        assert!(known.replaced().is_empty(), "the link may be down");
        known.update(&[by("10.0.0.1")]);
        assert_eq!(known.replaced(), ["10.0.0.9"]);
        known.update(&[by("10.0.0.2")]);
        assert_eq!(known.replaced(), ["10.0.0.1", "10.0.0.9"]);
        // It is one again
        known.update(&[by("10.0.0.1"), by("10.0.0.2")]);
        assert_eq!(known.replaced(), ["10.0.0.9"]);
    }

    #[test]
    fn the_silence_of_a_gateway_that_never_answered_says_nothing() {
        let mut known = KnownGateways::default();
        assert!(!known.says_something("gateway-10.0.0.1", false));
        assert!(known.says_something("gateway-10.0.0.1", true));
        assert!(known.says_something("gateway-10.0.0.1", false));
        assert!(!known.says_something("gateway-10.0.0.2", false));
    }
}
