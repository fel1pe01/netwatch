use crate::check_recorder::{CheckOutcome, CheckRecorder};
use crate::config::{Config, SyntheticCheck, SyntheticCheckType};
use crate::discovery::routing::RouteEntry;
use crate::discovery::source::{DiscoverySource, SystemDiscoverySource};
use crate::events::{EntityType, EventBus};
use crate::monitoring::metrics::{
    SYNTHETIC_CHECK_PHASE_DURATION_SECONDS, SYNTHETIC_CHECK_TOTAL,
    SYNTHETIC_CHECK_TOTAL_DURATION_SECONDS,
};
use crate::monitoring::{
    run_dns_check, run_http_check, run_icmp_check, run_tcp_check, run_tls_check, CheckPhases,
    DnsCheck, HealthCheckResult, HttpCheck, PingQuality, StartTls, TcpCheck, TlsCheck,
};
use crate::scheduler::{Job, Scheduler};
use crate::ssrf::SsrfPolicy;
use crate::storage::{
    has_passed_a_check, CheckResultMessage, Storage, UpsertInterfaceMessage, UpsertRouteMessage,
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// Register monitoring jobs from configuration
pub async fn register_monitoring_jobs(
    scheduler: &mut Scheduler,
    storage: Arc<Storage>,
    event_bus: Arc<EventBus>,
    check_result_tx: mpsc::Sender<CheckResultMessage>,
    config: &Config,
    ssrf_policy: Arc<SsrfPolicy>,
) -> Result<()> {
    let recorder = Arc::new(CheckRecorder::new(
        (&config.scheduler).into(),
        check_result_tx.clone(),
        event_bus,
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

            let job = Job {
                name: job_name.clone(),
                interval,
                task: Arc::new(move || {
                    let recorder = recorder.clone();
                    let probe = probe.clone();
                    let policy = policy.clone();
                    let entity_id = entity_id.clone();
                    Box::pin(async move {
                        let (res, phases, quality) = probe.run(&policy).await;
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

                        Ok(())
                    })
                }),
            };
            scheduler.add_job(job);
        }
    }

    // Gateways of the default routes (entity type Gateway, id gateway-<ip>, the
    // topology node of the gateway): their incidents suppress those of what depends on
    // them (topology GatewayOf / DependsOn edges).
    if config.discovery.enabled && config.discovery.monitor_gateways {
        let interval = Duration::from_secs(config.discovery.gateway_check_interval.max(5));
        let storage = storage.clone();
        let recorder = recorder.clone();
        let known = Arc::new(tokio::sync::Mutex::new(KnownGateways::default()));
        scheduler.add_job(Job {
            name: "gateway_checks".to_string(),
            interval,
            task: Arc::new(move || {
                let storage = storage.clone();
                let recorder = recorder.clone();
                let known = known.clone();
                Box::pin(async move {
                    let routes = match crate::discovery::routing::discover_routes().await {
                        Ok(routes) => routes,
                        Err(e) => {
                            tracing::warn!(
                                "Gateway checks skipped: routing table unreadable: {}",
                                e
                            );
                            return Ok(());
                        }
                    };
                    let mut known = known.lock().await;
                    for gateway in known.update(&routes) {
                        let entity_id = crate::topology_builder::gateway_node_id(&gateway);
                        if !known.answered.contains_key(&entity_id) {
                            recorder
                                .restore(&storage.pool, &entity_id, &EntityType::Gateway)
                                .await?;
                            let answered = has_passed_a_check(&storage.pool, &entity_id).await?;
                            known.answered.insert(entity_id.clone(), answered);
                        }
                        // No SSRF policy: the address is the kernel's next hop for the
                        // default route, not user input (the policy refuses private
                        // addresses, which gateways usually are).
                        let (res, quality) = run_icmp_check(None, &gateway, 3, 1000).await;
                        if !known.says_something(&entity_id, res.success) {
                            tracing::debug!(
                                "{} has never answered a ping: its silence is no outage",
                                entity_id
                            );
                            continue;
                        }
                        res.count();
                        let mut outcome = CheckOutcome::from(res);
                        outcome.quality = quality;
                        recorder
                            .record(&entity_id, &EntityType::Gateway, outcome)
                            .await;
                    }
                    Ok(())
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
                    res.count();
                    recorder
                        .record(&entity_id, &EntityType::Device, res.into())
                        .await;

                    Ok(())
                })
            }),
        };
        scheduler.add_job(job);
    }

    // Register discovery persistence job (runs on startup and then periodically)
    if config.discovery.enabled && config.discovery.interval > 0 {
        let interval = Duration::from_secs(config.discovery.interval);
        let storage = storage.clone();
        let check_result_tx = check_result_tx.clone();
        let discovery_source = Arc::new(SystemDiscoverySource);

        let task = create_discovery_persist_task(storage, check_result_tx, discovery_source);

        let job = Job {
            name: "discovery_persist".to_string(),
            interval,
            task,
        };
        scheduler.add_job(job);
    }

    Ok(())
}

/// What the gateway job remembers between runs.
#[derive(Default)]
struct KnownGateways {
    /// The default gateways of the last run that found any.
    current: BTreeSet<String>,
    /// Entity id -> whether it has ever answered a ping.
    answered: HashMap<String, bool>,
}

impl KnownGateways {
    /// The gateways to ping now. A link that goes down can take the default route with it: with
    /// no default route at all, the gateways of before are still the ones to look at.
    fn update(&mut self, routes: &[RouteEntry]) -> Vec<String> {
        let found: BTreeSet<String> = routes
            .iter()
            .filter(|r| r.is_default())
            .filter_map(|r| r.gateway.clone())
            .collect();
        if !found.is_empty() {
            self.current = found;
        }
        self.current.iter().cloned().collect()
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
}

impl DiscoveryPersistTask {
    fn run(&self) -> BoxFuture<'static, Result<()>> {
        let storage = self.storage.clone();
        let check_result_tx = self.check_result_tx.clone();
        let discovery_source = self.discovery_source.clone();
        let now = Utc::now();
        Box::pin(async move {
            // Run discovery in spawn_blocking (blocking I/O)
            let interfaces_result = tokio::task::spawn_blocking({
                let discovery_source = discovery_source.clone();
                move || match tokio::runtime::Builder::new_current_thread().build() {
                    Ok(rt) => rt.block_on(discovery_source.discover_interfaces()),
                    Err(e) => Err(e.into()),
                }
            })
            .await;

            let routes_result = tokio::task::spawn_blocking({
                let discovery_source = discovery_source.clone();
                move || match tokio::runtime::Builder::new_current_thread().build() {
                    Ok(rt) => rt.block_on(discovery_source.discover_routes()),
                    Err(e) => Err(e.into()),
                }
            })
            .await;

            let now = now;
            let now_str = now.to_rfc3339();

            match interfaces_result {
                Ok(Ok(interfaces)) => {
                    for iface in interfaces {
                        let candidate_id = iface.ipv4.clone().unwrap_or_else(|| iface.name.clone());
                        let device_type =
                            if iface.name.starts_with("veth") || iface.name.starts_with("docker") {
                                "virtual"
                            } else if iface.name == "lo" {
                                "loopback"
                            } else {
                                "physical"
                            };

                        let device_id = match upsert_device(
                            &storage,
                            &candidate_id,
                            &iface.name,
                            &iface.ipv4,
                            &iface.ipv6,
                            &iface.mac,
                            device_type,
                            &now,
                        )
                        .await
                        {
                            Ok(id) => id,
                            Err(e) => {
                                tracing::error!("Failed to upsert device {}: {}", candidate_id, e);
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
                        if let Err(e) = check_result_tx
                            .send(CheckResultMessage::UpsertInterface(interface_msg))
                            .await
                        {
                            tracing::error!("Failed to send interface upsert: {}", e);
                        }
                    }
                }
                Ok(Err(e)) => {
                    tracing::error!("Interface discovery failed: {}", e);
                }
                Err(e) => {
                    tracing::error!("Interface discovery task failed: {}", e);
                }
            }

            match routes_result {
                Ok(Ok(routes)) => {
                    for route in routes {
                        // Send route upsert through writer actor
                        let route_msg = UpsertRouteMessage {
                            id: format!("{}|{}", route.destination, route.interface),
                            destination: route.destination.clone(),
                            gateway: route.gateway.clone(),
                            interface: route.interface.clone(),
                            metric: route.metric.map(|v| v as i64),
                            mask: route.mask.clone(),
                            family: "ipv4".to_string(),
                            last_seen: now_str.clone(),
                            created_at: now_str.clone(),
                            updated_at: now_str.clone(),
                        };
                        if let Err(e) = check_result_tx
                            .send(CheckResultMessage::UpsertRoute(route_msg))
                            .await
                        {
                            tracing::error!("Failed to send route upsert: {}", e);
                        }
                    }
                }
                Ok(Err(e)) => {
                    tracing::error!("Route discovery failed: {}", e);
                }
                Err(e) => {
                    tracing::error!("Route discovery task failed: {}", e);
                }
            }

            Ok(())
        })
    }
}

/// Create the discovery persist task
pub fn create_discovery_persist_task(
    storage: Arc<Storage>,
    check_result_tx: mpsc::Sender<CheckResultMessage>,
    discovery_source: Arc<dyn DiscoverySource>,
) -> Arc<dyn Fn() -> BoxFuture<'static, Result<()>> + Send + Sync> {
    let task = DiscoveryPersistTask {
        storage,
        check_result_tx,
        discovery_source,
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

impl Probe {
    fn new(check: &SyntheticCheck) -> std::result::Result<Self, String> {
        let host = check.target.clone();
        let timeout_ms = check.timeout_ms.unwrap_or(5000);
        let http = |scheme: &str| {
            Self::Http(HttpCheck {
                url: format!("{scheme}://{host}"),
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
                timeout_ms: check.timeout_ms.unwrap_or(2000),
            },
        })
    }

    async fn run(
        &self,
        policy: &SsrfPolicy,
    ) -> (HealthCheckResult, CheckPhases, Option<PingQuality>) {
        let (res, phases) = match self {
            Self::Http(check) => {
                let (res, timings) = run_http_check(policy, check).await;
                (res, timings.phases)
            }
            Self::Dns(check) => run_dns_check(policy, check).await,
            Self::Tcp(check) => run_tcp_check(Some(policy), check).await,
            Self::Tls(check) => run_tls_check(policy, check).await,
            Self::Icmp {
                target,
                count,
                timeout_ms,
            } => {
                let (res, quality) =
                    run_icmp_check(Some(policy), target, *count, *timeout_ms).await;
                return (res, CheckPhases::default(), quality);
            }
        };
        (res, phases, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
