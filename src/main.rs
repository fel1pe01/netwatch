use anyhow::{Context, Result};
use axum::{routing::get, Router};
use chrono::Utc;
use clap::{Parser, Subcommand};
use netwatch::alerts::{AlertEngine, AlertEngineConfig};
use netwatch::anomaly::{AnomalyConfig as AnomalyDetectorConfig, AnomalyDetector};
use netwatch::api::{router as api_router, AppState};
use netwatch::auth::AuthState;
use netwatch::capacity_planning::{CapacityConfig, CapacityPlanner};
use netwatch::config::Config;
use netwatch::discovery::interfaces::discover_interfaces;
use netwatch::discovery::routing::discover_routes;
use netwatch::events::EventBus;
use netwatch::incidents::{IncidentEngine, IncidentStore};
use netwatch::logging::init_logging;
use netwatch::metrics::AppMetrics;
use netwatch::monitoring::metrics::{
    HEALTH_CHECK_FAILURES_TOTAL, HEALTH_CHECK_LATENCY_SECONDS, HEALTH_CHECK_TOTAL,
};
use netwatch::monitoring::{check_tcp, ping, HealthCheckResult};
use netwatch::monitoring_jobs::register_monitoring_jobs;
use netwatch::notifications::NotificationManager;
use netwatch::rate_limit::RateLimiter;
use netwatch::scheduler::Scheduler;
use netwatch::service::ServiceStore;
use netwatch::ssrf::SsrfState;
use netwatch::storage::{
    prune_absent_inventory, prune_old_data, CheckResultMessage, CheckResultWriter, Storage,
};
use netwatch::telegram_bot::TelegramBot;
use netwatch::telegram_config;
use netwatch::topology_builder::TopologyBuilder;
use netwatch::topology_store::TopologyStore;
use serde_json::to_string;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::signal;
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// Netwatch CLI
#[derive(Parser)]
#[command(name = "netwatch", version, about = "Netwatch network monitoring tool")]
struct Cli {
    #[arg(long, value_name = "PATH", help = "Path to configuration file")]
    config: Option<PathBuf>,
    #[clap(subcommand)]
    command: Option<NetwatchCommand>,
}
#[derive(Subcommand)]
enum NetwatchCommand {
    Discover {
        #[clap(subcommand)]
        kind: DiscoverKind,
    },
    #[command(name = "monitor")]
    Monitor {
        #[clap(subcommand)]
        kind: MonitorKind,
    },
    #[command(name = "capacity")]
    Capacity {
        #[clap(subcommand)]
        kind: CapacityKind,
    },
    #[command(name = "incident")]
    Incident {
        #[clap(subcommand)]
        kind: IncidentKind,
    },
    /// Capture packets into a file with tcpdump, only their headers unless --payload is given.
    /// Needs the privileges tcpdump needs (root or CAP_NET_RAW); Ctrl+C ends it early
    #[command(name = "capture")]
    Capture(CaptureArgs),
}
#[derive(clap::Args)]
struct CaptureArgs {
    /// Interface to capture on
    #[arg(long)]
    interface: String,
    /// How long, 1-600
    #[arg(long)]
    seconds: u64,
    /// pcap file to create; one that exists is not overwritten
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
    /// Stop when the file reaches this size
    #[arg(long, default_value_t = netwatch::capture::DEFAULT_MAX_BYTES)]
    max_bytes: u64,
    /// Only packets from or to this address
    #[arg(long)]
    host: Option<std::net::IpAddr>,
    /// Only packets from or to this port
    #[arg(long)]
    port: Option<u16>,
    /// Only tcp, udp, icmp, icmp6 or arp
    #[arg(long)]
    protocol: Option<netwatch::capture::Protocol>,
    /// Keep the content of the packets too
    #[arg(long)]
    payload: bool,
}
#[derive(Subcommand)]
enum DiscoverKind {
    /// Perform local passive discovery
    Local,
}
#[derive(Subcommand)]
enum MonitorKind {
    Ping {
        target: String,
        /// Send 2-20 echo requests and report packet loss and jitter
        #[arg(long)]
        count: Option<u32>,
    },
    Tcp {
        host: String,
        port: u16,
    },
}
#[derive(Subcommand)]
enum IncidentKind {
    /// Build a reproducible incident report (markdown or json) from persisted data
    Report {
        /// Incident id (see GET /api/v1/incidents)
        id: String,
        #[arg(long, default_value = "markdown")]
        format: String,
        /// Minutes of baseline measurements before the incident opened
        #[arg(long, default_value_t = 30)]
        before_minutes: i64,
        /// Minutes of measurements after the incident was resolved
        #[arg(long, default_value_t = 15)]
        after_minutes: i64,
    },
}
#[derive(Subcommand)]
enum CapacityKind {
    /// Generate capacity planning report
    Report {
        #[arg(long, default_value = "markdown")]
        format: String,
    },
}

/// Run service checks for all services due for checking. Every probe goes
/// through the SSRF policy, like the synthetic checks.
async fn run_service_checks(
    service_store: &ServiceStore,
    event_bus: &Arc<EventBus>,
    ssrf_policy: &netwatch::ssrf::SsrfPolicy,
) -> Result<()> {
    use netwatch::events::{CheckEvidence, EntityType};
    use netwatch::monitoring::metrics::{
        HEALTH_CHECK_FAILURES_TOTAL, HEALTH_CHECK_LATENCY_SECONDS, HEALTH_CHECK_TOTAL,
    };
    use netwatch::monitoring::HealthCheckResult;

    let services = service_store.get_due_for_check().await?;

    for service in services {
        // Determine check type based on protocol
        let (res, proto) = match service.protocol.as_str() {
            "http" | "https" => {
                // The device id is the host to probe, as for the tcp and icmp services.
                // Until 2026-12-23 the URL used "device-<id>", a name that never resolved.
                let host = match service.device_id.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V6(ip)) => format!("[{ip}]"),
                    _ => service.device_id.clone(),
                };
                let url = format!("{}://{}:{}/", service.protocol, host, service.port);
                let res = netwatch::monitoring::http::check_http_with_ssrf(
                    ssrf_policy,
                    &url,
                    5000,
                    Some(200),
                    None,
                    None,
                )
                .await;
                (res, service.protocol.clone())
            }
            "tcp" => {
                // For TCP services, we need the host/IP
                // This would require looking up the device
                let timeout = 5000;
                let res = netwatch::monitoring::tcp::check_tcp_with_ssrf(
                    ssrf_policy,
                    &service.device_id,
                    service.port as u16,
                    timeout,
                )
                .await
                .unwrap_or_else(|e| HealthCheckResult {
                    target: format!("{}:{}", service.device_id, service.port),
                    protocol: "tcp".to_string(),
                    timestamp: Utc::now(),
                    success: false,
                    latency_ms: None,
                    error: Some(e.to_string()),
                    observed_at: Utc::now(),
                    timeout_ms: timeout,
                    evidence: "tcp_probe".to_string(),
                });
                (res, "tcp".to_string())
            }
            "icmp" => {
                let timeout = 5000;
                let res = netwatch::monitoring::icmp::ping_with_ssrf(
                    ssrf_policy,
                    &service.device_id,
                    timeout,
                )
                .await
                .unwrap_or_else(|e| HealthCheckResult {
                    target: service.device_id.clone(),
                    protocol: "icmp".to_string(),
                    timestamp: Utc::now(),
                    success: false,
                    latency_ms: None,
                    error: Some(e.to_string()),
                    observed_at: Utc::now(),
                    timeout_ms: timeout,
                    evidence: "icmp".to_string(),
                });
                (res, "icmp".to_string())
            }
            _ => {
                tracing::warn!("Unknown service protocol: {}", service.protocol);
                continue;
            }
        };

        // Record metrics
        HEALTH_CHECK_TOTAL.with_label_values(&[&proto]).inc();
        if !res.success {
            HEALTH_CHECK_FAILURES_TOTAL
                .with_label_values(&[&proto])
                .inc();
        }
        if let Some(latency) = res.latency_ms {
            let latency_seconds = latency as f64 / 1000.0;
            HEALTH_CHECK_LATENCY_SECONDS
                .with_label_values(&[&proto])
                .observe(latency_seconds);
        }

        // Update service status
        service_store
            .update_check_result(&service.id, res.success, res.latency_ms.map(|v| v as i64))
            .await?;

        // Emit check completed/failed event
        let check_evidence = CheckEvidence {
            target: res.target.clone(),
            protocol: res.protocol.clone(),
            success: res.success,
            latency_ms: res.latency_ms,
            error: res.error.clone(),
        };
        if let Err(e) = event_bus
            .emit_check_completed(service.id.clone(), EntityType::Service, check_evidence)
            .await
        {
            tracing::error!("Failed to emit service check event: {}", e);
        }
    }

    Ok(())
}

/// `netwatch capture`: prints the outcome as JSON and leaves no file when it fails.
async fn run_capture(args: CaptureArgs, tcpdump: &std::path::Path) -> Result<()> {
    use netwatch::capture::{capture, create_private, CaptureRequest, Filter};
    let request = CaptureRequest {
        interface: args.interface,
        filter: Filter {
            host: args.host,
            port: args.port,
            protocol: args.protocol,
        },
        seconds: args.seconds,
        max_bytes: args.max_bytes,
        payload: args.payload,
    };
    let file = create_private(&args.output)
        .with_context(|| format!("cannot create {}", args.output.display()))?;
    let stop = CancellationToken::new();
    let interrupted = stop.clone();
    tokio::spawn(async move {
        shutdown_requested().await;
        interrupted.cancel();
    });
    match capture(tcpdump, &request, file, &stop).await {
        Ok(captured) => {
            let mut body = serde_json::to_value(&captured)?;
            body["output"] = args.output.display().to_string().into();
            body["payload"] = request.payload.into();
            println!("{}", to_string(&body)?);
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&args.output);
            Err(e.into())
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Load .env file early to make environment variables available for config
    netwatch::config::load_env_file();

    // Parse CLI
    let cli = Cli::parse();

    // Load configuration
    let mut config = if let Some(config_path) = cli.config {
        Config::from_path(&config_path)?
    } else {
        // No YAML is read without --config; the NETWATCH_* overrides still apply.
        Config::from_env_defaults()
    };
    // NETWATCH_{GRAFANA,PROMETHEUS}_{URL,INTERNAL_URL}; invalid URLs fail startup.
    config
        .observability
        .apply_env_overrides(|key| std::env::var(key).ok());
    config.observability.validate()?;
    config.auth.validate().map_err(anyhow::Error::msg)?;
    config
        .synthetic_checks
        .validate()
        .map_err(anyhow::Error::msg)?;

    match cli.command {
        Some(NetwatchCommand::Monitor { kind }) => {
            match kind {
                MonitorKind::Ping { target, count } => {
                    if count.is_some_and(|c| !(2..=20).contains(&c)) {
                        anyhow::bail!("--count must be between 2 and 20");
                    }
                    let res = ping(&target, 2000)
                        .await
                        .unwrap_or_else(|e| HealthCheckResult {
                            target: target.clone(),
                            protocol: "icmp".to_string(),
                            timestamp: Utc::now(),
                            success: false,
                            latency_ms: None,
                            error: Some(e.to_string()),
                            observed_at: Utc::now(),
                            timeout_ms: 2000,
                            evidence: "icmp".to_string(),
                        });
                    // Record metrics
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
                    let mut body = serde_json::to_value(&res)?;
                    if let Some(count) = count {
                        match netwatch::monitoring::icmp::ping_quality(None, &target, count, 2000)
                            .await
                        {
                            Ok(q) => body["quality"] = serde_json::to_value(q)?,
                            Err(e) => {
                                body["quality_error"] = serde_json::Value::String(e.to_string())
                            }
                        }
                    }
                    println!("{}", to_string(&body)?);
                }
                MonitorKind::Tcp { host, port } => {
                    let res =
                        check_tcp(&host, port, 2000)
                            .await
                            .unwrap_or_else(|e| HealthCheckResult {
                                target: format!("{}:{}", host, port),
                                protocol: "tcp".to_string(),
                                timestamp: Utc::now(),
                                success: false,
                                latency_ms: None,
                                error: Some(e.to_string()),
                                observed_at: Utc::now(),
                                timeout_ms: 2000,
                                evidence: "tcp_probe".to_string(),
                            });
                    // Record metrics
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
                    println!("{}", to_string(&res)?);
                }
            }
            return Ok(());
        }
        Some(NetwatchCommand::Discover { kind }) => {
            match kind {
                DiscoverKind::Local => {
                    let interfaces = discover_interfaces().await.unwrap_or_default();
                    let routes = discover_routes().await.unwrap_or_default();
                    println!("Discovered {} interfaces:", interfaces.len());
                    for iface in interfaces {
                        println!(
                            "  - name: {}, state: {}, ip4: {}, ip6: {}, mac: {}, mtu: {}",
                            iface.name,
                            iface.oper_state.unwrap_or_else(|| "unknown".to_string()),
                            iface.ipv4.unwrap_or_else(|| "none".to_string()),
                            iface.ipv6.unwrap_or_else(|| "none".to_string()),
                            iface.mac.unwrap_or_else(|| "none".to_string()),
                            iface.mtu.unwrap_or(0)
                        );
                    }
                    println!("Discovered {} routes:", routes.len());
                    for rt in routes {
                        println!(
                            "  - dest: {}, via: {}, dev: {}, metric: {}, mask: {}",
                            rt.destination,
                            rt.gateway.unwrap_or_else(|| "none".to_string()),
                            rt.interface,
                            rt.metric.map_or("none".to_string(), |m| m.to_string()),
                            rt.mask.unwrap_or_else(|| "none".to_string())
                        );
                    }
                }
            }
            return Ok(());
        }
        Some(NetwatchCommand::Capacity { kind }) => match kind {
            CapacityKind::Report { format } => {
                // Same database as `serve` with this config; never create an empty one.
                if !std::path::Path::new(&config.storage.path).exists() {
                    anyhow::bail!(
                        "database not found at {} (use --config or NETWATCH_STORAGE_PATH)",
                        config.storage.path
                    );
                }
                let storage = Storage::connect(&config.storage.path).await?;
                let config = CapacityConfig::default();
                let mut planner = CapacityPlanner::new(Arc::new(storage), config);
                let report = planner.analyze_capacity().await?;

                match format.as_str() {
                    "json" => println!("{}", report.to_json()?),
                    _ => println!("{}", report.to_markdown()),
                }
                return Ok(());
            }
        },
        Some(NetwatchCommand::Incident { kind }) => match kind {
            IncidentKind::Report {
                id,
                format,
                before_minutes,
                after_minutes,
            } => {
                if format != "markdown" && format != "json" {
                    anyhow::bail!("--format must be 'markdown' or 'json'");
                }
                if !(0..=1440).contains(&before_minutes) || !(0..=1440).contains(&after_minutes) {
                    anyhow::bail!("--before-minutes/--after-minutes must be between 0 and 1440");
                }
                if !std::path::Path::new(&config.storage.path).exists() {
                    anyhow::bail!(
                        "database not found at {} (use --config or NETWATCH_STORAGE_PATH)",
                        config.storage.path
                    );
                }
                let storage = Storage::connect(&config.storage.path).await?;
                let options = netwatch::incident_report::ReportOptions {
                    before: chrono::Duration::minutes(before_minutes),
                    after: chrono::Duration::minutes(after_minutes),
                    labels: netwatch::silences::EntityLabels::from_config(&config),
                };
                let report = netwatch::incident_report::build_report(
                    &storage,
                    &id,
                    &options,
                    chrono::Utc::now(),
                )
                .await?;
                if format == "json" {
                    println!("{}", report.to_json()?);
                } else {
                    println!("{}", report.to_markdown());
                }
                return Ok(());
            }
        },
        Some(NetwatchCommand::Capture(args)) => {
            return run_capture(args, &config.capture.tcpdump_path).await;
        }
        None => {
            // Server mode handled below
        }
    }

    // Initialize logging from config
    init_logging(&config.logging.level).context("failed to install the tracing subscriber")?;
    config.slo.validate()?;
    config.snmp.validate()?;
    config.rate_limit.validate()?;
    config.telegram.validate().map_err(anyhow::Error::msg)?;
    if config.telegram.api_base() != netwatch::telegram_bot::TELEGRAM_API_BASE {
        tracing::info!(
            "Telegram Bot API base URL: {} (telegram.api_base_url)",
            config.telegram.api_base()
        );
    }

    config.upstream.validate().map_err(anyhow::Error::msg)?;
    config.collector.validate().map_err(anyhow::Error::msg)?;
    config.flows.validate().map_err(anyhow::Error::msg)?;
    config.capture.validate().map_err(anyhow::Error::msg)?;
    if config.capture.enabled && !config.auth.enabled {
        anyhow::bail!("capture.enabled requires auth.enabled: only administrators may capture");
    }
    if config.collector.enabled && !config.auth.enabled {
        anyhow::bail!(
            "collector.enabled requires auth.enabled: agents are identified by their token"
        );
    }

    // Initialize storage
    let busy_timeout_ms = config.storage.busy_timeout_ms.unwrap_or(5000);
    let storage = Storage::connect_with_options(&config.storage.path, busy_timeout_ms).await?;
    let storage = Arc::new(storage);

    // Multi-site agent (upstream.enabled). A missing token or a certificate that does not
    // load stops the startup: an agent that cannot report must not look healthy.
    let forwarder = if config.upstream.enabled {
        let token = std::env::var(netwatch::upstream::TOKEN_ENV).unwrap_or_default();
        let forwarder = netwatch::upstream::Forwarder::new(
            &config.upstream,
            token,
            storage.pool.clone(),
            netwatch::upstream::config_hash(&config),
        )
        .context("Failed to set up the multi-site agent (upstream)")?;
        Some(forwarder)
    } else {
        None
    };

    // Initialize topology store
    let topology_store = TopologyStore::new(storage.pool.clone());
    let topology_store = Arc::new(topology_store);

    // Initialize topology builder
    let topology_builder = TopologyBuilder::new(topology_store.clone()).with_services(
        netwatch::topology_builder::ServiceSpec::from_checks(&config.synthetic_checks.checks),
    );

    // Initialize anomaly detector
    let anomaly_config: AnomalyDetectorConfig = config.anomaly.clone().into();
    let anomaly_detector = AnomalyDetector::new(storage.clone(), anomaly_config);
    let anomaly_detector = Arc::new(tokio::sync::Mutex::new(anomaly_detector));

    // Initialize capacity planner
    let capacity_config = CapacityConfig::default();
    let capacity_planner = CapacityPlanner::new(storage.clone(), capacity_config);
    let capacity_planner = Arc::new(tokio::sync::Mutex::new(capacity_planner));

    // Initialize SNMP collector

    // Initialize event bus
    let event_bus = Arc::new(EventBus::new());

    // Initialize Telegram notifier
    let mut notification_manager = NotificationManager::new();
    // Initialize centralized Telegram config from environment variables
    let _ = telegram_config::init_telegram_config();
    // Initialize notifier if configured and enabled in config
    if config.telegram.enabled {
        notification_manager.init_telegram(
            telegram_config::get_telegram_config().clone(),
            config.telegram.clone(),
        );
    }
    let notification_manager = Arc::new(notification_manager);

    // Initialize incident store and engine
    let incident_store = Arc::new(IncidentStore::new(storage.pool.clone()));

    // Initialize app_metrics early for Telegram bot
    let app_metrics = Arc::new(AppMetrics::new());

    // Initialize Telegram bot for commands
    let bot_shutdown = CancellationToken::new();
    let telegram_bot = if config.telegram_bot.commands_enabled
        && !config.telegram_bot.bot_token.is_empty()
        && !config.telegram_bot.chat_id.is_empty()
    {
        Some(TelegramBot::with_base_url(
            config.telegram.api_base(),
            storage.clone(),
            incident_store.clone(),
            app_metrics.clone(),
            config.telegram_bot.clone(),
            bot_shutdown.clone(),
        )?)
    } else {
        if config.telegram_bot.commands_enabled {
            warn!("telegram_bot: commands_enabled=true but TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not set; bot will not start");
        }
        None
    };

    let incident_engine = IncidentEngine::new(incident_store.clone(), event_bus.subscribe(), 300)
        .with_topology_store(topology_store.clone())
        .with_silence_store(Arc::new(netwatch::silences::SilenceStore::new(
            storage.pool.clone(),
        )))
        .with_entity_labels(Arc::new(netwatch::silences::EntityLabels::from_config(
            &config,
        )))
        .with_notification_manager(notification_manager.clone());

    // Initialize service store
    let service_store = Arc::new(ServiceStore::new(storage.pool.clone()));

    // Initialize alert engine
    let alert_config: AlertEngineConfig = config.alert.clone().into();
    let alert_engine = Arc::new(tokio::sync::Mutex::new(AlertEngine::new(
        storage.clone(),
        event_bus.clone(),
        alert_config,
    )));

    // Initialize scheduler
    let mut scheduler = Scheduler::new(config.scheduler.concurrency);

    // Initialize SSRF state (needed for monitoring jobs)
    let ssrf_state =
        Arc::new(SsrfState::new(config.ssrf.clone()).context("Failed to create SSRF state")?);
    let ssrf_policy = Arc::new((*ssrf_state.policy()).clone());

    // Initialize CheckResultWriter actor (single writer for check_results and events_v2)
    let (check_result_writer, check_result_tx) = CheckResultWriter::new(storage.pool.clone(), 1000);
    let check_result_writer = check_result_writer.with_outbox(config.upstream.enabled);
    let check_result_writer_handle = tokio::spawn(async move {
        check_result_writer.run().await;
    });

    // Persist every bus event in events_v2 (history for /api/v1/events and incident reports)
    let event_recorder_handle = tokio::spawn(netwatch::event_recorder::run(
        event_bus.subscribe(),
        check_result_tx.clone(),
    ));

    // Register health check jobs from config
    register_monitoring_jobs(
        &mut scheduler,
        storage.clone(),
        event_bus.clone(),
        check_result_tx.clone(),
        &config,
        ssrf_policy.clone(),
    )
    .await?;

    // Register retention pruning job
    let check_results_retention_days = config.scheduler.check_results_retention_days.unwrap_or(30);
    let events_retention_days = config.scheduler.events_retention_days.unwrap_or(90);
    let prune_interval =
        Duration::from_secs(config.scheduler.retention_prune_interval.unwrap_or(3600));
    let prune_storage = storage.clone();
    let collector = config.collector.clone();
    let flows_retention_days = config.flows.retention_days;
    let job = netwatch::scheduler::Job {
        name: "retention_prune".to_string(),
        interval: prune_interval,
        task: Arc::new(move || {
            let storage = prune_storage.clone();
            let check_results_retention_days = check_results_retention_days;
            let events_retention_days = events_retention_days;
            let inventory_retention_days = config.scheduler.inventory_retention_days.unwrap_or(30);
            let keep_remote_since = collector.keep_since(Utc::now());
            Box::pin(async move {
                tracing::info!("Running retention pruning...");
                if let Err(e) = prune_old_data(
                    &storage.pool,
                    check_results_retention_days,
                    events_retention_days,
                )
                .await
                {
                    tracing::error!("Retention pruning failed: {}", e);
                }
                // Prune absent inventory
                if let Err(e) =
                    prune_absent_inventory(&storage.pool, inventory_retention_days).await
                {
                    tracing::error!("Absent inventory pruning failed: {}", e);
                }
                // Results and events of remote agents (collector.retention_days)
                if let Err(e) = netwatch::multisite::prune(&storage.pool, keep_remote_since).await {
                    tracing::error!("Pruning of remote results failed: {}", e);
                }
                if let Err(e) = netwatch::flows::prune(
                    &storage.pool,
                    Utc::now(),
                    flows_retention_days,
                    events_retention_days,
                )
                .await
                {
                    tracing::error!("Pruning of flow records failed: {}", e);
                }
                if let Err(e) =
                    netwatch::capture::prune(&storage.pool, Utc::now(), events_retention_days).await
                {
                    tracing::error!("Pruning of captures failed: {}", e);
                }
                Ok(())
            })
        }),
    };
    scheduler.add_job(job);

    // Capture files go when their time comes, also if captures have been turned off since
    if config.capture.enabled || config.capture.directory.exists() {
        let storage = storage.clone();
        let capture = Arc::new(config.capture.clone());
        scheduler.add_job(netwatch::scheduler::Job {
            name: "capture_expiry".to_string(),
            interval: Duration::from_secs(60),
            task: Arc::new(move || {
                let storage = storage.clone();
                let capture = capture.clone();
                Box::pin(async move {
                    netwatch::capture::expire(&capture, &storage.pool, Utc::now()).await
                })
            }),
        });
    }

    // Register topology discovery job: incremental reconciliation; a snapshot and a
    // topology_changed event (event history, incident reports) only on change.
    if config.discovery.enabled && config.discovery.interval > 0 {
        let topology_builder = topology_builder.clone();
        let interval = Duration::from_secs(config.discovery.interval);
        let bus = event_bus.clone();
        let job = netwatch::scheduler::Job {
            name: "topology_discovery".to_string(),
            interval,
            task: {
                let builder = topology_builder.clone();
                Arc::new(move || {
                    let builder = builder.clone();
                    let bus = bus.clone();
                    Box::pin(async move {
                        match builder.build_from_discovery().await {
                            Ok(outcome) if outcome.changed() => {
                                tracing::info!(
                                    "Topology changed: +{} -{} ~{} nodes, +{} -{} edges",
                                    outcome.diff.added_nodes.len(),
                                    outcome.diff.removed_nodes.len(),
                                    outcome.diff.changed_nodes.len(),
                                    outcome.diff.added_edges.len(),
                                    outcome.diff.removed_edges.len()
                                );
                                if let Err(e) = bus.emit(outcome.to_event()).await {
                                    tracing::warn!("Topology change event not published: {}", e);
                                }
                            }
                            Ok(_) => {}
                            Err(e) => tracing::error!("Topology discovery failed: {}", e),
                        }
                        Ok(())
                    })
                })
            },
        };
        scheduler.add_job(job);
    }

    // Gauges derived from persisted state (incidents, silences, SNMP, latest checks)
    netwatch::state_metrics::init();
    netwatch::metrics::init_operational_metrics();
    {
        let pool = storage.pool.clone();
        let stale_after = config
            .collector
            .enabled
            .then(|| config.collector.stale_after());
        scheduler.add_job(netwatch::scheduler::Job {
            name: "state_metrics".to_string(),
            interval: Duration::from_secs(30),
            task: Arc::new(move || {
                let pool = pool.clone();
                Box::pin(async move {
                    if let Err(e) = netwatch::state_metrics::refresh(&pool).await {
                        tracing::error!("State metrics refresh failed: {}", e);
                    }
                    if let Some(stale_after) = stale_after {
                        if let Err(e) =
                            netwatch::multisite::refresh_metrics(&pool, Utc::now(), stale_after)
                                .await
                        {
                            tracing::error!("Agent metrics refresh failed: {}", e);
                        }
                    }
                    Ok(())
                })
            }),
        });
    }

    // Register SNMP polling jobs (one per configured target)
    let snmp_poller = netwatch::snmp_jobs::register_snmp_jobs(
        &mut scheduler,
        storage.clone(),
        event_bus.clone(),
        check_result_tx.clone(),
        &config,
        ssrf_policy.clone(),
    )
    .await?;

    // SNMP traps and informs (snmp.traps.enabled). Like a TLS certificate that does not load,
    // a listener that cannot bind stops the startup instead of running without it.
    let receivers_shutdown = CancellationToken::new();
    let mut receiver_handles = Vec::new();
    if config.snmp.traps.enabled {
        let (link_tx, link_rx) = tokio::sync::mpsc::channel(64);
        let receiver = netwatch::snmp_traps::TrapReceiver::bind(
            &config.snmp,
            storage.pool.clone(),
            event_bus.clone(),
            snmp_poller.is_some().then_some(link_tx),
        )
        .await
        .context("Failed to start the SNMP trap receiver (snmp.traps)")?;
        tracing::info!(
            "Receiving SNMP traps and informs on udp://{}",
            receiver.local_addr()
        );
        receiver_handles.push(tokio::spawn(receiver.run(receivers_shutdown.clone())));
        if let Some(poller) = snmp_poller {
            receiver_handles.push(netwatch::snmp_jobs::spawn_trap_directed_polls(
                poller,
                config.snmp.targets.clone(),
                link_rx,
                receivers_shutdown.clone(),
            ));
        }
    }

    // NetFlow and IPFIX (flows.enabled)
    if config.flows.enabled {
        let collector = netwatch::flows::FlowCollector::bind(
            &config.flows,
            storage.pool.clone(),
            event_bus.clone(),
        )
        .await
        .context("Failed to start the flow collector (flows)")?;
        tracing::info!(
            "Receiving NetFlow and IPFIX on udp://{}",
            collector.local_addr()?
        );
        receiver_handles.push(tokio::spawn(collector.run(receivers_shutdown.clone())));
    }

    // Packet captures (capture.enabled)
    let captures = if config.capture.enabled {
        let captures = netwatch::capture::Captures::open(
            &config.capture,
            storage.pool.clone(),
            event_bus.clone(),
        )
        .await
        .context("Failed to prepare packet captures (capture)")?;
        let (ending, shutdown) = (captures.clone(), receivers_shutdown.clone());
        receiver_handles.push(tokio::spawn(async move {
            shutdown.cancelled().await;
            ending.shutdown().await;
        }));
        Some(captures)
    } else {
        None
    };

    // Register anomaly detection job
    if config.anomaly.enabled.unwrap_or(true) {
        let anomaly_detector = anomaly_detector.clone();
        let event_bus = event_bus.clone();
        let interval = Duration::from_secs(config.anomaly.interval.unwrap_or(300));
        let job = netwatch::scheduler::Job {
            name: "anomaly_detection".to_string(),
            interval,
            task: Arc::new(move || {
                let anomaly_detector = anomaly_detector.clone();
                let event_bus = event_bus.clone();
                Box::pin(async move {
                    tracing::info!("Running anomaly detection analysis...");
                    let mut detector = anomaly_detector.lock().await;
                    if let Err(e) = detector.analyze_and_emit(&event_bus).await {
                        tracing::error!("Anomaly detection failed: {}", e);
                    }
                    Ok(())
                })
            }),
        };
        scheduler.add_job(job);
    }

    // Register SLO burn-rate job
    if config.slo.enabled && !config.slo.objectives.is_empty() {
        let monitor = Arc::new(tokio::sync::Mutex::new(
            netwatch::slo::SloMonitor::new(storage.pool.clone(), event_bus.clone())
                .with_labels(netwatch::silences::EntityLabels::from_config(&config)),
        ));
        let objectives = Arc::new(config.slo.objectives.clone());
        let job = netwatch::scheduler::Job {
            name: "slo_burn_rate".to_string(),
            interval: Duration::from_secs(config.slo.interval),
            task: Arc::new(move || {
                let monitor = monitor.clone();
                let objectives = objectives.clone();
                Box::pin(async move {
                    if let Err(e) = monitor.lock().await.evaluate(&objectives, Utc::now()).await {
                        tracing::error!("SLO burn-rate evaluation failed: {}", e);
                    }
                    Ok(())
                })
            }),
        };
        scheduler.add_job(job);
    }

    // Register capacity planning job
    if config.capacity.enabled.unwrap_or(true) {
        let capacity_planner = capacity_planner.clone();
        let interval = Duration::from_secs(config.capacity.interval.unwrap_or(3600));
        let job = netwatch::scheduler::Job {
            name: "capacity_planning".to_string(),
            interval,
            task: Arc::new(move || {
                let capacity_planner = capacity_planner.clone();
                Box::pin(async move {
                    tracing::info!("Running capacity planning analysis...");
                    let mut planner = capacity_planner.lock().await;
                    if let Err(e) = planner.analyze_capacity().await {
                        tracing::error!("Capacity planning failed: {}", e);
                    }
                    Ok(())
                })
            }),
        };
        scheduler.add_job(job);
    }

    // Register service check job
    if config.synthetic_checks.enabled.unwrap_or(true) {
        let service_store = service_store.clone();
        let event_bus = event_bus.clone();
        let ssrf_policy = ssrf_policy.clone();
        let interval = Duration::from_secs(config.synthetic_checks.interval.unwrap_or(60));
        let job = netwatch::scheduler::Job {
            name: "service_check".to_string(),
            interval,
            task: Arc::new(move || {
                let service_store = service_store.clone();
                let event_bus = event_bus.clone();
                let ssrf_policy = ssrf_policy.clone();
                Box::pin(async move {
                    tracing::info!("Running service checks...");
                    if let Err(e) =
                        run_service_checks(&service_store, &event_bus, &ssrf_policy).await
                    {
                        tracing::error!("Service checks failed: {}", e);
                    }
                    Ok(())
                })
            }),
        };
        scheduler.add_job(job);
    }

    // Register alert evaluation job
    if config.alert.enabled.unwrap_or(true) {
        let alert_engine = alert_engine.clone();
        let interval = Duration::from_secs(config.alert.interval.unwrap_or(60));
        let job = netwatch::scheduler::Job {
            name: "alert_evaluation".to_string(),
            interval,
            task: Arc::new(move || {
                let alert_engine = alert_engine.clone();
                Box::pin(async move {
                    tracing::info!("Running alert evaluation...");
                    let mut engine = alert_engine.lock().await;
                    if let Err(e) = engine.run_evaluation().await {
                        tracing::error!("Alert evaluation failed: {}", e);
                    }
                    Ok(())
                })
            }),
        };
        scheduler.add_job(job);
    }

    // Send this agent's results, events and topology to the central
    let upstream_shutdown = CancellationToken::new();
    let upstream_handle = forwarder.map(|f| tokio::spawn(f.run(upstream_shutdown.clone())));

    // Start scheduler in background
    let scheduler_handle = tokio::spawn(async move {
        if let Err(e) = scheduler.run().await {
            tracing::error!("Scheduler error: {}", e);
        }
    });

    // Start incident engine in background
    let incident_engine_handle = tokio::spawn(async move {
        if let Err(e) = incident_engine.run().await {
            tracing::error!("Incident engine error: {}", e);
        }
    });

    // Start Telegram bot in background
    let telegram_bot_handle = if let Some(mut bot) = telegram_bot {
        let handle = tokio::spawn(async move {
            if let Err(e) = bot.run().await {
                tracing::error!("Telegram bot error: {}", e);
            }
        });
        Some(handle)
    } else {
        None
    };

    // Initialize auth state
    let auth_state = Arc::new(AuthState::new(config.auth.clone()));

    // Initialize rate limiter
    let rate_limiter = Arc::new(RateLimiter::new(config.rate_limit.clone()));

    // Start HTTP server
    let addr: SocketAddr = config.agent.listen.parse()?;

    let uptime = app_metrics.uptime.clone();
    let start_time = app_metrics.start_time;

    let app_state = AppState::new(
        storage.clone(),
        ssrf_state.clone(),
        auth_state.clone(),
        rate_limiter.clone(),
        config.clone().into(),
    )
    .with_telegram(notification_manager.telegram_notifier())
    .with_notifications(Some(notification_manager.clone()))
    .with_captures(captures);

    let app = api_router(app_state).merge(Router::new().route(
        "/metrics",
        get(move || AppMetrics::metrics_handler(uptime.clone(), start_time)),
    ));

    // TLS (tls.enabled): any problem loading the certificate or key stops the
    // startup; there is no fallback to plain HTTP.
    let tls = config
        .tls
        .load_server_config()
        .context("Failed to load TLS configuration")?
        .map(netwatch::server::TlsReloader::new);

    let listener = TcpListener::bind(addr).await?;
    println!(
        "Running netwatch on {}://{}",
        if tls.is_some() { "https" } else { "http" },
        addr
    );

    let server_shutdown = CancellationToken::new();
    let server = netwatch::server::serve(listener, app, tls, server_shutdown.clone());
    tokio::select! {
        result = server => {
            result?;
        }
        _ = shutdown_requested() => {
            tracing::info!("Shutdown signal received; shutting down gracefully...");
            server_shutdown.cancel();
        }
    }

    // Stop producing new work first, then let the writer drain what is queued.
    scheduler_handle.abort();
    bot_shutdown.cancel();
    // The flow collector stores what it has of the current minute before it ends
    receivers_shutdown.cancel();
    // What the central does not have yet stays in the outbox for the next start
    upstream_shutdown.cancel();
    let receivers = futures::future::join_all(receiver_handles.into_iter().chain(upstream_handle));
    if tokio::time::timeout(RECEIVERS_STOP_TIMEOUT, receivers)
        .await
        .is_err()
    {
        tracing::warn!(
            "Receivers did not stop in time; flow records of the last minute may be lost"
        );
    }
    // Jobs already running get a moment to hand their results to the writer.
    tokio::time::sleep(Duration::from_millis(500)).await;
    incident_engine_handle.abort();
    event_recorder_handle.abort();
    // The writer processes everything sent before Shutdown (FIFO) and exits. Bounded
    // wait: if SQLite is unavailable the writer keeps retrying and would never finish.
    let flush = async {
        let _ = check_result_tx.send(CheckResultMessage::Shutdown).await;
        let _ = check_result_writer_handle.await;
    };
    if tokio::time::timeout(WRITER_FLUSH_TIMEOUT, flush)
        .await
        .is_err()
    {
        tracing::warn!(
            "Storage writer did not finish within {} s; queued writes are lost",
            WRITER_FLUSH_TIMEOUT.as_secs()
        );
    }
    // Wait for Telegram bot to finish (with timeout)
    if let Some(handle) = telegram_bot_handle {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), handle).await;
    }

    Ok(())
}

/// Upper bound, together, for the receivers (traps, flows) and the forwarder to a central.
const RECEIVERS_STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound for flushing queued writes at shutdown (Docker's default stop grace
/// period is 10 s before SIGKILL).
const WRITER_FLUSH_TIMEOUT: Duration = Duration::from_secs(8);

/// Resolves on Ctrl+C (SIGINT) or SIGTERM. `docker stop` and systemd send SIGTERM:
/// without it the process was killed after the grace period without flushing the
/// writer queue.
async fn shutdown_requested() {
    let interrupt = async {
        if let Err(e) = signal::ctrl_c().await {
            tracing::error!("Failed to listen for Ctrl+C: {}", e);
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(e) => {
                tracing::error!("Failed to listen for SIGTERM: {}", e);
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = interrupt => {}
        _ = terminate => {}
    }
}
