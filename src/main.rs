use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use netwatch::alerts::AlertEngine;
use netwatch::anomaly::AnomalyDetector;
use netwatch::api::{router as api_router, AppState};
use netwatch::assistant::Assistant;
use netwatch::auth::AuthState;
use netwatch::capacity_planning::CapacityPlanner;
use netwatch::capacity_watch::CapacityWatch;
use netwatch::config::{Config, ConfigFile};
use netwatch::discovery::interfaces::discover_interfaces;
use netwatch::discovery::neighbors::discover_neighbors;
use netwatch::discovery::routing::discover_routes;
use netwatch::discovery::source::SystemDiscoverySource;
use netwatch::events::EventBus;
use netwatch::incidents::{IncidentEngine, IncidentStore};
use netwatch::logging::init_logging;
use netwatch::metrics::AppMetrics;
use netwatch::monitoring::{run_icmp_check, run_tcp_check, TcpCheck};
use netwatch::monitoring_jobs::register_monitoring_jobs;
use netwatch::notifications::{Buttons, NotificationManager, TelegramNotifier};
use netwatch::rate_limit::RateLimiter;
use netwatch::reload::{Hangups, Reloader, Running};
use netwatch::scheduler::{all_of, Scheduler};
use netwatch::ssrf::SsrfState;
use netwatch::storage::{
    prune_absent_inventory, prune_old_data, CheckResultMessage, CheckResultWriter, Storage,
};
use netwatch::telegram_bot::digest::Digest;
use netwatch::telegram_config::{get_telegram_config, init_telegram_config};
use netwatch::topology_builder::TopologyBuilder;
use netwatch::topology_store::TopologyStore;
use netwatch::unwatched::Checked;
use serde_json::to_string;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::signal;
use tokio_util::sync::CancellationToken;

/// Netwatch CLI
#[derive(Parser)]
#[command(name = "netwatch", version, about = "Netwatch network monitoring tool")]
struct Cli {
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help = "Path to configuration file"
    )]
    config: Option<PathBuf>,
    #[clap(subcommand)]
    command: Option<NetwatchCommand>,
}
#[derive(Subcommand)]
enum NetwatchCommand {
    /// Look at the interfaces, the routes and the neighbours of this machine
    Discover {
        #[clap(subcommand)]
        kind: DiscoverKind,
    },
    /// Check a target once
    #[command(name = "monitor")]
    Monitor {
        #[clap(subcommand)]
        kind: MonitorKind,
    },
    /// See where the stored latencies are heading
    #[command(name = "capacity")]
    Capacity {
        #[clap(subcommand)]
        kind: CapacityKind,
    },
    /// Report on an incident
    #[command(name = "incident")]
    Incident {
        #[clap(subcommand)]
        kind: IncidentKind,
    },
    /// Export the graph that the server has discovered
    #[command(name = "topology")]
    Topology {
        #[clap(subcommand)]
        kind: TopologyKind,
    },
    /// Compare what the network should have with what it has
    #[command(name = "inventory")]
    Inventory {
        #[clap(subcommand)]
        kind: InventoryKind,
    },
    /// Check a configuration without starting the server
    #[command(name = "config")]
    Config {
        #[clap(subcommand)]
        kind: ConfigKind,
    },
    /// Capture packets into a file with tcpdump, only their headers unless --payload is given.
    /// Needs the privileges tcpdump needs (root or CAP_NET_RAW); Ctrl+C ends it early
    #[command(name = "capture")]
    Capture(CaptureArgs),
    /// Show the licences of netwatch and of the code that it contains
    #[command(name = "licenses")]
    Licenses,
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
    /// Send it an ICMP echo request
    Ping {
        target: String,
        /// Send 2-20 echo requests and report packet loss and jitter
        #[arg(long)]
        count: Option<u32>,
        #[command(flatten)]
        wait: Wait,
    },
    /// Connect to one of its ports
    Tcp {
        host: String,
        port: u16,
        #[command(flatten)]
        wait: Wait,
    },
}
#[derive(clap::Args)]
struct Wait {
    /// How long to wait for an answer, 1-60000
    #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u64).range(1..=60_000))]
    timeout_ms: u64,
}
#[derive(Subcommand)]
enum ConfigKind {
    /// Tell whether the server would start with the file of --config, and what in it does nothing
    Validate,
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
enum TopologyKind {
    /// Print the discovered graph, to draw it with Mermaid or Graphviz or to keep it as JSON
    Export {
        /// mermaid, dot or json
        #[arg(long, default_value = "mermaid")]
        format: String,
    },
}
#[derive(Subcommand)]
enum InventoryKind {
    /// Compare the `inventory` section of the configuration with what there is
    Drift {
        /// markdown or json
        #[arg(long, default_value = "markdown")]
        format: String,
        /// Exit with 1 when something differs
        #[arg(long)]
        exit_code: bool,
    },
    /// Print what there is now as the `inventory` section of a configuration
    Export,
}
#[derive(Subcommand)]
enum CapacityKind {
    /// Generate capacity planning report
    Report {
        #[arg(long, default_value = "markdown")]
        format: String,
    },
}

/// Whoever downloads a release gets only the program, and these texts have to go with every copy.
/// `scripts/third_party_notices.py` writes them.
fn show_licenses() -> Result<()> {
    let texts = include_bytes!("../THIRD-PARTY-NOTICES.txt");
    match std::io::stdout().write_all(texts) {
        // `head` and `less` leave when they have enough, and `print!` would panic
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        shown => Ok(shown?),
    }
}

/// What the server reads besides its configuration: the certificate of its API, if it has one, and what
/// it shows to its central, if it is an agent. Without them it does not start: there is no fallback to
/// plain HTTP, and an agent that cannot report must not look healthy.
fn credentials(config: &Config) -> Result<Option<Arc<rustls::ServerConfig>>> {
    let tls = config
        .tls
        .load_server_config()
        .context("Failed to load TLS configuration")?;
    if config.upstream.enabled {
        let token = std::env::var(netwatch::upstream::TOKEN_ENV).unwrap_or_default();
        netwatch::upstream::credentials(&config.upstream, &token)
            .context("Failed to set up the multi-site agent (upstream)")?;
    }
    Ok(tls)
}

/// Says what the server would refuse to start with, without starting it.
fn validate_config(path: &std::path::Path, file: &ConfigFile) -> Result<()> {
    for warning in file.warnings() {
        eprintln!("warning: {warning}");
    }
    file.config.validate()?;
    credentials(&file.config)?;
    println!("{}: valid", path.display());
    Ok(())
}

/// The database of the server with this configuration. A report never creates an empty one, nor
/// changes the one there is.
async fn existing_database(config: &Config) -> Result<Storage> {
    let path = &config.storage.path;
    if !std::path::Path::new(path).exists() {
        anyhow::bail!("database not found at {path} (use --config or NETWATCH_STORAGE_PATH)");
    }
    Storage::open_to_read(path).await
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
    if let Some(NetwatchCommand::Licenses) = cli.command {
        return show_licenses();
    }

    // Load configuration
    let file = match &cli.config {
        Some(path) => Config::read(path)?,
        // No YAML is read without --config; the NETWATCH_* overrides still apply.
        None => ConfigFile {
            config: Config::from_env_defaults(),
            content: yaml_serde::Value::Null,
            unknown: Vec::new(),
        },
    };
    if let Some(NetwatchCommand::Config { kind }) = &cli.command {
        let ConfigKind::Validate = kind;
        let path = cli.config.as_deref();
        return validate_config(path.context("say which file with --config")?, &file);
    }
    let warnings = file.warnings();
    let (mut config, config_file) = (file.config, file.content);
    config.observability.validate()?;
    config.auth.validate().map_err(anyhow::Error::msg)?;
    config
        .synthetic_checks
        .validate()
        .map_err(anyhow::Error::msg)?;

    match cli.command {
        Some(NetwatchCommand::Monitor { kind }) => {
            match kind {
                MonitorKind::Ping {
                    target,
                    count,
                    wait,
                } => {
                    if count.is_some_and(|c| !(2..=20).contains(&c)) {
                        anyhow::bail!("--count must be between 2 and 20");
                    }
                    let (res, quality) =
                        run_icmp_check(None, &target, count.unwrap_or(1), wait.timeout_ms).await;
                    let mut body = serde_json::to_value(&res)?;
                    if let (Some(quality), Some(_)) = (quality, count) {
                        body["quality"] = serde_json::to_value(quality)?;
                    }
                    println!("{}", to_string(&body)?);
                }
                MonitorKind::Tcp { host, port, wait } => {
                    let check = TcpCheck {
                        host,
                        port,
                        timeout_ms: wait.timeout_ms,
                        expected_banner: None,
                    };
                    let (res, _) = run_tcp_check(None, &check).await;
                    println!("{}", to_string(&res)?);
                }
            }
            return Ok(());
        }
        Some(NetwatchCommand::Discover { kind }) => {
            match kind {
                DiscoverKind::Local => {
                    // What can be read is shown, and what cannot is not passed off as empty
                    let mut failures = Vec::new();
                    let interfaces = discover_interfaces().await.unwrap_or_else(|e| {
                        failures.push(format!("interfaces: {e}"));
                        Vec::new()
                    });
                    let routes = discover_routes().await.unwrap_or_else(|e| {
                        failures.push(format!("routes: {e}"));
                        Vec::new()
                    });
                    let neighbors = discover_neighbors().await.unwrap_or_else(|e| {
                        failures.push(format!("neighbors: {e}"));
                        Vec::new()
                    });
                    println!("Discovered {} interfaces:", interfaces.len());
                    for iface in interfaces {
                        println!(
                            "  - name: {}, state: {}, ip4: {}, ip6: {}, mac: {}, mtu: {}",
                            iface.name,
                            iface.oper_state.unwrap_or_else(|| "unknown".to_string()),
                            iface.ipv4.unwrap_or_else(|| "none".to_string()),
                            iface.ipv6.unwrap_or_else(|| "none".to_string()),
                            iface.mac.unwrap_or_else(|| "none".to_string()),
                            iface.mtu.map_or("none".to_string(), |m| m.to_string())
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
                    println!("Discovered {} neighbors:", neighbors.len());
                    for n in neighbors {
                        println!(
                            "  - address: {}, mac: {}, dev: {}, seen: {}{}",
                            n.address,
                            n.mac,
                            n.interface,
                            n.seen_seconds_ago
                                .map_or("unknown".to_string(), |ago| format!("{ago} s ago")),
                            if n.router { ", router" } else { "" }
                        );
                    }
                    if !failures.is_empty() {
                        anyhow::bail!("not everything could be read: {}", failures.join("; "));
                    }
                }
            }
            return Ok(());
        }
        Some(NetwatchCommand::Capacity { kind }) => match kind {
            CapacityKind::Report { format } => {
                let storage = existing_database(&config).await?;
                let planner = CapacityPlanner::new(Arc::new(storage), config.capacity.report());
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
                let storage = existing_database(&config).await?;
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
        Some(NetwatchCommand::Topology { kind }) => match kind {
            TopologyKind::Export { format } => {
                let storage = existing_database(&config).await?;
                let store = Arc::new(TopologyStore::new(storage.pool.clone()));
                let builder = TopologyBuilder::new(store);
                let drawing = match format.as_str() {
                    "mermaid" => builder.export_mermaid().await?,
                    "dot" => builder.export_dot().await?,
                    "json" => builder.export_json().await?,
                    _ => anyhow::bail!("--format must be 'mermaid', 'dot' or 'json'"),
                };
                println!("{}", drawing.trim_end());
                return Ok(());
            }
        },
        Some(NetwatchCommand::Inventory { kind }) => {
            config
                .inventory
                .validate(&config)
                .map_err(anyhow::Error::msg)?;
            let pool = existing_database(&config).await?.pool;
            match kind {
                InventoryKind::Drift { format, exit_code } => {
                    let now = Utc::now();
                    let source = &SystemDiscoverySource;
                    let report = netwatch::drift::report(&pool, source, &config, now).await?;
                    match format.as_str() {
                        "markdown" => print!("{}", report.to_markdown()),
                        "json" => println!("{}", serde_json::to_string_pretty(&report)?),
                        _ => anyhow::bail!("--format must be 'markdown' or 'json'"),
                    }
                    if exit_code && report.differs() {
                        std::process::exit(1);
                    }
                }
                InventoryKind::Export => {
                    let export = netwatch::drift::export(&pool, &SystemDiscoverySource, &config);
                    print!("{}", export.await?);
                }
            }
            return Ok(());
        }
        Some(NetwatchCommand::Capture(args)) => {
            return run_capture(args, &config.capture.tcpdump_path).await;
        }
        // Those two have already returned, and without a command it is the server, below
        Some(NetwatchCommand::Config { .. } | NetwatchCommand::Licenses) | None => {}
    }

    // Initialize logging from config
    let log =
        init_logging(&config.logging.level).context("failed to install the tracing subscriber")?;
    // They may be why it is not valid
    for warning in warnings {
        tracing::warn!("Configuration: {warning}");
    }
    config.validate()?;
    let hangups = Hangups::listen().context("failed to listen for SIGHUP")?;
    // What can stop it goes before the database: opening it brings it up to date, and the version that
    // was running until now could not open it again. And that one may still be running
    let tls = credentials(&config)?;
    let addr = config.agent.address()?;
    let listener = netwatch::server::bind(addr).await?;
    let (traps, flows) = (&config.snmp.traps, &config.flows);
    for (enabled, option, listen) in [
        (traps.enabled, "snmp.traps.listen", &traps.listen),
        (flows.enabled, "flows.listen", &flows.listen),
    ] {
        if enabled {
            let free = netwatch::server::check_udp(listen).await;
            free.with_context(|| format!("{option} {listen}"))?;
        }
    }
    if config.capture.enabled {
        netwatch::capture::private_directory(&config.capture.directory)?;
    }
    if config.telegram.api_base() != netwatch::telegram_api::TELEGRAM_API_BASE {
        tracing::info!(
            "Telegram Bot API base URL: {} (telegram.api_base_url)",
            config.telegram.api_base()
        );
    }

    // The model that answers in the chat, if there is somebody to answer to
    let assistant = match (config.assistant.enabled, config.telegram_bot.answers()) {
        (false, _) => None,
        (true, true) => Assistant::from_env(&config.assistant).await?.map(Arc::new),
        // The warnings of the configuration have told it
        (true, false) => None,
    };

    // Initialize storage
    let busy_timeout_ms = config.storage.busy_timeout_ms.unwrap_or(5000);
    let storage = Storage::connect_with_options(&config.storage.path, busy_timeout_ms).await?;
    let storage = Arc::new(storage);

    // Multi-site agent (upstream.enabled)
    let (config_hash, hash_in_force) =
        tokio::sync::watch::channel(netwatch::upstream::config_hash(&config));
    let forwarder = if config.upstream.enabled {
        let token = std::env::var(netwatch::upstream::TOKEN_ENV).unwrap_or_default();
        let forwarder = netwatch::upstream::Forwarder::new(
            &config.upstream,
            token,
            storage.pool.clone(),
            hash_in_force,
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
    let anomaly_detector = Arc::new(
        AnomalyDetector::new(storage.clone(), config.anomaly.clone())
            .with_labels(netwatch::silences::EntityLabels::from_config(&config)),
    );

    // Initialize event bus
    let event_bus = Arc::new(EventBus::new());

    // Initialize Telegram notifier
    let mut notification_manager = NotificationManager::new();
    // Initialize centralized Telegram config from environment variables
    let _ = init_telegram_config();
    if config.telegram.enabled {
        let central = get_telegram_config().clone();
        let mut notifier = TelegramNotifier::new(central, config.telegram.clone());
        if config.telegram_bot.answers() {
            // Without a bot nobody would answer them
            notifier = notifier.with_buttons(Buttons {
                actions: config.telegram_bot.actions_enabled,
                explains: assistant.is_some(),
            });
        }
        notification_manager.set_telegram(notifier);
        notification_manager.set_storage(&storage);
    }
    let notification_manager = Arc::new(notification_manager);
    notification_manager.start();

    // Initialize incident store and engine
    let incident_store = Arc::new(IncidentStore::new(storage.pool.clone()));

    // Initialize app_metrics early for Telegram bot
    let app_metrics = Arc::new(AppMetrics::new());

    // Initialize Telegram bot for commands and buttons
    let bot_shutdown = CancellationToken::new();
    let telegram_config = Arc::new(config.clone());
    let telegram_bot = netwatch::telegram_bot::from_config(
        &telegram_config,
        &storage,
        &app_metrics,
        &notification_manager,
        assistant,
        &bot_shutdown,
    )?;

    let failures_threshold = netwatch::state_tracker::StateTrackerConfig::from(&config.scheduler)
        .consecutive_failures_threshold;
    let incident_engine = IncidentEngine::new(incident_store.clone(), event_bus.subscribe(), 300)
        .with_failures_threshold(failures_threshold)
        .with_entity_labels(Arc::new(netwatch::silences::EntityLabels::from_config(
            &config,
        )))
        .with_notification_manager(notification_manager.clone());

    // Initialize scheduler. A job that keeps failing opens an incident of its own.
    let mut scheduler = Scheduler::new(config.scheduler.concurrency).with_failure_events(
        event_bus.clone(),
        failures_threshold,
        netwatch::storage::failing_jobs(&storage.pool).await?,
    );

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
    let gateways = register_monitoring_jobs(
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
    let snmp_retention_days = config.snmp.history_retention_days;
    let traps_retention_days = config.snmp.traps.retention_days;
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
                let (pool, now) = (&storage.pool, Utc::now());
                let results =
                    prune_old_data(pool, check_results_retention_days, events_retention_days);
                let inventory = prune_absent_inventory(pool, inventory_retention_days);
                let neighbors =
                    netwatch::neighbor_store::prune(pool, now, inventory_retention_days);
                // Results and events of remote agents (collector.retention_days)
                let remote = netwatch::multisite::prune(pool, keep_remote_since);
                let flows =
                    netwatch::flows::prune(pool, now, flows_retention_days, events_retention_days);
                let snmp = netwatch::snmp_store::prune_history(pool, now, snmp_retention_days);
                let traps = netwatch::snmp_traps::prune(pool, now, traps_retention_days);
                let anomalies = netwatch::anomaly::prune(pool, now, events_retention_days);
                let captures = netwatch::capture::prune(pool, now, events_retention_days);
                all_of([
                    results.await.map(drop).context("results and events"),
                    inventory.await.map(drop).context("absent inventory"),
                    neighbors.await.map(drop).context("neighbours"),
                    remote.await.map(drop).context("remote results"),
                    flows.await.map(drop).context("flow records"),
                    snmp.await.map(drop).context("SNMP history"),
                    traps.await.map(drop).context("SNMP notifications"),
                    anomalies.await.map(drop).context("anomalies"),
                    captures.await.map(drop).context("captures"),
                ])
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
        let neighbors = config.discovery.neighbors.then(|| storage.pool.clone());
        let job = netwatch::scheduler::Job {
            name: "topology_discovery".to_string(),
            interval,
            task: {
                let builder = topology_builder.clone();
                Arc::new(move || {
                    let builder = builder.clone();
                    let bus = bus.clone();
                    let neighbors = neighbors.clone();
                    Box::pin(async move {
                        // Without the neighbours the rest of the graph is still right
                        let neighbors = match &neighbors {
                            Some(pool) => netwatch::neighbor_store::observe(pool).await,
                            None => Ok(()),
                        };
                        let topology = async {
                            let outcome = builder.build_from_discovery().await?;
                            if outcome.changed() {
                                tracing::info!("Topology changed: {}", outcome.summary());
                                bus.emit(outcome.to_event())
                                    .await
                                    .context("the change was not published")?;
                            }
                            Ok(())
                        };
                        all_of([neighbors, topology.await])
                    })
                })
            },
        };
        scheduler.add_job(job);
    }

    // Expected inventory. Turned off, it still ends what it left announced
    if config.inventory.enabled || netwatch::drift::pending(&storage.pool).await? {
        let watcher = Arc::new(netwatch::drift::DriftWatcher::new(
            storage.pool.clone(),
            Arc::new(SystemDiscoverySource),
            Arc::new(config.clone()),
            event_bus.clone(),
        ));
        scheduler.add_job(netwatch::scheduler::Job {
            name: "inventory_drift".to_string(),
            interval: Duration::from_secs(config.inventory.interval),
            task: Arc::new(move || {
                let watcher = watcher.clone();
                Box::pin(async move { watcher.run(Utc::now()).await })
            }),
        });
    }

    // Gauges derived from persisted state (incidents, silences, SNMP, latest checks)
    netwatch::state_metrics::init();
    netwatch::metrics::init_operational_metrics();
    if config.metrics.enabled {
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
                    let local = netwatch::state_metrics::refresh(&pool).await;
                    let agents = match stale_after {
                        Some(limit) => {
                            netwatch::multisite::refresh_metrics(&pool, Utc::now(), limit).await
                        }
                        None => Ok(()),
                    };
                    all_of([local.context("state"), agents.context("agents")])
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
    // Turned off, it still ends what it left open
    if config.anomaly.enabled.unwrap_or(true) || netwatch::anomaly::pending(&storage.pool).await? {
        let anomaly_detector = anomaly_detector.clone();
        let event_bus = event_bus.clone();
        let interval = Duration::from_secs(config.anomaly.interval.unwrap_or(300));
        let job = netwatch::scheduler::Job {
            name: "anomaly_detection".to_string(),
            interval,
            task: Arc::new(move || {
                let anomaly_detector = anomaly_detector.clone();
                let event_bus = event_bus.clone();
                Box::pin(async move { anomaly_detector.analyze(&event_bus, Utc::now()).await })
            }),
        };
        scheduler.add_job(job);
    }

    // Every job that checks something is already there
    let checked = Checked::new(&config, &scheduler.job_names(), gateways);
    let incident_engine = incident_engine.with_checked(checked.clone());

    // Register SLO burn-rate job
    if config.slo.enabled && !config.slo.objectives.is_empty() {
        let monitor = Arc::new(tokio::sync::Mutex::new(
            netwatch::slo::SloMonitor::new(storage.pool.clone(), event_bus.clone())
                .with_thresholds(config.slo.thresholds())
                .with_labels(netwatch::silences::EntityLabels::from_config(&config))
                .with_checked(checked.clone()),
        ));
        let objectives = Arc::new(config.slo.objectives.clone());
        let job = netwatch::scheduler::Job {
            name: "slo_burn_rate".to_string(),
            interval: Duration::from_secs(config.slo.interval),
            task: Arc::new(move || {
                let monitor = monitor.clone();
                let objectives = objectives.clone();
                Box::pin(async move {
                    let mut monitor = monitor.lock().await;
                    Ok(monitor.evaluate(&objectives, Utc::now()).await?)
                })
            }),
        };
        scheduler.add_job(job);
    }

    // What is running out. Turned off, it still ends what it left announced
    if config.capacity.warns() || netwatch::capacity_watch::pending(&storage.pool).await? {
        let (pool, bus) = (storage.pool.clone(), event_bus.clone());
        let watch = Arc::new(tokio::sync::Mutex::new(CapacityWatch::default()));
        let capacity = Arc::new(config.capacity.clone());
        scheduler.add_job(netwatch::scheduler::Job {
            name: "capacity_planning".to_string(),
            interval: Duration::from_secs(capacity.interval.unwrap_or(3600)),
            task: Arc::new(move || {
                let (pool, bus, capacity) = (pool.clone(), bus.clone(), capacity.clone());
                let watch = watch.clone();
                Box::pin(async move {
                    let mut watch = watch.lock().await;
                    watch.run(&pool, &bus, &capacity, Utc::now()).await
                })
            }),
        });
    }

    // The agents that say nothing. When this is no longer a central, it still ends what it left
    // announced
    if config.collector.enabled || netwatch::agent_watch::pending(&storage.pool).await? {
        let (pool, bus) = (storage.pool.clone(), event_bus.clone());
        let stale_after = config.collector.enabled;
        let stale_after = stale_after.then(|| config.collector.stale_after());
        let watch = netwatch::agent_watch::AgentWatch::new(stale_after, Utc::now());
        let watch = Arc::new(watch);
        scheduler.add_job(netwatch::scheduler::Job {
            name: "agent_watch".to_string(),
            interval: Duration::from_secs(60),
            task: Arc::new(move || {
                let (pool, bus, watch) = (pool.clone(), bus.clone(), watch.clone());
                Box::pin(async move { watch.run(&pool, &bus, Utc::now()).await })
            }),
        });
    }

    // What the chat is told with no incident behind it
    let digest = Digest::start(
        &telegram_config,
        &storage,
        &app_metrics,
        &notification_manager,
        Utc::now(),
    );
    if let Some(digest) = digest.await? {
        let digest = Arc::new(tokio::sync::Mutex::new(digest));
        scheduler.add_job(netwatch::scheduler::Job {
            name: "telegram_digest".to_string(),
            interval: netwatch::telegram_bot::digest::EVERY,
            task: Arc::new(move || {
                let digest = digest.clone();
                Box::pin(async move { digest.lock().await.run(Utc::now()).await })
            }),
        });
    }

    // Register alert evaluation job
    if config.alert.enabled.unwrap_or(true) {
        let (pool, rules) = (storage.pool.clone(), config.alert.rules.clone());
        let alert_engine = AlertEngine::new(pool, event_bus.clone(), rules).with_checked(checked);
        let alert_engine = Arc::new(tokio::sync::Mutex::new(alert_engine));
        let interval = Duration::from_secs(config.alert.interval.unwrap_or(60));
        let job = netwatch::scheduler::Job {
            name: "alert_evaluation".to_string(),
            interval,
            task: Arc::new(move || {
                let alert_engine = alert_engine.clone();
                Box::pin(async move { alert_engine.lock().await.run_evaluation().await })
            }),
        };
        scheduler.add_job(job);
    }

    // Send this agent's results, events and topology to the central
    let upstream_shutdown = CancellationToken::new();
    let upstream_handle = forwarder.map(|f| tokio::spawn(f.run(upstream_shutdown.clone())));

    // What is no longer in the configuration would leave its alerts for ever
    netwatch::unwatched::end_orphans(&storage.pool, &event_bus, &config, &scheduler.job_names())
        .await?;

    // Start scheduler in background
    let scheduler_handle = tokio::spawn(async move {
        if let Err(e) = scheduler.run().await {
            tracing::error!("Scheduler error: {}", e);
        }
    });

    // Tell when the database takes nothing, which no incident could
    let storage_watch_handle = tokio::spawn(netwatch::storage_watch::watch(
        storage.clone(),
        notification_manager.clone(),
        netwatch::storage_watch::PATIENCE,
    ));

    // Start incident engine in background
    let incident_engine_handle = tokio::spawn(async move {
        if let Err(e) = incident_engine.run().await {
            tracing::error!("Incident engine error: {}", e);
        }
    });

    // Start Telegram bot in background
    let telegram_bot_handle = telegram_bot.map(|bot| tokio::spawn(bot.run()));

    // Initialize auth state
    let auth_state = Arc::new(AuthState::new(config.auth.clone()));

    // Initialize rate limiter
    let rate_limiter = Arc::new(RateLimiter::new(config.rate_limit.clone()));

    // Start HTTP server
    let app_state = AppState::new(
        storage.clone(),
        ssrf_state.clone(),
        auth_state.clone(),
        rate_limiter.clone(),
        config.clone().into(),
    )
    .with_telegram(notification_manager.telegram_notifier())
    .with_notifications(Some(notification_manager.clone()))
    .with_captures(captures)
    .with_metrics(app_metrics);
    let app = api_router(app_state);

    // SIGHUP reads the configuration again and changes these
    let tls = tls.map(netwatch::server::TlsReloader::new);
    let running = Running {
        log,
        auth: auth_state.clone(),
        rate_limiter: rate_limiter.clone(),
        tls: tls.clone(),
        config_hash,
    };
    let reloader = cli
        .config
        .map(|path| Reloader::new(path, config_file, config.clone(), running));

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
        _ = hangups.reload(reloader) => {
            tracing::info!("The terminal has closed; shutting down gracefully...");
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
    storage_watch_handle.abort();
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

/// Resolves on Ctrl+C (SIGINT) or SIGTERM. `docker stop`, systemd and launchd send SIGTERM:
/// without it the process was killed after the grace period without flushing the
/// writer queue. On Windows, also when its console closes or the computer shuts down.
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
    // Not when a user logs off, which is told to the programs of the others too
    #[cfg(windows)]
    let terminate = async {
        use signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        match (ctrl_break(), ctrl_close(), ctrl_shutdown()) {
            (Ok(mut stopped), Ok(mut closed), Ok(mut shut_down)) => {
                tokio::select! {
                    _ = stopped.recv() => {}
                    _ = closed.recv() => {}
                    _ = shut_down.recv() => {}
                }
            }
            _ => {
                tracing::error!("Failed to listen for the end of the console");
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        _ = interrupt => {}
        _ = terminate => {}
    }
}
