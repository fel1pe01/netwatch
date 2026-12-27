//! The lists of the bot: objectives, anomalies, capacity, silences, other sites, inventory, what
//! was found in the network and Netwatch itself.

use super::buttons::{Action, Ask, Table};
use super::screens::{in_pairs, Paging, Reader, Reply, Screens};
use super::suggested;
use crate::anomaly::{self, AnomalyFilter};
use crate::capacity_devices::{device_capacity, Thresholds};
use crate::capacity_interfaces::{interface_capacity, Assessment};
use crate::discovery::source::SystemDiscoverySource;
use crate::drift::{self, Finding};
use crate::mac::reveals_mac;
use crate::multisite;
use crate::silences::{Silence, SilenceStore};
use crate::slo::{classify_burn, BurnStatus, SloObjective};
use crate::snmp_store;
use crate::storage::{
    failing_jobs, get_check_results, get_devices, get_events, get_interfaces, get_routes,
    CheckResultsFilter, DevicesFilter, EventsFilter, InterfacesFilter, RoutesFilter,
};
use crate::telegram_api::Keyboard;
use crate::telegram_text::{count, escape, field, lasted, number, percent, rate, type_name, Page};
use crate::traffic::{self, Direction, InterfaceTraffic, SortBy};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Things in one message when each takes several lines.
const PER_PAGE: usize = 5;
/// Rows of a table in one message, unless somebody asks for another number.
const ROWS: u32 = 10;
/// How long the capacity that was worked out is told. It is about days and weeks, and with a
/// million points of history it takes seconds.
const CAPACITY_KEPT: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// Metrics of `/metricas`: what the bot told before it had screens.
const KEY_METRICS: [&str; 6] = [
    "netwatch_health_checks_total",
    "netwatch_health_check_failures_total",
    "netwatch_health_check_latency_seconds_sum",
    "netwatch_scheduler_jobs_total",
    "netwatch_scheduler_errors_total",
    "netwatch_uptime_seconds",
];

fn moment(text: &str) -> Option<DateTime<Utc>> {
    text.parse().ok()
}

impl Screens {
    // --- Objectives ---

    pub(super) async fn slo(&self, page: u16) -> Result<Reply> {
        let config = &self.config.slo;
        let objectives = &config.objectives;
        let paging = Paging::new(page, PER_PAGE, objectives.len());
        let mut text = Page::new("🎯 <b>Objetivos de disponibilidad</b>");
        if objectives.is_empty() {
            text.blank();
            text.line(
                "No hay ninguno. Se ponen en <code>slo.objectives</code>, en la configuración.",
            );
        }
        let now = Utc::now();
        for objective in &objectives[paging.range()] {
            text.blank();
            text.line(self.told_objective(objective, now).await?);
        }
        let rows = vec![paging.row(Ask::Slo)];
        let page = paging.number();
        Ok(self.screen(text, rows, Ask::Slo(page)))
    }

    /// How an objective goes: what it has spent in 30 days and how fast it does it now.
    pub(super) async fn judge_objective(
        &self,
        slo: &SloObjective,
        now: DateTime<Utc>,
    ) -> Result<Judged> {
        let (protocol, target) = (slo.protocol.as_deref(), slo.target / 100.0);
        let of = |window| self.judged(&slo.entity_id, protocol, target, window, now);
        let (hour, hours, month) = tokio::try_join!(
            of(Duration::hours(1)),
            of(Duration::hours(6)),
            of(Duration::days(30)),
        )?;
        let burn = hour.error_budget.zip(hours.error_budget);
        let burn = burn.map(|(short, long)| {
            let thresholds = slo.thresholds(self.config.slo.thresholds());
            let (short, long) = (short.consumed_ratio, long.consumed_ratio);
            (classify_burn(short, long, &thresholds), short, long)
        });
        Ok(Judged {
            availability: month.availability,
            spent: month.error_budget.map(|budget| budget.consumed_ratio),
            burn,
        })
    }

    pub(super) async fn told_objective(
        &self,
        slo: &SloObjective,
        now: DateTime<Utc>,
    ) -> Result<String> {
        let judged = self.judge_objective(slo, now).await?;
        let icon = match (judged.burn, judged.spent) {
            (Some((BurnStatus::FastBurn, ..)), _) => "🔴",
            _ if judged.at_risk() => "🟠",
            (_, Some(_)) => "🟢",
            (_, None) => "⚪",
        };
        let protocol = slo.protocol.as_deref();
        let protocol = protocol.map(|protocol| format!(" · {}", field(protocol, 20)));
        let mut told = format!(
            "{icon} <b>{}</b>{} · objetivo {} %",
            field(&slo.entity_id, 100),
            protocol.unwrap_or_default(),
            number(slo.target, 3)
        );
        match judged.availability.zip(judged.spent) {
            None => told.push_str("\n   Sin datos en 30 días"),
            Some((share, spent)) => {
                let spent = number(spent * 100.0, 0);
                told.push_str(&format!(
                    "\n   30 días: {}, gastado el {spent} % del margen de error",
                    percent(share)
                ));
            }
        }
        if let Some((_, short, long)) = judged.burn {
            told.push_str(&format!(
                "\n   Se gasta a {}× en 1 h y a {}× en 6 h (1× es lo justo para cumplir)",
                number(short, 1),
                number(long, 1)
            ));
        }
        Ok(told)
    }

    // --- Anomalies ---

    pub(super) async fn anomalies(&self, page: u16) -> Result<Reply> {
        let pool = self.pool();
        let all = AnomalyFilter::default();
        let (_, total) = anomaly::list(pool, &all, 1, 0).await?;
        let paging = Paging::new(page, PER_PAGE, usize::try_from(total)?);
        let first = i64::try_from(paging.range().start)?;
        let (listed, _) = anomaly::list(pool, &all, PER_PAGE as i64, first).await?;
        let mut text = Page::new("📈 <b>Latencias fuera de lo normal</b>");
        if listed.is_empty() {
            text.blank();
            text.line("No se ha visto ninguna.");
        }
        let now = Utc::now();
        let mut buttons = Vec::new();
        for (n, anomaly) in paging.range().zip(&listed) {
            let began = moment(&anomaly.started_at).unwrap_or(now);
            let ended = anomaly.ended_at.as_deref().and_then(moment);
            let (icon, when) = match (anomaly.false_positive, ended) {
                (Some(true), _) => ("🚫", "falso positivo".to_string()),
                (_, Some(ended)) => {
                    let at = self.clock.at(began, now);
                    ("✅", format!("{at}, duró {}", lasted(ended - began)))
                }
                (_, None) => ("🟠", self.clock.since(began, now)),
            };
            text.line(format!(
                "\n{}. {icon} <b>{}</b> · {} · {when}\n   {}",
                n + 1,
                field(&anomaly.entity_id, 100),
                field(&anomaly.protocol, 20),
                field(&anomaly.description, 300)
            ));
            let id = Uuid::parse_str(&anomaly.id).ok();
            if let Some(id) = id.filter(|_| self.can_act() && anomaly.false_positive.is_none()) {
                let mark = Ask::Do(Action::FalsePositive(id));
                buttons.push(mark.button(format!("🚫 La {} es normal", n + 1)));
            }
        }
        let mut rows = in_pairs(buttons);
        rows.push(paging.row(Ask::Anomalies));
        let page = paging.number();
        Ok(self.screen(text, rows, Ask::Anomalies(page)))
    }

    // --- Capacity ---

    /// What there is of capacity, worked out if it was not a moment ago.
    pub(super) async fn read_capacity(&self) -> Result<Arc<Capacity>> {
        let mut last = self.last_capacity.clone().lock_owned().await;
        let kept = last.as_ref().filter(|(at, _)| at.elapsed() < CAPACITY_KEPT);
        if let Some((_, capacity)) = kept {
            return Ok(capacity.clone());
        }
        let pool = self.pool().clone();
        let threshold = self.config.capacity.saturation_threshold_pct;
        // Who asks does not wait for ever. It goes on without them, for the next time
        let work = tokio::spawn(async move {
            let capacity = Arc::new(Capacity::read(&pool, Utc::now(), threshold).await?);
            *last = Some((Instant::now(), capacity.clone()));
            anyhow::Ok(capacity)
        });
        work.await?
    }

    pub(super) async fn capacity(&self) -> Result<Reply> {
        let capacity = self.read_capacity().await?;
        let total = capacity.total;
        let (running_out, busiest) = (&capacity.running_out, &capacity.busiest);

        let mut page = Page::new("📊 <b>Capacidad</b>");
        page.blank();
        match (total, running_out.len()) {
            (0, _) => page.line(
                "Sin datos. Salen de los dispositivos SNMP: <code>snmp.targets</code>, en la \
                 configuración.",
            ),
            (_, 0) => page.line(format!(
                "🟢 Nada se está agotando, de {} con historia",
                count(total, "recurso", "recursos")
            )),
            _ => page.line("Lo que se agota, lo más urgente primero:"),
        }
        for resource in running_out.iter().take(8) {
            page.line(resource.told());
        }
        if !busiest.is_empty() {
            page.blank();
            page.line("<b>Enlaces con más tráfico en 24 h</b> (p95)");
        }
        for interface in busiest {
            let port = interface
                .if_name
                .as_deref()
                .or(interface.if_descr.as_deref());
            let port = port.map_or(format!("#{}", interface.if_index), str::to_string);
            let used = interface.avg_utilization_pct;
            let used = used.map(|pct| format!(", {} % de media", number(pct, 1)));
            page.line(format!(
                "• {} {}: {}{}",
                field(&interface.target_id, 60),
                field(&port, 40),
                rate(interface.total.p95_bps),
                used.unwrap_or_default()
            ));
        }
        Ok(self.screen(page, Keyboard::new(), Ask::Capacity))
    }

    /// What an SNMP device says of itself: how busy it is and which ports are down.
    pub(super) async fn snmp_facts(&self, id: &str) -> Result<Option<String>> {
        let devices = snmp_store::list_devices(self.pool(), None, None).await?;
        let Some(device) = devices.into_iter().find(|device| device.target_id == id) else {
            return Ok(None);
        };
        let mut facts = Vec::new();
        let model = [&device.vendor, &device.model].into_iter().flatten();
        let model: Vec<&str> = model.map(String::as_str).collect();
        if !model.is_empty() {
            facts.push(field(&model.join(" "), 80));
        }
        if let Some(cpu) = device.cpu_load_percent {
            facts.push(format!("CPU {} %", number(cpu, 0)));
        }
        let memory = device.memory_used_bytes.zip(device.memory_total_bytes);
        if let Some((used, total)) = memory.filter(|(_, total)| *total > 0) {
            let used = used as f64 / total as f64 * 100.0;
            facts.push(format!("memoria {} %", number(used, 0)));
        }
        let (ports, _) = snmp_store::list_interfaces(self.pool(), Some(id), 500, 0).await?;
        // 1 is up and 2 down (IF-MIB). A port that somebody turned off is not down
        let down = ports
            .iter()
            .filter(|p| p.admin_status == 1 && p.oper_status == 2);
        let down: Vec<&str> = down.map(|port| port.if_name.as_str()).collect();
        let told = count(ports.len(), "puerto", "puertos");
        facts.push(match down.is_empty() {
            true => format!("{told}, ninguno caído"),
            false => {
                let more = down.len().saturating_sub(5);
                let names = field(&down[..down.len() - more].join(", "), 120);
                let more = if more > 0 {
                    format!(" y {more} más")
                } else {
                    String::new()
                };
                format!("{told}, sin enlace: {names}{more}")
            }
        });
        Ok(Some(format!("SNMP: {}", facts.join(" · "))))
    }

    // --- Silences ---

    pub(super) async fn silences(&self, page: u16) -> Result<Reply> {
        let now = Utc::now();
        let store = SilenceStore::new(self.pool().clone());
        let (mut silences, _) = store.list(false, now, u32::MAX, 0).await?;
        silences.retain(|silence| now < silence.effective_end());
        silences.sort_by_key(|silence| (!silence.is_active_at(now), silence.starts_at));
        let paging = Paging::new(page, PER_PAGE, silences.len());
        let mut text = Page::new("🔕 <b>Silencios</b>");
        if silences.is_empty() {
            text.blank();
            text.line("No hay ninguno: se avisa de todo.");
        }
        let mut buttons = Vec::new();
        for (n, silence) in paging.range().zip(&silences[paging.range()]) {
            let told = self.told_silence(silence, now);
            text.line(format!("\n{}. {told}", n + 1));
            let id = Uuid::parse_str(&silence.id).ok();
            if let Some(id) = id.filter(|_| self.can_act()) {
                let end = Ask::Do(Action::Unsilence(id, false));
                buttons.push(end.button(format!("🔔 Quitar el {}", n + 1)));
            }
        }
        let mut rows = in_pairs(buttons);
        rows.push(paging.row(Ask::Silences));
        let page = paging.number();
        Ok(self.screen(text, rows, Ask::Silences(page)))
    }

    /// What it silences and until when, why and who did it.
    pub(super) fn told_silence(&self, silence: &Silence, now: DateTime<Utc>) -> String {
        let covers = [
            silence.entity_id.as_ref().map(|id| field(id, 100)),
            silence
                .entity_type
                .as_ref()
                .map(|t| format!("tipo {}", type_name(t))),
            silence
                .subnet
                .as_ref()
                .map(|subnet| format!("red {}", field(subnet, 50))),
            silence
                .tag
                .as_ref()
                .map(|tag| format!("etiqueta {}", field(tag, 64))),
        ];
        let covers: Vec<String> = covers.into_iter().flatten().collect();
        let covers = match covers.is_empty() {
            true => "todo".to_string(),
            false => covers.join(", "),
        };
        let when = match &silence.recurrence {
            Some(recurrence) => {
                let start = field(&recurrence.start, 5);
                let long = lasted(Duration::minutes(recurrence.duration_minutes.into()));
                let now = if silence.is_active_at(now) {
                    ", ahora también"
                } else {
                    ""
                };
                format!("periódico, a las {start} durante {long}{now}")
            }
            None if silence.starts_at > now => {
                let (from, to) = (silence.starts_at, silence.expires_at);
                format!(
                    "de {} a {}",
                    self.clock.at(from, now),
                    self.clock.at(to, now)
                )
            }
            None => self.clock.until(silence.expires_at, now),
        };
        let icon = if silence.is_active_at(now) {
            "🔕"
        } else {
            "🗓️"
        };
        format!(
            "{icon} <b>{covers}</b> · {when}\n   {} ({})",
            field(&silence.reason, 200),
            self.who(&silence.created_by)
        )
    }

    // --- Other sites ---

    pub(super) async fn sites(&self) -> Result<Reply> {
        let mut page = Page::new("🛰️ <b>Otros sitios</b>");
        page.blank();
        if !self.config.collector.enabled {
            page.line(
                "Este Netwatch no recibe datos de otros. Se activa con \
                 <code>collector.enabled</code>, en la configuración.",
            );
            return Ok(self.screen(page, Keyboard::new(), Ask::Sites));
        }
        let (pool, now) = (self.pool(), Utc::now());
        let agents = multisite::list_agents(pool, now, self.config.collector.stale_after()).await?;
        if agents.is_empty() {
            page.line("Todavía no ha llegado nada de ninguno.");
        }
        for agent in agents.iter().take(20) {
            let icon = if agent.status == "online" {
                "🟢"
            } else {
                "🔴"
            };
            let seen = moment(&agent.last_seen_at).map(|at| self.clock.ago(at, now));
            let waiting = agent.buffered.filter(|n| *n > 0);
            let waiting = waiting.map(|n| format!(" · {n} por enviar"));
            page.line(format!(
                "{icon} <b>{}</b> ({}) · última señal {}{}",
                field(&agent.site_id, 60),
                field(&agent.agent_id, 60),
                seen.unwrap_or_else(|| "desconocida".to_string()),
                waiting.unwrap_or_default()
            ));
        }
        let mut views = multisite::compare(pool, now - Duration::hours(1), None, None).await?;
        views.retain(|view| view.scope != "ok");
        if !views.is_empty() {
            page.blank();
            page.line("<b>Lo que falla desde algún sitio</b>");
        }
        views.sort_by(|a, b| (&a.target, &a.protocol).cmp(&(&b.target, &b.protocol)));
        for group in views.chunk_by(|a, b| (&a.target, &a.protocol) == (&b.target, &b.protocol)) {
            let failing = group.iter().filter(|view| !view.up);
            let failing: Vec<&str> = failing.map(|view| view.site_id.as_str()).collect();
            let from = match group[0].scope.as_str() {
                "down" => "desde todos".to_string(),
                _ => format!("solo desde {}", field(&failing.join(", "), 120)),
            };
            page.line(format!(
                "• {} ({}): {from}",
                field(&crate::incident_report::redact_str(&group[0].target), 120),
                field(&group[0].protocol, 20)
            ));
        }
        Ok(self.screen(page, Keyboard::new(), Ask::Sites))
    }

    // --- Inventory ---

    pub(super) async fn inventory(&self, page: u16) -> Result<Reply> {
        let mut text = Page::new("🧾 <b>Inventario</b>");
        let source = SystemDiscoverySource;
        let report = drift::report(self.pool(), &source, &self.config, Utc::now()).await?;
        let report = report.without_macs();
        let paging = Paging::new(page, PER_PAGE, report.items.len());
        text.blank();
        text.line(match report.listed {
            0 => "No se ha dicho qué debería haber: se pone en <code>inventory</code>, en la \
                  configuración."
                .to_string(),
            listed => format!(
                "Como debería: {} de {}",
                report.as_expected,
                count(listed, "elemento", "elementos")
            ),
        });
        for finding in &report.items[paging.range()] {
            text.blank();
            text.line(self.told_finding(finding, report.compared_at));
        }
        for failure in report.failures.iter().take(3) {
            text.line(format!("⚠️ No se pudo leer: {}", field(failure, 200)));
        }
        let rows = vec![paging.row(Ask::Inventory)];
        let page = paging.number();
        Ok(self.screen(text, rows, Ask::Inventory(page)))
    }

    pub(super) fn told_finding(&self, finding: &Finding, now: DateTime<Utc>) -> String {
        let (icon, what) = match finding.kind {
            drift::Kind::Missing => ("❌", "falta"),
            drift::Kind::Different => ("✏️", "es distinto"),
            drift::Kind::Unexpected => ("❓", "no se esperaba"),
            drift::Kind::Unverified => ("➖", "no se ha podido comprobar"),
        };
        let since = finding
            .since
            .map(|since| format!(" {}", self.clock.since(since, now)));
        let mut told = format!(
            "{icon} <b>{}</b>: {what}{}",
            field(&finding.name, 100),
            since.unwrap_or_default()
        );
        if let Some(name) = &finding.field {
            let value = |value: &Option<String>| {
                let value = value.as_deref().map(|value| field(value, 100));
                value.unwrap_or_else(|| "nada".to_string())
            };
            told.push_str(&format!(
                "\n   {}: debería ser {} y es {}",
                field(name, 40),
                value(&finding.expected),
                value(&finding.actual)
            ));
        }
        if let Some(detail) = &finding.detail {
            told.push_str(&format!("\n   {}", field(detail, 200)));
        }
        told
    }

    // --- What was found and measured ---

    /// `rows` is how many somebody asked for. Then there are no other pages.
    pub(super) async fn table(&self, table: Table, page: u16, rows: Option<u32>) -> Result<Reply> {
        let asked = rows.map(|rows| rows.clamp(1, self.config.telegram_bot.max_rows));
        let limit = asked.unwrap_or(ROWS);
        let mut offset = i64::from(page) * i64::from(limit);
        let (title, mut lines, total) = self.rows(table, limit.into(), offset).await?;
        let paging = Paging::new(page, limit as usize, usize::try_from(total)?);
        if lines.is_empty() && total > 0 {
            // The list got shorter
            offset = i64::try_from(paging.range().start)?;
            (_, lines, _) = self.rows(table, limit.into(), offset).await?;
        }
        let mut text = Page::new(format!("<b>{title}</b> ({total})"));
        text.blank();
        if lines.is_empty() {
            text.line("No hay nada.");
        }
        lines.iter().for_each(|line| text.line(line));
        let rows = match asked {
            Some(_) => Keyboard::new(),
            None => vec![paging.row(|page| Ask::Table(table, page))],
        };
        Ok(self.screen(text, rows, Ask::Table(table, paging.number())))
    }

    async fn rows(
        &self,
        table: Table,
        limit: i64,
        offset: i64,
    ) -> Result<(&'static str, Vec<String>, i64)> {
        let (pool, now) = (self.pool(), Utc::now());
        let at = |text: &str| {
            let at = moment(text).map(|at| self.clock.at(at, now));
            at.unwrap_or_default()
        };
        let discovery = &self.config.discovery;
        let absent_after = discovery
            .interval
            .saturating_mul(discovery.absence_multiplier);
        let absent_after = i64::try_from(absent_after).unwrap_or(i64::MAX);
        let optional = |text: &Option<String>, max| {
            let text = text.as_deref().map(|text| field(text, max));
            text.unwrap_or_else(|| "—".to_string())
        };
        Ok(match table {
            Table::Hosts => {
                let filter = DevicesFilter {
                    limit,
                    offset,
                    ..Default::default()
                };
                let found = get_devices(pool, filter).await?;
                let lines = found.items.iter().map(|host| {
                    // The name can be what the host says of itself
                    let name = host.hostname.clone().filter(|name| !reveals_mac(name));
                    let name = name.filter(|name| *name != host.id);
                    let name = name.map(|name| format!(" · {}", field(&name, 60)));
                    let (id, ip) = (field(&host.id, 60), optional(&host.ip, 45));
                    let (kind, name) = (optional(&host.device_type, 30), name.unwrap_or_default());
                    format!("• <b>{id}</b>{name} · {ip} · {kind}")
                });
                ("🖥️ Hosts", lines.collect(), found.total)
            }
            Table::Interfaces => {
                let filter = InterfacesFilter {
                    limit,
                    offset,
                    present: Some(true),
                    ..Default::default()
                };
                let found = get_interfaces(pool, filter, absent_after).await?;
                let lines = found.items.iter().map(|interface| {
                    let mtu = interface.mtu.map(|mtu| format!(" · MTU {mtu}"));
                    let icon = match interface.state.as_deref() {
                        Some(state) if state.eq_ignore_ascii_case("up") => "🟢",
                        Some(state) if state.eq_ignore_ascii_case("down") => "🔴",
                        _ => "⚪",
                    };
                    let name = optional(&interface.name, 40);
                    format!("{icon} <b>{name}</b>{}", mtu.unwrap_or_default())
                });
                ("🔌 Interfaces", lines.collect(), found.total)
            }
            Table::Routes => {
                let filter = RoutesFilter {
                    limit,
                    offset,
                    present: Some(true),
                    ..Default::default()
                };
                let found = get_routes(pool, filter, absent_after).await?;
                let lines = found.items.iter().map(|route| {
                    let gateway = route.gateway.as_deref().filter(|g| !g.is_empty());
                    let gateway = gateway.map(|gateway| format!(" por {}", field(gateway, 45)));
                    let metric = route.metric.map(|metric| format!(" · métrica {metric}"));
                    let mask = route.mask.as_deref().filter(|mask| !mask.is_empty());
                    let mask = mask.map(|mask| format!("/{}", field(mask, 40)));
                    format!(
                        "• <b>{}{}</b>{} · {}{}",
                        field(&route.destination, 60),
                        mask.filter(|_| !route.destination.contains('/'))
                            .unwrap_or_default(),
                        gateway.unwrap_or_default(),
                        field(&route.interface, 40),
                        metric.unwrap_or_default()
                    )
                });
                ("🛣️ Rutas", lines.collect(), found.total)
            }
            Table::Checks | Table::Failed | Table::Passed => {
                let (title, success) = match table {
                    Table::Failed => ("❌ Comprobaciones fallidas", Some(false)),
                    Table::Passed => ("✅ Comprobaciones con éxito", Some(true)),
                    _ => ("🩺 Comprobaciones", None),
                };
                let filter = CheckResultsFilter {
                    success,
                    limit,
                    offset,
                    ..Default::default()
                };
                let found = get_check_results(pool, filter).await?;
                let lines = found.items.iter().map(|check| {
                    let icon = if check.success { "✅" } else { "❌" };
                    let result = match (&check.error, check.latency_ms) {
                        (Some(error), _) if !check.success => {
                            let error = crate::incident_report::redact_str(error);
                            format!(" · {}", field(&error, 120))
                        }
                        (_, Some(ms)) => format!(" · {ms} ms"),
                        _ => String::new(),
                    };
                    format!(
                        "{icon} {} <b>{}</b> · {}{result}",
                        self.clock.at(check.observed_at, now),
                        field(&check.entity_id, 80),
                        field(&check.protocol, 20)
                    )
                });
                (title, lines.collect(), found.total)
            }
            Table::Events => {
                let filter = EventsFilter {
                    limit,
                    offset,
                    ..Default::default()
                };
                let found = get_events(pool, filter).await?;
                let lines = found.items.iter().map(|event| {
                    let icon = match event.severity.as_str() {
                        "critical" => "🔴",
                        "warning" => "🟠",
                        _ => "🔵",
                    };
                    format!(
                        "{icon} {} {} · <b>{}</b>",
                        at(&event.event_ts.to_rfc3339()),
                        field(&event.event_type, 40),
                        field(&event.entity_id, 80)
                    )
                });
                ("📣 Eventos", lines.collect(), found.total)
            }
        })
    }

    // --- Netwatch itself ---

    /// Its version, and its name if somebody has given it one: a chat may have several.
    pub(super) fn itself(&self) -> String {
        let version = env!("CARGO_PKG_VERSION");
        match self.config.agent.name.trim() {
            "" | "netwatch" => format!("Netwatch {version}"),
            name => format!("Netwatch {version} «{}»", field(name, 60)),
        }
    }

    pub(super) async fn netwatch(&self) -> Result<Reply> {
        let (pool, now) = (self.pool(), Utc::now());
        let running = Duration::from_std(self.metrics.start_time.elapsed());
        let mut page = Page::new(format!("⚙️ <b>{}</b>", self.itself()));
        page.line(format!(
            "En marcha desde hace {}",
            lasted(running.unwrap_or_default())
        ));
        let bytes: i64 = sqlx::query_scalar(
            "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()",
        )
        .fetch_one(pool)
        .await?;
        let size = number(bytes as f64 / 1e6, 1);
        page.line(format!("Base de datos: {size} MB"));
        // Text in one format, so that the index of the dates can be used
        let since = (now - Duration::hours(1)).to_rfc3339();
        let (checks, failed): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(success = 0), 0) FROM check_results \
             WHERE observed_at >= ?",
        )
        .bind(&since)
        .fetch_one(pool)
        .await?;
        page.line(format!(
            "Comprobaciones en la última hora: {checks}, {failed} fallidas"
        ));
        let mut jobs: Vec<String> = failing_jobs(pool).await?.into_iter().collect();
        jobs.sort();
        page.line(match jobs.is_empty() {
            true => "🟢 Todos sus trabajos funcionan".to_string(),
            false => format!("🔴 Trabajos que fallan: {}", field(&jobs.join(", "), 300)),
        });
        page.blank();
        let on = |on: bool| if on { "sí" } else { "no" };
        let telegram = &self.config.telegram;
        let told = self.notifications.is_enabled();
        page.line(format!("Avisos de incidencias: {}", on(told)));
        // They go out the same way
        if told {
            page.line(match telegram.reminder_minutes {
                0 => "Recordatorio de lo que nadie atiende: no".to_string(),
                minutes => {
                    let every = lasted(Duration::minutes(minutes.into()));
                    format!("Recordatorio de lo que nadie atiende: cada {every}")
                }
            });
            page.line(match &telegram.daily_summary {
                None => "Resumen diario: no".to_string(),
                Some(at) => format!("Resumen diario: a las {}", field(at, 5)),
            });
        }
        page.line(format!(
            "Se puede actuar desde aquí: {}",
            on(self.can_act())
        ));
        let rows = in_pairs(vec![
            Ask::Table(Table::Hosts, 0).button("🖥️ Hosts"),
            Ask::Table(Table::Interfaces, 0).button("🔌 Interfaces"),
            Ask::Table(Table::Routes, 0).button("🛣️ Rutas"),
            Ask::Table(Table::Checks, 0).button("🩺 Comprobaciones"),
            Ask::Table(Table::Events, 0).button("📣 Eventos"),
        ]);
        Ok(self.screen(page, rows, Ask::Netwatch))
    }

    /// The main metrics, as Prometheus reads them.
    pub(super) fn metrics(&self) -> Result<Reply> {
        let mut text = String::new();
        let families = prometheus::default_registry().gather();
        prometheus::TextEncoder::new().encode_utf8(&families, &mut text)?;
        let key = |line: &&str| {
            let name = line.split(['{', ' ']).next().unwrap_or_default();
            KEY_METRICS.contains(&name)
        };
        let mut page = Page::new("📟 <b>Métricas principales</b>");
        for line in text.lines().filter(key) {
            page.line(format!("<code>{}</code>", escape(line)));
        }
        Ok(self.question(page, Keyboard::new()))
    }

    /// What the bot understands. `unknown` is a command that it does not.
    pub(super) fn help(&self, unknown: Option<&str>) -> Reply {
        let mut page = match unknown {
            Some(unknown) => {
                let mut page =
                    Page::new(format!("No conozco <code>/{}</code>.", field(unknown, 40)));
                page.blank();
                page
            }
            None => Page::default(),
        };
        page.line("🤖 <b>Lo que entiendo</b>");
        let asks = self.reader == Reader::Chat { asks: true };
        for (name, description) in suggested(asks) {
            page.line(format!("/{name}: {}", escape(description)));
        }
        page.line("También /hosts, /interfaces, /rutas, /checks, /eventos y /metricas.");
        page.blank();
        page.line("O escribe el nombre de algo y te digo cómo está.");
        if asks {
            page.line("Si escribes una pregunta, la contesta un modelo de IA con lo que sé.");
        }
        self.question(page, vec![vec![Ask::Summary.button("⬅️ Menú")]])
    }
}

/// How an objective goes.
pub(super) struct Judged {
    /// In 30 days, without what was checked during a silence
    availability: Option<f64>,
    /// Of the error budget of 30 days: 1 is all of it
    pub(super) spent: Option<f64>,
    /// How fast it is spent, in an hour and in six
    burn: Option<(BurnStatus, f64, f64)>,
}

impl Judged {
    /// It is not met, or it will not be if it goes on like this.
    pub(super) fn at_risk(&self) -> bool {
        let burns = |(status, ..): (BurnStatus, f64, f64)| status != BurnStatus::Ok;
        self.burn.is_some_and(burns) || self.spent.is_some_and(|spent| spent > 1.0)
    }
}

/// Where the use of the interfaces, the CPU and the memory goes.
pub(super) struct Capacity {
    /// Resources that have a trend
    total: usize,
    /// Those that run out, the most urgent first
    pub(super) running_out: Vec<Resource>,
    /// The links with the most traffic of the last day
    busiest: Vec<InterfaceTraffic>,
}

/// The last one that was worked out, and when.
pub(super) type LastCapacity = Arc<Mutex<Option<(Instant, Arc<Capacity>)>>>;

impl Capacity {
    async fn read(pool: &SqlitePool, now: DateTime<Utc>, threshold: f64) -> Result<Self> {
        let (month, day) = (Duration::days(30), Duration::hours(24));
        let (by, both) = (SortBy::P95, Direction::Total);
        let (interfaces, devices, (busiest, _)) = tokio::try_join!(
            interface_capacity(pool, now, month, threshold, None),
            device_capacity(pool, now, month, Thresholds::default(), None),
            traffic::top_interfaces(pool, now, day, None, by, both, 5),
        )?;
        let mut resources = Vec::new();
        for interface in interfaces {
            let port = interface.if_name.clone();
            let port = port.unwrap_or_else(|| format!("#{}", interface.if_index));
            resources.push(Resource {
                name: format!("{} {port}", interface.target_id),
                threshold: interface.threshold_pct,
                trend: interface.trend,
            });
        }
        for device in devices {
            for resource in device.resources {
                let what = match resource.resource {
                    "cpu" => "CPU",
                    _ => "memoria",
                };
                resources.push(Resource {
                    name: format!("{} {what}", device.target_id),
                    threshold: resource.threshold_pct,
                    trend: resource.assessment,
                });
            }
        }
        let total = resources.len();
        resources.retain(|r| matches!(r.trend.status, "saturated" | "growing"));
        resources.sort_by(|a, b| a.trend.urgency().total_cmp(&b.trend.urgency()));
        Ok(Self {
            total,
            running_out: resources,
            busiest,
        })
    }
}

/// An interface, a CPU or a memory, and where its use goes.
pub(super) struct Resource {
    name: String,
    threshold: f64,
    pub(super) trend: Assessment,
}

impl Resource {
    /// `🔴 core Gi0/1: 97 %, ya por encima del 90 %`
    pub(super) fn told(&self) -> String {
        let trend = &self.trend;
        let now = trend.last_24h_pct.or(trend.current_pct);
        let now = now.map(|pct| format!("{} %", number(pct, 0)));
        let now = now.unwrap_or_else(|| "sin dato".to_string());
        let threshold = number(self.threshold, 0);
        let days = trend.time_to_threshold.as_ref().and_then(|time| time.days);
        let (icon, when) = match (trend.status, days) {
            ("saturated", _) => ("🔴", format!("ya por encima del {threshold} %")),
            (_, Some(days)) if days < 1.0 => ("🟠", format!("llega al {threshold} % en un día")),
            (_, Some(days)) => {
                let icon = if days < 30.0 { "🟠" } else { "🟡" };
                let days = number(days, 0);
                (icon, format!("llega al {threshold} % en {days} días"))
            }
            (_, None) => ("🟡", "creciendo".to_string()),
        };
        format!("{icon} <b>{}</b>: {now}, {when}", field(&self.name, 100))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::metrics::AppMetrics;
    use crate::notifications::NotificationManager;
    use crate::storage::Storage;

    #[tokio::test]
    async fn the_capacity_is_worked_out_once_for_everybody() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        let chat = Screens::new(
            Arc::new(Config::default()),
            Arc::new(storage),
            Arc::new(AppMetrics::new()),
            Arc::new(NotificationManager::new()),
            Reader::Chat { asks: true },
        );
        let model = chat.read_by(Reader::Model);

        // Who asks leaves as soon as it has started, and it goes on
        tokio::select! {
            biased;
            _ = chat.read_capacity() => panic!("it did not take any time"),
            () = std::future::ready(()) => {}
        }
        assert!(chat.last_capacity.try_lock().is_err());
        let first = chat.read_capacity().await.unwrap();
        for screens in [&chat, &model] {
            let again = screens.read_capacity().await.unwrap();
            assert!(Arc::ptr_eq(&first, &again));
        }
        // Until it is old
        let (at, _) = chat.last_capacity.lock().await.take().unwrap();
        let long_ago = at.checked_sub(CAPACITY_KEPT);
        *chat.last_capacity.lock().await = long_ago.map(|at| (at, first.clone()));
        let other = model.read_capacity().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &other));
    }
}
