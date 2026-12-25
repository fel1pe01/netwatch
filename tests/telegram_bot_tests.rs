//! The Telegram bot: what it answers, what it does and to whom.

#[path = "support/telegram.rs"]
mod telegram;

use chrono::{Duration, Utc};
use netwatch::config::Config;
use netwatch::incidents::{Incident, IncidentSeverity, IncidentState, IncidentStore};
use netwatch::silences::{NewSilence, SilenceStore};
use netwatch::telegram_bot::{parse_command, AUTH_DENIED};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::time::Instant;
use telegram::{message, two_services, Lab, Seconds, Shown, Telegram, ANA, BEN, BOT, CHAT, EVE};

// --- Asking ---

#[tokio::test]
async fn the_menu_says_what_is_wrong_and_leads_to_it() {
    let lab = Lab::with(two_services).await.ready().await;
    let error = "Connection <refused>";
    lab.checks("web", "Service", "http", 0, &["", "", error, error, error])
        .await;
    lab.checks("db", "Service", "tcp", 0, &["", ""]).await;
    let incident = lab.incident("web", IncidentSeverity::Critical).await;

    let menu = lab.ask("/estado").await;
    assert!(
        menu.text.starts_with("🔴 <b>1 elemento caído</b> de 2\n"),
        "{}",
        menu.text
    );
    let told = "🔴 <b>Tienda</b> · caído desde ";
    assert!(menu.text.contains(told), "{}", menu.text);
    assert!(
        menu.text
            .contains("(2 min)\n   <i>Connection &lt;refused&gt;</i>"),
        "{}",
        menu.text
    );
    assert!(menu
        .text
        .contains("🚨 1 incidencia abierta (1 crítica, 1 sin atender)"));
    assert!(!menu.text.contains("db"), "it is well: {}", menu.text);
    // Madrid is never on UTC
    let last = menu.text.lines().last().unwrap();
    assert!(
        last.ends_with(" CET</i>") || last.ends_with(" CEST</i>"),
        "{last}"
    );

    // The answer to a button takes the place of what it was under
    let web = lab.see(menu.button("🔴 Tienda")).await;
    assert!(web
        .text
        .starts_with("🔴 <b>Tienda</b> (servicio)\n<code>web</code>\n"));
    assert!(web.text.contains("http · web.example.com"), "{}", web.text);
    assert!(
        web.text.contains("Estado: <b>caído</b> desde "),
        "{}",
        web.text
    );
    assert!(
        web.text
            .contains("Disponibilidad: 24 h 40 % · 7 d 40 % · 30 d 40 %"),
        "{}",
        web.text
    );
    assert!(
        web.text.contains("Check failed: web &lt;1&gt;"),
        "{}",
        web.text
    );
    assert!(
        !web.has_button("Silenciar"),
        "it was not told to do anything"
    );

    let shown = lab.see(web.button("Check failed")).await;
    assert!(
        shown.text.contains("crítica · sin atender · desde "),
        "{}",
        shown.text
    );
    assert!(
        shown.text.contains("Connection refused &amp; closed"),
        "{}",
        shown.text
    );
    assert!(
        shown.text.contains("Ahora: 🔴 <b>Tienda</b> · caído"),
        "{}",
        shown.text
    );
    assert!(!shown.has_button("Me ocupo") && !shown.has_button("Resolver"));

    let list = lab.see(menu.button("Incidencias (1)")).await;
    assert!(
        list.text.contains("🚨 <b>Incidencias abiertas</b> (1)"),
        "{}",
        list.text
    );
    let id = uuid::Uuid::parse_str(&incident.id)
        .unwrap()
        .simple()
        .to_string();
    assert_eq!(list.button("1. web"), format!("i:{id}"));

    let all = lab.see(menu.button("Elementos (2)")).await;
    assert!(
        all.text.contains("🟢 <b>db</b> · tcp · 23 ms"),
        "{}",
        all.text
    );

    // It is well again
    lab.sql("DELETE FROM incidents").await;
    lab.checks("web", "Service", "http", 0, &[""]).await;
    let menu = lab.see("m").await;
    let well = "🟢 <b>Todo bien</b>\n2 elementos, y responden\n";
    assert!(menu.text.starts_with(well), "{}", menu.text);
    lab.close().await;
}

#[tokio::test]
async fn it_does_not_say_that_all_is_well_without_knowing_it() {
    let lab = Lab::new().await.ready().await;
    let menu = lab.ask("/start").await;
    assert!(
        menu.text.starts_with("⚪ <b>No se comprueba nada</b>"),
        "{}",
        menu.text
    );
    lab.close().await;

    // It should be checked and there are no results, or they are old
    let lab = Lab::with(two_services).await.ready().await;
    lab.checks("db", "Service", "tcp", 30, &[""]).await;
    let menu = lab.ask("/menu").await;
    assert!(menu
        .text
        .starts_with("⚪ <b>Sin problemas conocidos</b>\nDe 2 elementos no hay"));
    assert!(
        menu.text.contains("⚪ <b>Tienda</b> · sin datos recientes"),
        "{}",
        menu.text
    );
    lab.close().await;
}

#[tokio::test]
async fn somebody_can_ask_by_name() {
    let lab = Lab::with(two_services).await.ready().await;
    lab.checks("web", "Service", "http", 0, &[""]).await;
    for text in ["/buscar tienda", "¿cómo está la Tienda?", "web"] {
        let found = lab.ask(text).await;
        assert!(
            found.text.starts_with("🟢 <b>Tienda</b>"),
            "{text}: {}",
            found.text
        );
    }
    let several = lab.ask("/buscar example.com").await;
    assert!(
        several.text.contains("¿De cuál de estos?"),
        "{}",
        several.text
    );
    let web = lab.see(several.button("🟢 Tienda")).await;
    assert!(web.text.contains("<code>web</code>"));

    let none = lab.ask("/buscar <nada>").await;
    assert!(none.text.contains("«&lt;nada&gt;»"), "{}", none.text);
    assert!(none.has_button("Menú"));
    let how = lab.ask("/buscar").await;
    assert!(how.text.contains("/buscar web"), "{}", how.text);
    lab.close().await;
}

#[tokio::test]
async fn the_commands_of_before_still_work() {
    let lab = Lab::new().await.ready().await;
    lab.sql(
        "INSERT INTO devices (id, hostname, ip, mac, device_type, created_at, updated_at) VALUES \
           ('h1', 'nas', '10.0.0.9', 'aa:bb:cc:dd:ee:ff', 'host', '2026-12-24T00:00:00Z', ''), \
           ('h2', 'SEP001122334455', '10.0.0.10', NULL, NULL, '2026-12-23T00:00:00Z', '')",
    )
    .await;
    lab.checks(
        "web",
        "Service",
        "http",
        0,
        &["", "", "down", "down", "down"],
    )
    .await;
    for n in 0..30 {
        sqlx::query(
            "INSERT INTO routes (id, destination, gateway, interface, last_seen, created_at, \
               updated_at) VALUES (?1, '10.' || ?1 || '.0.0/16', '<gw>', 'eth0', ?2, ?2, ?2)",
        )
        .bind(n)
        .bind(Utc::now().to_rfc3339())
        .execute(&lab.storage.pool)
        .await
        .unwrap();
    }

    let hosts = lab.ask("/hosts").await;
    assert!(
        hosts.text.contains("• <b>h1</b> · nas · 10.0.0.9 · host"),
        "{}",
        hosts.text
    );
    // A `viewer` sees no MAC address, wherever it is
    assert!(
        hosts.text.contains("• <b>h2</b> · 10.0.0.10 · —"),
        "{}",
        hosts.text
    );
    assert!(
        !hosts.text.contains("aa:bb") && !hosts.text.contains("SEP"),
        "{}",
        hosts.text
    );

    let routes = lab.ask("/routes").await;
    assert!(routes.text.contains("🛣️ Rutas</b> (30)"), "{}", routes.text);
    assert!(
        routes.text.contains("por &lt;gw&gt; · eth0"),
        "{}",
        routes.text
    );
    assert_eq!(routes.text.matches('•').count(), 10);
    let last = lab
        .see(lab.see(routes.button("▶️")).await.button("▶️"))
        .await;
    assert!(last.has_button("3/3") && !last.has_button("▶️"), "{last:?}");
    let few = lab.ask("/rutas 3").await;
    assert_eq!(few.text.matches('•').count(), 3);
    assert!(!few.has_button("▶️"));

    let failed = lab.ask("/checks down 2").await;
    assert_eq!(
        failed.text.matches('❌').count(),
        3,
        "the title and two: {}",
        failed.text
    );
    assert!(!failed.text.contains('✅'));
    let passed = lab.ask("/checks UP").await;
    assert_eq!(passed.text.matches('✅').count(), 3, "{}", passed.text);
    for (command, title) in [
        ("/interfaces", "🔌 Interfaces"),
        ("/events 5", "📣 Eventos"),
        ("/incidents all", "Nunca ha habido incidencias"),
        ("/metrics", "Métricas principales"),
        ("/help", "Lo que entiendo"),
        ("/Status@NetwatchBot", "🔴 <b>1 elemento caído"),
    ] {
        let shown = lab.ask(command).await;
        assert!(shown.text.contains(title), "{command}: {}", shown.text);
    }
    let unknown = lab.ask("/borrar@netwatchbot <todo>").await;
    assert!(
        unknown.text.contains("No conozco <code>/borrar</code>"),
        "{}",
        unknown.text
    );
    lab.close().await;
}

/// A bit of everything, for looking at every screen.
async fn fill(lab: &Lab) {
    let down = ["", "", "x <y> & z", "x", "x"];
    lab.checks("web", "Service", "http", 0, &down).await;
    lab.checks("db", "Service", "tcp", 0, &["", "x", "x", "x", ""])
        .await;
    lab.checks("sw-1", "Device", "snmp", 0, &["", ""]).await;
    lab.checks("gateway-10.0.0.1", "Gateway", "icmp", 0, &["", ""])
        .await;
    let store = IncidentStore::new(lab.storage.pool.clone());
    lab.incident("web", IncidentSeverity::Critical).await;
    for n in 0..20 {
        let old = lab
            .incident(&format!("old-{n}"), IncidentSeverity::Info)
            .await;
        let end = |incident: &mut Incident| incident.resolve("ana <1>".into(), Some("ok".into()));
        store.modify(&old.id, end).await.unwrap();
    }
    for sql in [
        "INSERT INTO topology_nodes (id, node_type, label, state, observed_at, created_at, \
           updated_at) SELECT value, CASE WHEN value LIKE 'gateway%' THEN 'gateway' \
             ELSE 'service' END, value, 'online', t, t, t \
         FROM json_each('[\"web\", \"db\", \"gateway-10.0.0.1\", \"only <here>\"]'), \
           (SELECT '2026-12-24T00:00:00Z' AS t)",
        "INSERT INTO topology_edges (id, source, target, edge_type, provenance, confidence, \
           observed_at, created_at, updated_at) \
         SELECT source, source, target, 'depends_on', 'manual', 1, t, t, t FROM \
           (SELECT 'web' AS source, 'db' AS target UNION ALL SELECT 'db', 'gateway-10.0.0.1'), \
           (SELECT '2026-12-24T00:00:00Z' AS t)",
        "INSERT INTO snmp_devices (target_id, address, sys_name, vendor, model, \
           cpu_load_percent, memory_total_bytes, memory_used_bytes, last_polled_at) \
         VALUES ('sw-1', '10.0.0.2:161', 'core', 'Cisco', 'C9300', 12, 100, 40, \
           '2026-12-24T00:00:00Z')",
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9) \
         INSERT INTO snmp_interfaces SELECT 'sw-1', i, 'Gi0/' || i, 'port', 6, 1500, 1000000000, \
           1, 1 + (i > 2), 0, 0, 64, 0, 0, 0, 0, NULL, NULL, '2026-12-24T00:00:00Z', 20 FROM n",
        "INSERT INTO agents (agent_id, site_id, buffered, first_seen_at, registered_at, \
           last_seen_at) VALUES ('a1', 'madrid', 3, '2026-12-24T00:00:00Z', \
           '2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')",
        "INSERT INTO devices (id, ip, created_at, updated_at) VALUES ('h1', '10.0.0.9', \
           '2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')",
        "INSERT INTO interfaces (id, device_id, name, mtu, state, created_at, updated_at, \
           last_seen) SELECT 'eth0', 'h1', 'eth0', 1500, 'up', t, t, t \
         FROM (SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now') AS t)",
    ] {
        lab.sql(sql).await;
    }
    let mut tx = lab.storage.pool.begin().await.unwrap();
    let now = Utc::now();
    for hour in 0..14 * 24 {
        let at = now - Duration::hours(hour);
        let at = at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        // From 84 % and a point more each day: it gets to 90 in some days
        let used = (84.0 - hour as f64 / 24.0) * 1e7;
        sqlx::query(
            "INSERT INTO snmp_interface_history (target_id, if_index, observed_at, in_bps, \
               out_bps, in_octets, out_octets, in_errors, out_errors) \
             VALUES ('sw-1', 1, ?1, ?2, 0, 0, 0, 0, 0), ('sw-1', 2, ?1, 960000000, 0, 0, 0, 0, 0)",
        )
        .bind(&at)
        .bind(used)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    for n in 0..7 {
        sqlx::query(
            "INSERT INTO anomalies (id, entity_id, entity_type, protocol, kind, severity, value, \
               baseline_mean, baseline_stddev, score, change, spread_change, description, \
               evidence, started_at, last_seen_at, ended_at, false_positive) \
             VALUES (?1, 'db', 'service', 'tcp', 'spike', 'warning', 300, 50, 5, 50, 250, 0, \
               '300 ms instead of 50', '{}', ?2, ?2, ?3, ?4)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind((now - Duration::hours(n)).to_rfc3339())
        .bind((n > 2).then(|| now.to_rfc3339()))
        .bind((n == 6).then_some(true))
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    for (kind, minutes) in [
        ("threshold_breached", 5),
        ("snmp_trap", 9),
        ("topology_changed", 7),
    ] {
        let at = (now - Duration::minutes(minutes)).to_rfc3339();
        sqlx::query(
            "INSERT INTO events_v2 (id, event_type, event_ts, observed_ts, entity_id, \
               entity_type, severity, state, source, evidence, dedup_key, metadata, created_at) \
             VALUES (?1, ?1, ?2, ?2, 'web', 'service', 'warning', 'firing', 'test', '{}', ?1, \
               '{\"message\": \"it <moved>\"}', ?2)",
        )
        .bind(kind)
        .bind(&at)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let silences = SilenceStore::new(lab.storage.pool.clone());
    let silence = |entity: Option<&str>, tag: Option<&str>| NewSilence {
        entity_id: entity.map(str::to_string),
        entity_type: None,
        subnet: None,
        tag: tag.map(str::to_string),
        reason: "moving <it>".to_string(),
        created_by: "ana".to_string(),
        starts_at: None,
        expires_at: now + Duration::hours(3),
        recurrence: None,
    };
    silences.create(silence(Some("db"), None)).await.unwrap();
    let later = NewSilence {
        starts_at: Some(now + Duration::hours(1)),
        ..silence(None, Some("core"))
    };
    silences.create(later).await.unwrap();
    let nightly = NewSilence {
        recurrence: serde_json::from_value(json!({"start": "02:00", "duration_minutes": 90,
            "days": ["mon"], "timezone": "Europe/Madrid"}))
        .unwrap(),
        entity_type: Some("service".to_string()),
        ..silence(None, None)
    };
    silences.create(nightly).await.unwrap();
}

fn a_bit_of_everything(config: &mut Config) {
    two_services(config);
    config.telegram_bot.actions_enabled = true;
    config.auth.enabled = true;
    let token = netwatch::auth::AuthUser::new("a".into(), netwatch::auth::Role::Agent);
    config.auth.tokens.insert("token-of-an-agent".into(), token);
    config.collector.enabled = true;
    config.slo.objectives = (0..7)
        .map(|n| match n {
            0 => json!({"entity_id": "web", "entity_type": "service", "target": 99.9}),
            1 => json!({"entity_id": "db", "entity_type": "service", "target": 99, "protocol": "tcp"}),
            n => json!({"entity_id": format!("ghost-{n}"), "target": 95}),
        })
        .map(|objective| serde_json::from_value(objective).unwrap())
        .collect();
    config.inventory = serde_json::from_value(json!({
        "devices": [{"id": "printer <1>", "address": "192.0.2.20"}],
        "subnets": ["192.0.2.0/24"],
    }))
    .unwrap();
}

/// Presses every button there is, from the menu on, and those of what they show.
#[tokio::test]
async fn every_button_leads_somewhere() {
    let lab = Lab::with(a_bit_of_everything).await.ready().await;
    fill(&lab).await;
    let menu = lab.ask("/estado").await;
    let mut known: HashSet<String> = HashSet::new();
    let mut waiting: VecDeque<(String, String)> = menu.buttons.into();
    // The entity that nothing checks is only reached by its name
    let only_here = lab.ask("/buscar only").await;
    assert!(
        only_here.text.contains("En la topología: activo"),
        "{}",
        only_here.text
    );
    waiting.extend(only_here.buttons);
    let mut titles = HashSet::new();
    while let Some((text, data)) = waiting.pop_front() {
        if !known.insert(data.clone()) {
            continue;
        }
        let (shown, notice) = lab.press(&data).await;
        let notice = notice.unwrap_or_default();
        assert!(
            !notice.contains("fallado") && !notice.contains("tardando"),
            "{text}: {notice}"
        );
        // Something may be over by the time it is pressed
        let shown = shown.unwrap_or_else(|| panic!("{text} ({data}) shows nothing: {notice}"));
        titles.insert(shown.text.lines().next().unwrap().to_string());
        waiting.extend(shown.buttons);
    }
    assert!(known.len() > 100, "only {} buttons", known.len());
    let screens = [
        "🚨 <b>Incidencias abiertas</b> (1)",
        "🗂️ <b>Todas las incidencias</b> (21)",
        "🧭 <b>Causas probables</b>",
        "🖥️ <b>Elementos</b> (4)",
        "🕓 <b>Últimas 24 horas</b>",
        "🕓 <b>Últimos 7 días</b> de db y de lo que necesita",
        "🕓 <b>Cronología</b>",
        "🎯 <b>Objetivos de disponibilidad</b>",
        "📈 <b>Latencias fuera de lo normal</b>",
        "📊 <b>Capacidad</b>",
        "🔕 <b>Silencios</b>",
        "🛰️ <b>Otros sitios</b>",
        "🧾 <b>Inventario</b>",
        "<b>🖥️ Hosts</b> (2)",
        "<b>🔌 Interfaces</b> (1)",
        "<b>🛣️ Rutas</b> (0)",
        "<b>📣 Eventos</b> (3)",
        "🔕 <b>¿Cuánto tiempo sin avisos?</b>",
        "🔔 <b>¿Quitar este silencio?</b>",
        "✅ <b>¿Dar por resuelta esta incidencia?</b>",
        "🔒 <b>¿Cerrar esta incidencia?</b>",
    ];
    for screen in screens {
        assert!(titles.contains(screen), "{screen} is not in {titles:#?}");
    }
    lab.close().await;
}

#[tokio::test]
async fn the_lists_say_what_matters_of_each_thing() {
    let lab = Lab::with(a_bit_of_everything).await.ready().await;
    fill(&lab).await;
    let has = |shown: &Shown, texts: &[&str]| {
        for text in texts {
            assert!(
                shown.text.contains(text),
                "{text:?} is not in {}",
                shown.text
            );
        }
    };
    let slo = lab.ask("/slo").await;
    has(
        &slo,
        &[
            "🔴 <b>web</b> · objetivo 99,9 %\n   30 días: 40 %, gastado el 60000 % del margen",
            "<b>db</b> · tcp · objetivo 99 %",
            "⚪ <b>ghost-2</b> · objetivo 95 %\n   Sin datos en 30 días",
        ],
    );
    let anomalies = lab.ask("/anomalias").await;
    has(
        &anomalies,
        &[
            "1. 🟠 <b>db</b> · tcp · desde ",
            "\n   300 ms instead of 50",
        ],
    );
    let capacity = lab.ask("/capacidad").await;
    has(
        &capacity,
        &[
            "🔴 <b>sw-1 Gi0/2</b>: 96 %, ya por encima del 80 %",
            "• sw-1 Gi0/2: 960 Mb/s",
        ],
    );
    let silences = lab.ask("/silencios").await;
    has(
        &silences,
        &[
            "1. 🔕 <b>db</b> · hasta ",
            "\n   moving &lt;it&gt; (ana)",
            "<b>tipo servicio</b> · periódico, a las 02:00 durante 1 h 30 min",
            "🗓️ <b>etiqueta core</b> · de ",
        ],
    );
    let sites = lab.ask("/sitios").await;
    has(
        &sites,
        &["🔴 <b>madrid</b> (a1) · última señal ", " · 3 por enviar"],
    );
    let inventory = lab.ask("/inventario").await;
    has(
        &inventory,
        &["Como debería: 0 de 2 elementos", "<b>printer &lt;1&gt;</b>"],
    );
    let netwatch = lab.ask("/netwatch").await;
    let version = concat!("⚙️ <b>Netwatch ", env!("CARGO_PKG_VERSION"), "</b>");
    has(
        &netwatch,
        &[version, "Comprobaciones en la última hora: 14, 6 fallidas"],
    );
    let switch = lab.ask("/buscar sw-1").await;
    has(
        &switch,
        &["SNMP: Cisco C9300 · CPU 12 % · memoria 40 % · 9 puertos, sin enlace: Gi0/3, Gi0/4"],
    );
    let db = lab.ask("/buscar db").await;
    has(
        &db,
        &[
            "Estado: <b>bien</b>; su última caída acabó hace ",
            "Depende de: 🟢 gateway-10.0.0.1",
            "Dependen de esto: 🔴 Tienda",
            "🔕 Silenciado hasta ",
        ],
    );
    let mut history = lab.ask("/historial").await;
    let mut told = history.text.clone();
    while history.has_button("▶️") {
        history = lab.see(history.button("▶️")).await;
        told.push_str(&history.text);
    }
    let at = |text: &str| {
        let at = told.find(text);
        at.unwrap_or_else(|| panic!("{text:?} is not in {told}"))
    };
    // The last to happen first
    let failed = at("🔁 http check on web.example.com failed: x");
    assert!(at("open -&gt; resolved by ana &lt;1&gt; (ok)") < failed);
    assert!(failed < at("it &lt;moved&gt;"));
    lab.close().await;
}

// --- Doing ---

#[tokio::test]
async fn without_permission_it_only_looks() {
    let lab = Lab::with(two_services).await.ready().await;
    let incident = lab.incident("web", IncidentSeverity::Warning).await;
    let id = uuid::Uuid::parse_str(&incident.id).unwrap().simple();
    // A button from when it was allowed, or made by hand
    for data in [
        format!("ka:{id}"),
        format!("kr:{id}:1"),
        format!("ks:i{id}:1"),
    ] {
        let (shown, notice) = lab.press(&data).await;
        assert!(shown.is_none());
        assert!(notice.unwrap().contains("telegram_bot.actions_enabled"));
    }
    assert_eq!(lab.state(&incident).await, IncidentState::Open);
    let silences = SilenceStore::new(lab.storage.pool.clone());
    assert_eq!(silences.list(false, Utc::now(), 10, 0).await.unwrap().1, 0);
    lab.close().await;
}

fn acting(config: &mut Config) {
    two_services(config);
    config.telegram_bot.actions_enabled = true;
}

#[tokio::test]
async fn an_incident_is_attended_from_the_chat() {
    let lab = Lab::with(acting).await.ready().await;
    let incident = lab.incident("web", IncidentSeverity::Critical).await;
    let store = IncidentStore::new(lab.storage.pool.clone());
    let list = lab.ask("/incidencias").await;
    let shown = lab.see(list.button("1. web")).await;

    let (shown, notice) = lab.press(shown.button("Me ocupo")).await;
    let shown = shown.unwrap();
    assert_eq!(notice.as_deref(), Some("Anotado: te ocupas tú"));
    assert!(
        shown.text.contains("La atiende telegram:ana (4242), "),
        "{}",
        shown.text
    );
    assert!(!shown.has_button("Me ocupo"));
    assert_eq!(lab.state(&incident).await, IncidentState::Acknowledged);
    // The chat is told, as when it is done with the API
    let told = Shown::of(&lab.telegram.call("sendMessage", 1).await);
    assert!(
        told.text.starts_with("✋ <b>Incidencia reconocida</b>"),
        "{}",
        told.text
    );
    assert!(
        told.text.contains("Por: telegram:ana (4242)"),
        "{}",
        told.text
    );

    // It asks before, because it will not be told again
    let sure = lab.see(shown.button("Resolver")).await;
    assert!(sure.text.contains("no volverá a avisar"), "{}", sure.text);
    assert_eq!(lab.state(&incident).await, IncidentState::Acknowledged);
    let back = lab.see(sure.button("No, dejarla")).await;
    let sure = lab.see(back.button("Resolver")).await;
    let yes = sure.button("Sí, resolver").to_string();
    let (shown, notice) = lab.press(&yes).await;
    assert_eq!(notice.as_deref(), Some("Incidencia resuelta"));
    assert!(shown
        .unwrap()
        .text
        .contains("La resolvió telegram:ana (4242), "));
    assert_eq!(lab.state(&incident).await, IncidentState::Resolved);
    // Pressed again, it says how it is
    let (_, notice) = lab.press(&yes).await;
    assert_eq!(
        notice.as_deref(),
        Some("No se puede: la incidencia ya está resuelta")
    );

    let id = uuid::Uuid::parse_str(&incident.id).unwrap().simple();
    let (_, notice) = lab.press(&format!("kc:{id}:1")).await;
    assert_eq!(notice.as_deref(), Some("Incidencia cerrada"));
    let closed = store.find_by_id(&incident.id).await.unwrap().unwrap();
    assert_eq!(closed.state, IncidentState::Closed);
    let last = closed.transitions.last().unwrap();
    assert_eq!(last.actor.as_deref(), Some("telegram:ana (4242)"));
    assert_eq!(last.reason.as_deref(), Some("Desde Telegram"));

    let (shown, notice) = lab
        .press(&format!("i:{}", uuid::Uuid::new_v4().simple()))
        .await;
    assert!(shown.is_none());
    assert_eq!(notice.as_deref(), Some("Esa incidencia ya no existe"));
    lab.close().await;
}

/// What has been done is not said to have failed because the screen that comes next does.
#[tokio::test]
async fn something_that_was_done_is_said_even_if_it_cannot_be_shown() {
    let lab = Lab::with(acting).await.ready().await;
    let incident = lab.incident("web", IncidentSeverity::Critical).await;
    lab.sql("ALTER TABLE topology_edges RENAME TO gone").await;
    let id = incident.id.replace('-', "");
    let (shown, notice) = lab.press(&format!("ka:{id}")).await;
    assert!(shown.is_none());
    assert_eq!(notice.as_deref(), Some("Anotado: te ocupas tú"));
    assert_eq!(lab.state(&incident).await, IncidentState::Acknowledged);
    // To look at it is another thing
    let (_, notice) = lab.press(&format!("i:{id}")).await;
    assert!(notice.unwrap().starts_with("❌ Algo ha fallado"));
    lab.close().await;
}

/// Everybody chooses their name, but not their number.
#[tokio::test]
async fn nobody_can_sign_as_somebody_else() {
    let lab = Lab::with(acting).await.ready().await;
    let long = "x".repeat(60);
    for (n, (name, signed)) in [
        ("ana (4242)\u{2800}\u{2800}\n", "telegram:ana 4242 (5353)"),
        ("Ñandú\u{202e} <b>", "telegram:Ñandú b (5353)"),
        ("🦊", "telegram:5353"),
        (long.as_str(), &format!("telegram:{} (5353)", &long[..32])),
    ]
    .into_iter()
    .enumerate()
    {
        let incident = lab
            .incident(&format!("web-{n}"), IncidentSeverity::Critical)
            .await;
        let data = format!("ka:{}", incident.id.replace('-', ""));
        lab.telegram.happens(json!({"callback_query": {
            "id": "x", "from": {"id": BEN, "is_bot": false, "first_name": name},
            "message": message(BOT, CHAT, "what it said"), "data": data,
        }}));
        lab.telegram.call("answerCallbackQuery", n).await;
        let store = IncidentStore::new(lab.storage.pool.clone());
        let incident = store.find_by_id(&incident.id).await.unwrap().unwrap();
        assert_eq!(incident.acknowledged_by.as_deref(), Some(signed));
    }
    lab.close().await;
}

/// A device that answers to SNMP can have a check with its same id.
#[tokio::test]
async fn an_element_has_all_its_checks_in_one_page() {
    let lab = Lab::with(|config| {
        two_services(config);
        config.snmp.enabled = true;
        config.snmp.targets = serde_json::from_value(json!([
            {"id": "web", "address": "192.0.2.1", "version": "v2c", "community": "public"},
        ]))
        .unwrap();
    });
    let lab = lab.await.ready().await;
    let error = "refused";
    lab.checks("web", "Service", "http", 1, &["", error, error, error])
        .await;
    lab.checks("web", "Device", "snmp", 0, &["", ""]).await;
    lab.checks("db", "Service", "tcp", 0, &[""]).await;
    let menu = lab.ask("/estado").await;
    assert!(menu.text.starts_with("🔴 <b>1 elemento caído</b> de 3"));
    let page = lab.see(menu.button("Tienda")).await;
    let (http, snmp) = page.text.split_once("snmp · ").expect("both");
    assert!(http.contains("Estado: <b>caído</b>"), "{http}");
    assert!(http.contains("Disponibilidad: 24 h 25 %"), "{http}");
    assert!(snmp.contains("Estado: <b>bien</b>"), "{snmp}");
    assert!(snmp.contains("Disponibilidad: 24 h 100 %"), "{snmp}");
    lab.close().await;
}

#[tokio::test]
async fn something_is_silenced_for_a_while_only_once() {
    let lab = Lab::with(acting).await.ready().await;
    lab.checks("web", "Service", "http", 0, &[""]).await;
    let store = SilenceStore::new(lab.storage.pool.clone());
    let silences = || async { store.list(true, Utc::now(), 10, 0).await.unwrap().0 };
    let web = lab.ask("/buscar web").await;
    let how_long = lab.see(web.button("Silenciar")).await;
    assert!(silences().await.is_empty(), "it asks for how long");
    let (shown, notice) = lab.press(how_long.button("4 h")).await;
    assert!(notice.unwrap().starts_with("Silenciado hasta "));
    assert!(shown.unwrap().text.contains("🔕 Silenciado hasta "));
    let (_, notice) = lab.press(how_long.button("1 h")).await;
    assert!(notice.unwrap().starts_with("Ya estaba silenciado hasta "));
    let found = silences().await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].entity_id.as_deref(), Some("web"));
    assert_eq!(found[0].created_by, "telegram:ana (4242)");
    let lasts = found[0].expires_at - Utc::now();
    assert!((235..=240).contains(&lasts.num_minutes()), "{lasts}");
    // For longer is another thing
    lab.press(how_long.button("1 día")).await;
    assert_eq!(silences().await.len(), 2);
    // Nobody makes a button of 200 hours
    let (_, notice) = lab
        .press(&how_long.button("1 día").replace(":24", ":200"))
        .await;
    assert_eq!(notice.as_deref(), Some("Ese botón ya no vale"));

    let list = lab.ask("/silencios").await;
    let sure = lab.see(list.button("Quitar el 1")).await;
    assert_eq!(silences().await.len(), 2, "it asks first");
    let yes = sure.button("Sí").to_string();
    let (_, notice) = lab.press(&yes).await;
    assert_eq!(notice.as_deref(), Some("Silencio quitado"));
    let (_, notice) = lab.press(&yes).await;
    assert_eq!(notice.as_deref(), Some("Ya se había quitado"));
    assert_eq!(silences().await.len(), 1);
    lab.close().await;
}

#[tokio::test]
async fn an_anomaly_can_be_said_to_be_normal() {
    let lab = Lab::with(a_bit_of_everything).await.ready().await;
    fill(&lab).await;
    let list = lab.ask("/anomalias").await;
    let (shown, notice) = lab.press(list.button("La 1 es normal")).await;
    assert_eq!(
        notice.as_deref(),
        Some("Anotado: no avisará de lo mismo en 30 días")
    );
    assert!(shown.unwrap().text.contains("1. 🚫 <b>db</b>"));
    let said: Vec<Option<String>> =
        sqlx::query_scalar("SELECT feedback_by FROM anomalies ORDER BY started_at DESC")
            .fetch_all(&lab.storage.pool)
            .await
            .unwrap();
    assert_eq!(said[0].as_deref(), Some("telegram:ana (4242)"));
    assert!(said[1..].iter().all(Option::is_none));
    lab.close().await;
}

/// Under a notification, what the buttons show goes in another message: the notification stays.
#[tokio::test]
async fn the_buttons_of_a_notification_leave_it_as_it_is() {
    let lab = Lab::with(acting).await.ready().await;
    let incident = lab.incident("web", IncidentSeverity::Critical).await;
    let id = uuid::Uuid::parse_str(&incident.id).unwrap().simple();
    let (edited, notice) = lab.press(&format!("+i:{id}")).await;
    assert!(edited.is_none() && notice.is_none());
    let shown = Shown::of(&lab.telegram.call("sendMessage", 0).await);
    assert!(shown.text.contains("Check failed: web"), "{}", shown.text);
    // A notice is enough
    let (edited, notice) = lab.press(&format!("+ka:{id}")).await;
    assert!(edited.is_none());
    assert_eq!(notice.as_deref(), Some("Anotado: te ocupas tú"));
    let told = Shown::of(&lab.telegram.call("sendMessage", 1).await);
    assert!(
        told.text.starts_with("✋"),
        "only the notification: {}",
        told.text
    );
    let (edited, _) = lab.press(&format!("+ks:i{id}")).await;
    assert!(edited.is_none());
    let how_long = Shown::of(&lab.telegram.call("sendMessage", 2).await);
    // And that one is answered in its place
    let (edited, notice) = lab.press(how_long.button("1 h")).await;
    assert!(edited.is_some() && notice.unwrap().starts_with("Silenciado"));
    assert_eq!(lab.telegram.calls("sendMessage").len(), 3);
    lab.close().await;
}

// --- Who may ---

#[tokio::test]
async fn only_the_users_of_the_list_and_only_in_the_chat() {
    let lab = Lab::new().await.ready().await;
    let denied = AUTH_DENIED.get();
    let telegram = &lab.telegram;
    let other = |update: Value| telegram.happens(update);
    // Another chat, a private one with the same person, a channel, and somebody hidden
    other(json!({"message": message(ANA, -200, "/estado")}));
    other(json!({"message": message(ANA, ANA, "/estado")}));
    let mut hidden = message(ANA, CHAT, "/estado");
    hidden["sender_chat"] = json!({"id": CHAT, "type": "supergroup"});
    other(json!({"message": hidden}));
    other(json!({"channel_post": message(ANA, CHAT, "/estado")}));
    other(json!({"edited_message": message(ANA, CHAT, "/estado")}));
    // Things that nobody expects do not stop the rest
    other(json!({"message": {"text": 7}}));
    other(json!({"callback_query": {"id": "x", "from": {"id": ANA}}}));
    other(json!({}));
    telegram.says(EVE, "/estado");
    telegram.presses(EVE, "m");
    let refused = telegram.call("answerCallbackQuery", 0).await;
    assert_eq!(refused["text"], "No tienes permiso para usar este bot");
    // The other one of the list
    telegram.says(BEN, "/ayuda");
    let help = Shown::of(&telegram.call("sendMessage", 0).await);
    assert!(help.text.contains("Lo que entiendo"), "{}", help.text);
    assert_eq!(telegram.calls("sendMessage").len(), 1);
    assert_eq!(telegram.calls("editMessageText").len(), 0);
    // Other tests count too
    assert!(AUTH_DENIED.get() >= denied + 2);
    lab.close().await;
}

#[tokio::test]
async fn in_a_group_it_only_attends_what_is_for_it() {
    let lab = Lab::with(two_services).await.ready().await;
    let write = |text: &str| {
        lab.telegram
            .happens(json!({"message": message(ANA, CHAT, text)}))
    };
    for text in [
        "la web va lenta",
        "/estado@OtherBot",
        "/otra_cosa",
        "/",
        "@OtherBot web",
        "@netwatchbot",
        "",
    ] {
        write(text);
    }
    let mut reply = message(ANA, CHAT, "web");
    reply["reply_to_message"] = message(BEN, CHAT, "¿qué hago?");
    lab.telegram.happens(json!({"message": reply}));
    reply["reply_to_message"] = message(BOT, CHAT, "¿de cuál?");
    lab.telegram.happens(json!({"message": reply}));
    write("¿qué tal va db, @netwatchBOT?");
    let web = Shown::of(&lab.telegram.call("sendMessage", 0).await);
    assert!(web.text.contains("<b>Tienda</b>"), "{}", web.text);
    let db = Shown::of(&lab.telegram.call("sendMessage", 1).await);
    assert!(db.text.contains("<b>db</b>"), "{}", db.text);
    assert_eq!(lab.telegram.calls("sendMessage").len(), 2);
    lab.close().await;
}

#[tokio::test]
async fn in_a_private_chat_everything_is_for_the_bot() {
    let private = |config: &mut Config| {
        two_services(config);
        config.telegram_bot.chat_id = ANA.to_string();
    };
    let lab = Lab::with(private).await.ready().await;
    lab.telegram
        .happens(json!({"message": message(ANA, ANA, "¿y la tienda?")}));
    let call = lab.telegram.call("sendMessage", 0).await;
    assert_eq!(call["chat_id"], ANA.to_string());
    assert!(call["text"].as_str().unwrap().contains("<b>Tienda</b>"));
    lab.telegram
        .happens(json!({"message": message(ANA, ANA, "/otra_cosa")}));
    let call = lab.telegram.call("sendMessage", 1).await;
    assert!(call["text"]
        .as_str()
        .unwrap()
        .contains("No conozco <code>/otra_cosa</code>"));
    lab.close().await;
}

#[tokio::test]
async fn nobody_can_ask_without_end() {
    let few = |config: &mut Config| config.telegram_bot.per_user_rate_limit = 2;
    let lab = Lab::with(few).await.ready().await;
    lab.ask("/ayuda").await;
    lab.ask("/ayuda").await;
    lab.telegram.says(ANA, "/ayuda");
    let (shown, notice) = lab.press("m").await;
    assert!(shown.is_none());
    assert!(notice.unwrap().contains("Vas muy deprisa"));
    assert_eq!(lab.telegram.calls("sendMessage").len(), 2);
    // It is each one's limit
    lab.telegram.says(BEN, "/ayuda");
    lab.telegram.call("sendMessage", 2).await;
    lab.close().await;
}

#[tokio::test]
async fn a_button_that_nobody_made_does_nothing() {
    let lab = Lab::with(acting).await.ready().await;
    for data in [
        "",
        "zz",
        "i:1",
        "+",
        "m;DROP TABLE incidents",
        "e:000000000000",
    ] {
        let (shown, notice) = lab.press(data).await;
        assert!(shown.is_none(), "{data}");
        let notice = notice.unwrap();
        assert!(
            notice.contains("ya no vale") || notice.contains("ya no existe"),
            "{notice}"
        );
    }
    lab.close().await;
}

// --- Listening ---

#[tokio::test]
async fn what_was_asked_while_it_was_stopped_is_not_attended() {
    let telegram = Telegram::default();
    telegram.says(ANA, "/estado");
    telegram.says(ANA, "/hosts");
    let lab = Lab::attending(telegram, |_| {}).await.ready().await;
    let help = lab.ask("/ayuda").await;
    assert!(help.text.contains("Lo que entiendo"), "{}", help.text);
    assert_eq!(lab.telegram.calls("sendMessage").len(), 1);

    let polls = lab.telegram.inner.lock().unwrap().polls.clone();
    assert_eq!(
        (&polls[0]["offset"], &polls[0]["timeout"]),
        (&json!(-1), &json!(0))
    );
    assert_eq!(
        (&polls[1]["offset"], &polls[1]["timeout"]),
        (&json!(3), &json!(30))
    );
    assert_eq!(
        polls[1]["allowed_updates"],
        json!(["message", "callback_query"])
    );
    // What Telegram suggests when somebody writes `/`
    let suggested = &lab.telegram.calls("setMyCommands")[0];
    assert_eq!(suggested["scope"], json!({"type": "chat", "chat_id": CHAT}));
    let commands = suggested["commands"].as_array().unwrap();
    assert!(
        commands.iter().any(|c| c["command"] == "estado"),
        "{commands:?}"
    );
    for command in commands {
        let name = command["command"].as_str().unwrap();
        let valid = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
        assert!(
            (1..=32).contains(&name.len()) && name.chars().all(valid),
            "{name}"
        );
        let description = command["description"].as_str().unwrap();
        assert!(
            (1..=256).contains(&description.chars().count()),
            "{description}"
        );
    }
    lab.close().await;
}

/// The numbers of the updates only go up while there are some. After a week without them, the next
/// one has any number.
#[tokio::test]
async fn it_goes_on_when_the_numbers_begin_again() {
    let telegram = Telegram::default();
    telegram.renumbers(5000);
    telegram.says(ANA, "/estado");
    let lab = Lab::attending(telegram, |_| {}).await.ready().await;
    lab.telegram.renumbers(100);
    for n in 0..3 {
        lab.ask("/ayuda").await;
        assert_eq!(lab.telegram.calls("sendMessage").len(), n + 1);
    }
    lab.close().await;
}

#[tokio::test]
async fn it_listens_again_after_an_error() {
    let telegram = Telegram::default();
    let error = json!({"ok": false, "error_code": 502, "description": "Bad Gateway"});
    telegram
        .inner
        .lock()
        .unwrap()
        .failures
        .push_back((502, error));
    let lab = Lab::attending(telegram, |_| {}).await;
    // The pause is of two seconds the first time
    while lab.telegram.polls() < 3 {
        tokio::time::sleep(Seconds::from_millis(20)).await;
    }
    lab.ask("/ayuda").await;
    lab.close().await;
}

/// With 409 somebody else reads the updates, and with 401 the token is not good: it does not
/// insist every few seconds.
#[tokio::test]
async fn what_does_not_change_by_itself_is_not_asked_all_the_time() {
    let answers = [(409, "Conflict"), (401, "Unauthorized"), (404, "Not Found")];
    let at_once = answers.map(async |(code, description)| {
        let telegram = Telegram::default();
        let error = json!({"ok": false, "error_code": code, "description": description});
        telegram
            .inner
            .lock()
            .unwrap()
            .failures
            .push_back((code, error));
        let lab = Lab::attending(telegram, |_| {}).await;
        while lab.telegram.polls() < 1 {
            tokio::time::sleep(Seconds::from_millis(5)).await;
        }
        tokio::time::sleep(Seconds::from_millis(2500)).await;
        assert_eq!(lab.telegram.polls(), 1, "{description}");
        // The shutdown does not wait for the end of the pause
        let started = Instant::now();
        lab.close().await;
        assert!(started.elapsed() < Seconds::from_secs(1));
    });
    futures::future::join_all(at_once).await;
}

#[tokio::test]
async fn the_shutdown_does_not_wait_for_news() {
    let lab = Lab::new().await.ready().await;
    let started = Instant::now();
    lab.close().await;
    assert!(
        started.elapsed() < Seconds::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_message_that_cannot_be_changed_is_sent_again() {
    let lab = Lab::new().await.ready().await;
    lab.telegram.inner.lock().unwrap().no_edits = true;
    lab.press("n").await;
    let sent = Shown::of(&lab.telegram.call("sendMessage", 0).await);
    assert!(sent.text.contains("<b>Netwatch "), "{}", sent.text);
    lab.close().await;
}

#[tokio::test]
async fn without_anybody_in_the_list_it_does_not_even_listen() {
    let nobody = |config: &mut Config| config.telegram_bot.allowed_user_ids = Some("x, ".into());
    let lab = Lab::with(nobody).await;
    let ended = tokio::time::timeout(Seconds::from_secs(5), lab.bot).await;
    ended.expect("it should end by itself").unwrap();
    assert_eq!(lab.telegram.polls(), 0);
}

#[test]
fn a_command_is_read_as_telegram_writes_it() {
    let read = |text: &str| parse_command(text, Some("NetwatchBot"));
    let command = |name: &str, arguments: &[&str]| {
        let arguments = arguments.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        Some((name.to_string(), arguments))
    };
    assert_eq!(read("/estado"), command("estado", &[]));
    assert_eq!(
        read(" /Checks@netwatchbot  down 5 "),
        command("checks", &["down", "5"])
    );
    assert_eq!(read("/checks@otherbot down"), None);
    assert_eq!(read("estado"), None);
    assert_eq!(read("/"), None);
    assert_eq!(read("/@netwatchbot"), None);
    // Until it knows its name, it cannot tell
    assert_eq!(parse_command("/estado@who", None), command("estado", &[]));
}

#[test]
fn a_wrong_configuration_of_the_bot_is_refused() {
    let with = |change: fn(&mut Config)| {
        let mut config = Config::default();
        config.telegram_bot.commands_enabled = true;
        config.telegram_bot.chat_id = CHAT.to_string();
        change(&mut config);
        config.validate().map_err(|e| e.to_string())
    };
    with(|_| {}).unwrap();
    type Change = fn(&mut Config);
    let wrong: [(Change, &str); 5] = [
        (
            |c| c.telegram_bot.polling_timeout_seconds = 51,
            "polling_timeout_seconds",
        ),
        (
            |c| c.telegram_bot.per_user_rate_limit = 0,
            "per_user_rate_limit",
        ),
        (
            |c| c.telegram_bot.max_concurrent_commands = 0,
            "max_concurrent_commands",
        ),
        (
            |c| c.telegram_bot.command_timeout_seconds = 0,
            "command_timeout_seconds",
        ),
        (
            |c| c.telegram_bot.chat_id = "@channel".to_string(),
            "TELEGRAM_CHAT_ID",
        ),
    ];
    for (change, named) in wrong {
        let error = with(change).unwrap_err();
        assert!(error.contains(named), "{error}");
    }
    // It is enough for the notifications
    with(|c| {
        c.telegram_bot.commands_enabled = false;
        c.telegram_bot.chat_id = "@channel".to_string();
    })
    .unwrap();
}

#[test]
fn the_default_api_is_the_public_one() {
    let base = netwatch::config::TelegramNotifierConfig::default().api_base();
    assert_eq!(base, "https://api.telegram.org");
}
