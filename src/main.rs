mod app;
mod engine;
mod ui;

use engine::scanner;
use engine::types::{ScanEvent, ScanKind};
use engine::Engine;
use std::path::PathBuf;
use std::sync::Arc;

fn print_help() {
    println!(
        "Linux Defender 1.0 — Windows Security for Linux\n\n\
         USAGE:\n\
           linux-defender                     Graphical interface\n\
           linux-defender --scan <path>        Command-line scan\n\
           linux-defender --scan <path> --deep --json\n\
           linux-defender --update             Update signature databases\n\
           linux-defender --update-web         Update the malicious-site blocklist\n\
           linux-defender --db-info            Show database statistics\n\
           linux-defender --vpn-status         Show self-hosted VPN status\n\
           linux-defender --vpn-import <file> [--vpn-location CA]  Import a VPN profile\n\
           linux-defender --vpn-connect <name> Connect a VPN profile\n\
           linux-defender --vpn-disconnect <name> Disconnect a VPN profile\n\
           linux-defender --vpn-assign <CC> --vpn-connection <name>  Assign a profile\n\
           linux-defender --vpn-delete <name>  Delete a VPN profile + assignment\n\
           linux-defender --sandbox <file>     Detonate a file in bubblewrap\n\
           linux-defender --quarantine-list    List quarantined items\n\
           linux-defender --restore-all        Restore all quarantined items\n\
           linux-defender --restore <id>       Restore one specific item\n\
           linux-defender --help\n\n\
         GUI shortcut: drag and drop a file or folder to analyze it."
    );
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // The GNOME Settings shortcut launches `linuxdefender://…`. Turn the URI
    // into a page selection and keep it out of the CLI flag parser.
    for uri in args.iter().filter(|a| a.starts_with("linuxdefender://")) {
        if uri.contains("vpn") {
            std::env::set_var("LDEF_PAGE", "vpn");
        }
    }
    args.retain(|a| !a.starts_with("linuxdefender://"));
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return;
    }
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let value = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    if has("--version") || has("-V") {
        println!("Linux Defender {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if has("--update") {
        let settings = engine::settings::Settings::load();
        let ok = engine::database::update_database(&settings, |line| println!("{line}"));
        if ok {
            println!("Update complete. Restart the application or use --db-info.");
        }
        return;
    }
    if has("--update-web") {
        let settings = engine::settings::Settings::load();
        let url = if settings.blocklist_url.trim().is_empty() {
            engine::web::DEFAULT_BLOCKLIST_URL.to_string()
        } else {
            settings.blocklist_url.clone()
        };
        match engine::web::update_blocklist_now(&url) {
            Ok(count) => println!("Blocklist updated: {count} domains."),
            Err(e) => {
                eprintln!("Blocklist update failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if has("--vpn-status") {
        let store = engine::vpn::VpnStore::load();
        println!(
            "NetworkManager: {}",
            if engine::vpn::nmcli_available() {
                "available"
            } else {
                "missing"
            }
        );
        println!(
            "OpenVPN plugin: {}",
            if engine::vpn::openvpn_plugin_available() {
                "available"
            } else {
                "missing (sudo apt install network-manager-openvpn)"
            }
        );
        let proton = engine::vpn::protonvpn_status();
        println!(
            "Proton VPN CLI: {}",
            if proton.installed { "installed" } else { "missing" }
        );
        if proton.installed {
            println!(
                "Proton status : {}",
                if proton.connected { "connected" } else { "disconnected" }
            );
            if let Some(country) = &proton.country { println!("Proton country: {country}"); }
            if let Some(server) = &proton.server { println!("Proton server : {server}"); }
            println!("Remaining time: {}", proton.remaining);
            if !proton.signed_in && !proton.connected {
                println!("Proton account: not signed in (run: protonvpn signin)");
            }
        }
        match engine::vpn::status() {
            Ok(st) if st.connected => {
                println!(
                    "Status        : connected{}",
                    st.connection
                        .as_ref()
                        .map(|c| format!(" via {c}"))
                        .unwrap_or_default()
                );
                if let Some(device) = &st.device {
                    println!("Device        : {device}");
                }
                if let Some(address) = &st.address {
                    println!("Address       : {address}");
                }
                match st.handshake_ok {
                    Some(true) => println!("Handshake     : recent"),
                    Some(false) => {
                        println!("Handshake     : stale (server not responding?)")
                    }
                    None => {}
                }
            }
            Ok(_) => println!("Status        : not connected"),
            Err(e) => println!("Status        : error ({e})"),
        }
        println!();
        println!("Base locations:");
        for loc in engine::vpn::locations() {
            let assigned = store.connection_for(loc.code).unwrap_or("(no profile)");
            println!(
                "  {:<3} {:<14} {:<14} {}",
                loc.code, loc.country, loc.city, assigned
            );
        }
        println!();
        match engine::vpn::list_connections() {
            Ok(list) if list.is_empty() => println!("No imported VPN profiles."),
            Ok(list) => {
                println!("Imported profiles:");
                for c in list {
                    println!(
                        "  {:<28} {:<10} {}",
                        c.name,
                        c.display_kind(),
                        if c.active { "connected" } else { "inactive" }
                    );
                }
            }
            Err(e) => println!("Cannot list VPN profiles: {e}"),
        }
        return;
    }
    if let Some(file) = value("--vpn-import") {
        let code = value("--vpn-location");
        let preferred = code
            .as_deref()
            .and_then(engine::vpn::location)
            .map(engine::vpn::suggested_name);
        match engine::vpn::import_config(PathBuf::from(&file).as_path(), preferred.as_deref()) {
            Ok(name) => {
                if let Some(code) = code {
                    let mut store = engine::vpn::VpnStore::load();
                    store.assign(&code, &name);
                    if let Err(e) = store.save() {
                        eprintln!("Imported {name}, but cannot save assignment: {e}");
                    } else {
                        println!("Imported {name} and assigned it to {code}.");
                    }
                } else {
                    println!("Imported {name}.");
                }
            }
            Err(e) => {
                eprintln!("Import failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(name) = value("--vpn-connect") {
        match engine::vpn::connect(&name) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("VPN connection failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(name) = value("--vpn-disconnect") {
        match engine::vpn::disconnect(&name) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("VPN disconnection failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(code) = value("--vpn-assign") {
        let Some(loc) = engine::vpn::location(&code) else {
            eprintln!("Unknown location code: {code}");
            eprintln!("Valid codes: CA, JP, MX, NL, NO, PL, RO, SG, CH, US.");
            std::process::exit(2);
        };
        let Some(name) = value("--vpn-connection") else {
            eprintln!("Usage: linux-defender --vpn-assign <CC> --vpn-connection <name>");
            std::process::exit(2);
        };
        let connections = engine::vpn::list_connections().unwrap_or_default();
        if !connections.iter().any(|c| c.name == name) {
            eprintln!("No imported VPN profile named {name}.");
            std::process::exit(1);
        }
        let mut store = engine::vpn::VpnStore::load();
        store.assign(loc.code, &name);
        match store.save() {
            Ok(()) => println!("Assigned {name} to {} ({}).", loc.country, loc.code),
            Err(e) => {
                eprintln!("Cannot save assignment: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(name) = value("--vpn-delete") {
        let mut store = engine::vpn::VpnStore::load();
        let was_assigned = store
            .assignments
            .iter()
            .any(|(_, connection)| connection == &name);
        match engine::vpn::delete(&name) {
            Ok(()) => {
                if was_assigned {
                    store
                        .assignments
                        .retain(|_, connection| connection != &name);
                    if let Err(e) = store.save() {
                        eprintln!("Deleted {name}, but cannot update assignments: {e}");
                        std::process::exit(1);
                    }
                }
                println!("Deleted VPN profile {name}.");
            }
            Err(e) => {
                eprintln!("Cannot delete {name}: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if has("--db-info") || has("--reload-db") {
        let e = Engine::new();
        e.load_databases();
        let st = e.db_status.read().clone();
        println!("Folder        : {}", st.directory);
        println!("Files         : {}", st.files_loaded);
        println!("Hashes        : {}", st.hash_signatures);
        println!("Patterns      : {}", st.pattern_signatures);
        println!("Logical       : {}", st.logical_signatures);
        println!("Trusted (FP)  : {}", st.trusted_hashes);
        println!("Errors        : {}", st.errors);
        println!("Last scan     : {}", st.last_loaded);
        println!("AI model      : {} v{} ({} parameters)", 
            engine::ml::ThreatNet::global().name(),
            engine::ml::ThreatNet::global().version(),
            engine::ml::ThreatNet::global().parameter_count());
        return;
    }
    if has("--quarantine-list") || has("--restore-all") || has("--restore") {
        let mut q = match engine::quarantine::Quarantine::open() {
            Ok(q) => q,
            Err(e) => {
                eprintln!("Quarantine inaccessible: {e}");
                std::process::exit(2);
            }
        };
        if has("--quarantine-list") {
            if q.entries().is_empty() {
                println!("Quarantine empty.");
            }
            for e in q.entries() {
                println!(
                    "{}  {:<9}  {}  ({})",
                    e.meta.id,
                    format!("{:?}", e.meta.severity),
                    e.meta.original_path.display(),
                    e.meta.name
                );
            }
            return;
        }
        let ids: Vec<String> = if let Some(id) = value("--restore") {
            vec![id]
        } else {
            q.entries().iter().map(|e| e.meta.id.clone()).collect()
        };
        let mut failures = 0;
        for id in ids {
            match q.restore(&id) {
                Ok(path) => println!("Restored: {}", path.display()),
                Err(e) => {
                    eprintln!("Restore failed ({id}): {e}");
                    failures += 1;
                }
            }
        }
        if failures > 0 {
            std::process::exit(1);
        }
        return;
    }
    if let Some(file) = value("--sandbox") {
        let path = PathBuf::from(file);
        let cfg = engine::sandbox::SandboxConfig::default();
        println!("Bubblewrap sandbox: {}", engine::sandbox::available());
        let result = engine::sandbox::run_sample(&path, &cfg, &|line| println!("{line}"));
        println!("\nResult: {:?}", result);
        return;
    }
    if let Some(target) = value("--scan") {
        run_cli_scan(PathBuf::from(target), has("--deep"), has("--json"));
        return;
    }
    if !args.is_empty() {
        eprintln!("Unknown option. Use --help.");
        std::process::exit(2);
    }
    if let Err(e) = app::run() {
        eprintln!("Interface error: {e}");
        std::process::exit(1);
    }
}

fn run_cli_scan(target: PathBuf, deep: bool, json: bool) {
    if !target.exists() {
        eprintln!("Path not found: {}", target.display());
        std::process::exit(2);
    }
    let engine = Engine::new();
    engine.load_databases();
    let st = engine.db_status.read().clone();
    if !json {
        eprintln!(
            "Databases: {} signatures ({} hashes, {} patterns, {} logical) — AI {}.",
            st.hash_signatures + st.pattern_signatures + st.logical_signatures,
            st.hash_signatures,
            st.pattern_signatures,
            st.logical_signatures,
            engine::ml::ThreatNet::global().name()
        );
    }
    let is_dir = target.is_dir();
    let kind = if is_dir {
        ScanKind::Folder
    } else {
        ScanKind::File
    };
    let force = deep || !is_dir;
    let session = scanner::start_scan(Arc::clone(&engine), vec![target], kind, force);
    let mut last = std::time::Instant::now();
    for event in &session.rx {
        match event {
            ScanEvent::Progress(p) => {
                if !json && last.elapsed().as_secs() >= 1 {
                    last = std::time::Instant::now();
                    eprintln!(
                        "\r{} files • {} deeply analyzed • {} threats • {}",
                        p.files_seen,
                        p.files_deep,
                        p.threats,
                        truncate(&p.current, 60)
                    );
                }
            }
            ScanEvent::Detection(d) => {
                if !json {
                    eprintln!(
                        "\n[{}] {} — {}\n    {}",
                        d.severity.label(),
                        d.name,
                        d.path.display(),
                        d.details.first().cloned().unwrap_or_default()
                    );
                    if let Some(note) = &d.ai_note {
                        eprintln!("    AI: {note}");
                    }
                }
            }
            ScanEvent::DetectionNote { .. } => {}
            ScanEvent::Log(line) => {
                if !json {
                    eprintln!("  · {line}");
                }
            }
            ScanEvent::Finished(report) => {
                if json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    eprintln!(
                        "\nCompleted in {:.1}s • {} files • {} analyzed • {} threats • {} suspects",
                        report.duration_ms as f64 / 1000.0,
                        report.stats.files_seen,
                        report.stats.files_deep,
                        report.stats.threats,
                        report.stats.suspects
                    );
                }
                std::process::exit(if report.stats.threats > 0 { 1 } else { 0 });
            }
            ScanEvent::Failed(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}
