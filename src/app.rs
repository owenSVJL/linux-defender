use crate::engine::heuristics;
use crate::engine::quarantine::Quarantine;
use crate::engine::sandbox::{self, SandboxConfig, SandboxResult};
use crate::engine::scanner;
use crate::engine::settings::{data_dir, Settings};
use crate::engine::types::*;
use crate::engine::util::{format_bytes, format_duration, open_in_file_manager, short_hash};
use crate::engine::vpn::{self, VpnConnection, VpnStatus, VpnStore};
use crate::engine::web::{self, SiteAlert, WebEvent};
use crate::engine::Engine;
use crate::ui::{self, Icon, ShieldSymbol};
use crossbeam_channel::{unbounded, Receiver, Sender, TryRecvError};
use eframe::egui::{
    self, Align, Align2, Color32, Frame, Layout, Margin, RichText, Rounding, ScrollArea, Sense,
    Stroke, TextEdit, Vec2,
};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
#[derive(Debug)]
enum Page {
    Home,
    Protection,
    Analyze,
    Quarantine,
    Databases,
    Firewall,
    Web,
    Vpn,
    AppControl,
    Device,
    Settings,
}

impl Page {
    fn title(self) -> &'static str {
        match self {
            Page::Home => "Home",
            Page::Protection => "Protection against viruses and threats",
            Page::Analyze => "Scan & sandbox",
            Page::Quarantine => "Quarantine",
            Page::Databases => "Signature databases",
            Page::Firewall => "Firewall & network protection",
            Page::Web => "Web protection",
            Page::Vpn => "VPN & privacy",
            Page::AppControl => "App & browser control",
            Page::Device => "Device security",
            Page::Settings => "Settings",
        }
    }
}

struct ActiveScan {
    rx: Receiver<ScanEvent>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    paused: Arc<std::sync::atomic::AtomicBool>,
    kind: ScanKind,
}

struct Toast {
    text: String,
    danger: bool,
    at: Instant,
}

#[derive(Default)]
struct DropState {
    path: Option<PathBuf>,
    is_dir: bool,
    analyzing: bool,
    analysis: Option<FileAnalysis>,
    error: Option<String>,
    folder_report: Option<ScanReport>,
    folder_active: bool,
    quarantined: bool,
}

enum SandboxMsg {
    Log(String),
    Done(SandboxResult),
}

#[derive(Default)]
struct SandboxState {
    target: Option<PathBuf>,
    running: bool,
    rx: Option<Receiver<SandboxMsg>>,
    logs: VecDeque<String>,
    result: Option<SandboxResult>,
    elapsed: Option<Instant>,
}

struct DbUpdateState {
    rx: Option<Receiver<String>>,
    logs: VecDeque<String>,
    running: bool,
}

impl Default for DbUpdateState {
    fn default() -> Self {
        Self {
            rx: None,
            logs: VecDeque::new(),
            running: false,
        }
    }
}

#[derive(Default)]
struct WebState {
    blocklist_count: usize,
    blocklist_updated: String,
    alerts: VecDeque<SiteAlert>,
    /// (time, severity, path, finding)
    downloads: VecDeque<(String, String, String, String)>,
    scanned: usize,
    log: VecDeque<String>,
    error: Option<String>,
}

enum VpnUiAction {
    Connect(String),
    Disconnect(String),
    Assign(String, String),
    Unassign(String),
    Delete(String),
    Import,
    Browse,
    Refresh,
    ProtonConnect(Option<String>),
    ProtonDisconnect,
    ProtonRefresh,
    ProtonSignIn,
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s)
}

struct VpnMsg {
    result: Result<String, String>,
}

struct VpnOp {
    rx: Receiver<VpnMsg>,
    label: String,
}

#[derive(Default)]
struct VpnState {
    store: VpnStore,
    connections: Vec<VpnConnection>,
    status: VpnStatus,
    log: VecDeque<String>,
    error: Option<String>,
    import_path: String,
    import_code: Option<String>,
    op: Option<VpnOp>,
    busy: bool,
    nmcli: bool,
    openvpn_ready: bool,
    pending_delete: Option<String>,
    last_refresh: Option<Instant>,
    // Proton VPN (official CLI / free plan)
    proton: vpn::ProtonStatus,
    proton_connected_since: Option<Instant>,
    proton_country: Option<String>,
}

#[derive(Default)]
struct FirewallState {
    backend: String,
    status: String,
    rules: String,
    busy: bool,
    last_refresh: Option<Instant>,
    message: Option<String>,
    port: String,
    proto: String,
    rule_action: String,
    source: String,
}

#[derive(Default)]
struct SystemInfo {
    kernel: String,
    hostname: String,
    firewall: String,
    firewall_detail: String,
    apparmor: String,
    apparmor_detail: String,
    secure_boot: String,
    luks: String,
    tpm: String,
    profiles: String,
}

pub struct App {
    engine: Arc<Engine>,
    page: Page,
    settings: Settings,
    history: Vec<ScanReport>,
    last_report: Option<ScanReport>,
    scan: Option<ActiveScan>,
    progress: ScanProgress,
    scan_logs: VecDeque<String>,
    threats: Vec<Detection>,
    drop: DropState,
    drop_rx: Option<Receiver<Result<FileAnalysis, String>>>,
    sandbox: SandboxState,
    quarantine: Option<Quarantine>,
    quarantine_error: Option<String>,
    toast: Option<Toast>,
    search: String,
    manual_path: String,
    exclusions_text: String,
    quick_roots_text: String,
    db_urls_text: String,
    show_options: bool,
    confirm_full: bool,
    db_update: DbUpdateState,
    system: SystemInfo,
    system_loaded: bool,
    last_db_loading: bool,
    pending_analysis: Option<PathBuf>,
    pending_quick: bool,
    web_rx: Receiver<WebEvent>,
    web_tx: Sender<WebEvent>,
    web_stop: Arc<std::sync::atomic::AtomicBool>,
    web: WebState,
    vpn: VpnState,
    firewall: FirewallState,
    download_dirs_text: String,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        ui::setup(&cc.egui_ctx);
        let engine = Engine::new();
        let settings = engine.settings_snapshot();
        let history = load_history();
        let quarantine = match Quarantine::open() {
            Ok(q) => Some(q),
            Err(e) => {
                eprintln!("Quarantine unavailable: {e}");
                None
            }
        };
        let quarantine_error = if quarantine.is_none() {
            Some("Quarantine folder is inaccessible.".to_string())
        } else {
            None
        };
        let db_engine = engine.clone();
        thread::spawn(move || {
            db_engine.load_databases();
        });
        let mut threats = history
            .first()
            .map(|r| r.detections.clone())
            .unwrap_or_default();
        if let Some(q) = &quarantine {
            let paths: std::collections::HashSet<PathBuf> =
                q.entries().iter().map(|e| e.meta.original_path.clone()).collect();
            threats.retain(|d| !paths.contains(&d.path));
        }
        let exclusions_text = settings.exclusions.join("\n");
        let quick_roots_text = settings.quick_roots.join("\n");
        let db_urls_text = settings.db_urls.join("\n");
        let download_dirs_text = settings.download_dirs.join("\n");
        let (web_tx, web_rx) = unbounded();
        let web_stop = web::spawn(engine.clone(), web_tx.clone());
        let page = match std::env::var("LDEF_PAGE").unwrap_or_default().to_lowercase().as_str() {
            "protection" => Page::Protection,
            "analyze" => Page::Analyze,
            "quarantine" => Page::Quarantine,
            "databases" => Page::Databases,
            "firewall" => Page::Firewall,
            "web" => Page::Web,
            "vpn" => Page::Vpn,
            "appcontrol" => Page::AppControl,
            "device" => Page::Device,
            "settings" => Page::Settings,
            _ => Page::Home,
        };
        let mut app = Self {
            engine,
            page,
            settings,
            last_report: history.first().cloned(),
            history,
            scan: None,
            progress: ScanProgress::default(),
            scan_logs: VecDeque::new(),
            threats,
            drop: DropState::default(),
            drop_rx: None,
            sandbox: SandboxState::default(),
            quarantine,
            quarantine_error,
            toast: None,
            search: String::new(),
            manual_path: String::new(),
            exclusions_text,
            quick_roots_text,
            db_urls_text,
            show_options: false,
            confirm_full: false,
            db_update: DbUpdateState::default(),
            system: SystemInfo::default(),
            system_loaded: false,
            last_db_loading: true,
            pending_analysis: None,
            pending_quick: false,
            web_rx,
            web_tx,
            web_stop,
            web: WebState::default(),
            vpn: VpnState {
                store: VpnStore::load(),
                nmcli: vpn::nmcli_available(),
                ..Default::default()
            },
            firewall: FirewallState {
                port: "22".into(),
                proto: "tcp".into(),
                rule_action: "allow".into(),
                ..Default::default()
            },
            download_dirs_text,
        };
        app.refresh_vpn();
        if let Ok(target) = std::env::var("LDEF_SCAN") {
            if target == "quick" {
                app.start_quick();
            } else if !target.is_empty() {
                app.analyze_dropped(PathBuf::from(target));
            }
        } else if let Ok(target) = std::env::var("LDEF_SANDBOX") {
            if !target.is_empty() {
                app.page = Page::Analyze;
                app.drop.path = Some(PathBuf::from(&target));
                app.drop.is_dir = false;
                app.start_sandbox(Path::new(&target));
            }
        }
        app
    }

    fn db_loading(&self) -> bool {
        self.engine.db_status.read().loading
    }

    fn db_status(&self) -> DbStatus {
        self.engine.db_status.read().clone()
    }

    fn toast(&mut self, text: impl Into<String>, danger: bool) {
        self.toast = Some(Toast {
            text: text.into(),
            danger,
            at: Instant::now(),
        });
    }

    fn persist_settings(&mut self) {
        self.settings.exclusions = self
            .exclusions_text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        self.settings.quick_roots = self
            .quick_roots_text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        self.settings.db_urls = self
            .db_urls_text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        self.settings.download_dirs = self
            .download_dirs_text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        self.engine.set_settings(self.settings.clone());
        match self.settings.save() {
            Ok(_) => self.toast("Settings saved.", false),
            Err(e) => self.toast(format!("Cannot save settings: {e}"), true),
        }
    }

    fn save_history(&self) {
        let _ = std::fs::create_dir_all(data_dir());
        let path = data_dir().join("history.json");
        if let Ok(text) = serde_json::to_vec_pretty(&self.history) {
            let _ = std::fs::write(path, text);
        }
    }

    fn start_scan(&mut self, kind: ScanKind, roots: Vec<PathBuf>, force_deep: bool) {
        if self.db_loading() {
            self.toast("Signature databases are still loading.", true);
            return;
        }
        let roots: Vec<PathBuf> = roots.into_iter().filter(|p| p.exists()).collect();
        if roots.is_empty() {
            self.toast("No location to scan.", true);
            return;
        }
        if let Some(scan) = &self.scan {
            scan.cancel.store(true, Ordering::Relaxed);
        }
        self.threats.clear();
        self.scan_logs.clear();
        self.progress = ScanProgress {
            kind: Some(kind),
            ..Default::default()
        };
        self.drop.folder_report = None;
        self.drop.folder_active = kind == ScanKind::Folder;
        if kind == ScanKind::Folder {
            self.drop.analyzing = true;
        }
        let session = scanner::start_scan(self.engine.clone(), roots, kind, force_deep);
        self.scan = Some(ActiveScan {
            rx: session.rx,
            cancel: session.cancel,
            paused: session.paused,
            kind,
        });
        if kind == ScanKind::Quick || kind == ScanKind::Full {
            self.page = Page::Protection;
        }
    }

    fn start_quick(&mut self) {
        if self.db_loading() {
            self.pending_quick = true;
            self.toast("Loading signatures… the quick scan will start automatically.", false);
            return;
        }
        let roots: Vec<PathBuf> = self
            .settings
            .quick_roots
            .iter()
            .map(PathBuf::from)
            .collect();
        self.start_scan(ScanKind::Quick, roots, false);
    }

    fn start_full(&mut self) {
        self.confirm_full = false;
        self.start_scan(ScanKind::Full, vec![PathBuf::from("/")], false);
    }

    fn analyze_dropped(&mut self, path: PathBuf) {
        if self.db_loading() {
            self.page = Page::Analyze;
            self.drop = DropState {
                path: Some(path.clone()),
                is_dir: path.is_dir(),
                ..Default::default()
            };
            self.pending_analysis = Some(path);
            self.toast("Loading signatures… the scan will start automatically.", false);
            return;
        }
        let is_dir = path.is_dir();
        self.page = Page::Analyze;
        self.drop = DropState {
            path: Some(path.clone()),
            is_dir,
            analyzing: true,
            ..Default::default()
        };
        self.manual_path = path.display().to_string();
        if is_dir {
            self.start_scan(ScanKind::Folder, vec![path], true);
        } else {
            let (tx, rx) = unbounded();
            self.drop_rx = Some(rx);
            let engine = self.engine.clone();
            thread::spawn(move || {
                let settings = engine.settings_snapshot();
                let result = (|| {
                    let meta = std::fs::metadata(&path)
                        .map_err(|e| format!("File inaccessible: {e}"))?;
                    heuristics::analyze_file(&path, &meta, &settings, &engine.db.read(), true)
                        .map_err(|e| format!("Scan failed: {e}"))
                })();
                let _ = tx.send(result);
            });
        }
    }

    fn start_sandbox(&mut self, path: &Path) {
        if !sandbox::available() {
            self.toast("bubblewrap is required: sudo apt install bubblewrap", true);
            return;
        }
        eprintln!("Sandbox: {}", path.display());
        let (tx, rx) = unbounded();
        self.sandbox = SandboxState {
            target: Some(path.to_path_buf()),
            running: true,
            rx: Some(rx),
            logs: VecDeque::new(),
            result: None,
            elapsed: Some(Instant::now()),
        };
        let cfg = SandboxConfig {
            timeout_secs: self.settings.sandbox_timeout_secs,
            memory_mb: self.settings.sandbox_memory_mb,
            network: self.settings.sandbox_network,
            trace: true,
        };
        let path = path.to_path_buf();
        thread::spawn(move || {
            let log_tx = tx.clone();
            let logger = move |line: String| {
                let _ = log_tx.send(SandboxMsg::Log(line));
            };
            let result = sandbox::run_sample(&path, &cfg, &logger);
            let _ = tx.send(SandboxMsg::Done(result));
        });
    }

    fn quarantine_detection(&mut self, detection: &Detection) {
        let Some(q) = self.quarantine.as_mut() else {
            self.toast("Quarantine unavailable.", true);
            return;
        };
        match q.quarantine(&detection.path, detection) {
            Ok(_) => {
                self.threats.retain(|d| d.path != detection.path);
                self.drop.quarantined = true;
                self.toast(
                    format!("{} quarantined (encrypted).", detection.path.display()),
                    false,
                );
                if let Some(report) = &mut self.last_report {
                    report.detections.retain(|d| d.path != detection.path);
                }
            }
            Err(e) => self.toast(format!("Quarantine failed: {e}"), true),
        }
    }

    fn import_db_drop(&mut self, path: PathBuf) {
        let dir = crate::engine::settings::db_dir();
        let _ = std::fs::create_dir_all(&dir);
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "import.db".into());
        let target = dir.join(name);
        match std::fs::copy(&path, &target) {
            Ok(_) => {
                self.toast(
                    format!("Database imported: {}. Reloading…", target.display()),
                    false,
                );
                let engine = self.engine.clone();
                thread::spawn(move || engine.load_databases());
            }
            Err(e) => self.toast(format!("Database import failed: {e}"), true),
        }
    }

    fn start_db_update(&mut self) {
        if self.db_update.running {
            return;
        }
        let (tx, rx) = unbounded();
        self.db_update.rx = Some(rx);
        self.db_update.logs.clear();
        self.db_update.running = true;
        let settings = self.settings.clone();
        let engine = self.engine.clone();
        thread::spawn(move || {
            let _ = tx.send("Updating signature sources…".into());
            let ok = crate::engine::database::update_database(&settings, |line| {
                let _ = tx.send(line);
            });
            let _ = tx.send(if ok {
                "Update complete. Reloading databases…".into()
            } else {
                "Partial update. Check the log.".into()
            });
            engine.load_databases();
            let _ = tx.send("__LDEF_DONE__".into());
        });
    }

    fn poll_scan(&mut self) {
        let events: Vec<ScanEvent> = if let Some(scan) = &self.scan {
            scan.rx.try_iter().take(2000).collect()
        } else {
            Vec::new()
        };
        let mut finished = false;
        for event in events {
            match event {
                ScanEvent::Progress(p) => self.progress = *p,
                ScanEvent::Detection(d) => {
                    if !self.threats.iter().any(|t| t.path == d.path) {
                        self.threats.push((*d).clone());
                    }
                }
                ScanEvent::DetectionNote { path, sha256, note } => {
                    for d in &mut self.threats {
                        if d.path == path && (d.sha256 == sha256 || d.sha256.is_empty()) {
                            d.ai_note = Some(note.clone());
                        }
                    }
                    if let Some(report) = &mut self.last_report {
                        for d in &mut report.detections {
                            if d.path == path && (d.sha256 == sha256 || d.sha256.is_empty()) {
                                d.ai_note = Some(note.clone());
                            }
                        }
                    }
                }
                ScanEvent::Log(line) => {
                    self.scan_logs.push_back(line);
                    while self.scan_logs.len() > 200 {
                        self.scan_logs.pop_front();
                    }
                }
                ScanEvent::Finished(report) => {
                    finished = true;
                    let report = *report;
                    self.progress.files_seen = report.stats.files_seen;
                    self.progress.threats = report.stats.threats;
                    self.progress.suspects = report.stats.suspects;
                    self.progress.elapsed = report.stats.elapsed;
                    if report.kind == ScanKind::Folder {
                        self.drop.folder_report = Some(report.clone());
                        self.drop.analyzing = false;
                        self.drop.folder_active = false;
                    }
                    let msg = if report.cancelled {
                        "Scan stopped.".to_string()
                    } else if report.stats.threats > 0 {
                        format!(
                            "Scan complete: {} threat(s) and {} suspect(s).",
                            report.stats.threats, report.stats.suspects
                        )
                    } else {
                        "Scan complete: no threats detected.".to_string()
                    };
                    self.toast(msg, report.stats.threats > 0);
                    let autoq: Vec<Detection> = if self.settings.auto_quarantine {
                        report
                            .detections
                            .iter()
                            .filter(|d| d.severity.is_threat())
                            .cloned()
                            .collect()
                    } else {
                        Vec::new()
                    };
                    self.last_report = Some(report.clone());
                    self.history.insert(0, report);
                    self.history.truncate(30);
                    self.save_history();
                    for det in autoq {
                        self.quarantine_detection(&det);
                    }
                }
                ScanEvent::Failed(e) => {
                    finished = true;
                    self.toast(format!("Scan interrupted: {e}"), true);
                }
            }
        }
        if finished {
            self.scan = None;
            self.drop.folder_active = false;
        }
        if self.scan.is_some() {
            let _ = self.engine.cache.lock();
        }
    }

    fn poll_web(&mut self, ctx: &egui::Context) {
        let mut events = Vec::new();
        while let Ok(ev) = self.web_rx.try_recv() {
            events.push(ev);
        }
        for event in events {
            match event {
                WebEvent::Download(analysis) => {
                    self.web.scanned += 1;
                    let analysis = *analysis;
                    let at = chrono::Local::now().format("%d/%m/%Y %H:%M").to_string();
                    let finding = analysis
                        .findings
                        .first()
                        .map(|f| f.title.clone())
                        .unwrap_or_else(|| "No strong signal".to_string());
                    self.web.downloads.push_front((
                        at.clone(),
                        analysis.severity.label().to_string(),
                        analysis.path.display().to_string(),
                        finding.clone(),
                    ));
                    while self.web.downloads.len() > 60 {
                        self.web.downloads.pop_back();
                    }
                    if analysis.severity >= Severity::Medium {
                        let name = analysis
                            .path
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| analysis.path.display().to_string());
                        let message = format!(
                            "Downloaded file is suspicious: {name} — {finding}."
                        );
                        self.toast(message.clone(), analysis.severity.is_threat());
                        desktop_notify(
                            if analysis.severity.is_threat() {
                                "Dangerous download detected"
                            } else {
                                "Suspicious download"
                            },
                            &format!("{}\n{}", message, analysis.path.display()),
                            analysis.severity.is_threat(),
                        );
                        if analysis.severity.is_threat()
                            && !self.threats.iter().any(|t| t.path == analysis.path)
                        {
                            self.threats.push(analysis.detection());
                        }
                        if self.settings.auto_quarantine && analysis.severity.is_threat() {
                            self.quarantine_detection(&analysis.detection());
                        }
                    }
                    ctx.request_repaint();
                }
                WebEvent::Site(alert) => {
                    let message = format!(
                        "Potentially dangerous website: {}",
                        alert.domain
                    );
                    self.toast(message.clone(), true);
                    desktop_notify(
                        "Potentially dangerous website",
                        &format!(
                            "{}\nThis domain is listed as malicious. Do not enter passwords or payment details.",
                            alert.domain
                        ),
                        true,
                    );
                    self.web.alerts.push_front(alert);
                    while self.web.alerts.len() > 60 {
                        self.web.alerts.pop_back();
                    }
                    ctx.request_repaint();
                }
                WebEvent::Blocklist {
                    count,
                    updated,
                    error,
                } => {
                    self.web.blocklist_count = count;
                    self.web.blocklist_updated = updated;
                    self.web.error = error;
                    ctx.request_repaint();
                }
                WebEvent::Log(line) => {
                    self.web.log.push_front(line);
                    while self.web.log.len() > 80 {
                        self.web.log.pop_back();
                    }
                }
            }
        }
    }

    fn refresh_vpn(&mut self) {
        self.vpn.nmcli = vpn::nmcli_available();
        if !self.vpn.nmcli {
            self.vpn.error =
                Some("NetworkManager (nmcli) is not installed on this system.".into());
            self.vpn.status = VpnStatus::default();
        } else {
            match vpn::list_connections() {
                Ok(list) => {
                    self.vpn.connections = list;
                    self.vpn.status = vpn::status_from_connections(&self.vpn.connections);
                    if self.vpn.error.is_some() {
                        self.vpn.error = None;
                    }
                }
                Err(e) => self.vpn.error = Some(e.to_string()),
            }
            self.vpn.openvpn_ready = vpn::openvpn_plugin_available();
        }
        let first = self.vpn.last_refresh.is_none();
        self.vpn.last_refresh = Some(Instant::now());
        if first {
            self.refresh_proton();
        }
    }

    fn refresh_proton(&mut self) {
        let proton = vpn::protonvpn_status();
        if proton.connected && !self.vpn.proton.connected {
            self.vpn.proton_connected_since = Some(Instant::now());
        } else if !proton.connected {
            self.vpn.proton_connected_since = None;
        }
        self.vpn.proton = proton;
    }

    fn vpn_op(
        &mut self,
        label: impl Into<String>,
        action: impl FnOnce() -> Result<String, String> + Send + 'static,
    ) {
        if self.vpn.busy {
            self.toast("A VPN operation is already running.", true);
            return;
        }
        let label = label.into();
        let (tx, rx) = unbounded();
        self.vpn.busy = true;
        self.vpn.error = None;
        self.vpn.pending_delete = None;
        self.vpn.log.push_front(format!("[ ] {label}"));
        while self.vpn.log.len() > 40 {
            self.vpn.log.pop_back();
        }
        self.vpn.op = Some(VpnOp { rx, label });
        thread::spawn(move || {
            let result = action();
            let _ = tx.send(VpnMsg { result });
        });
    }

    fn poll_vpn(&mut self, ctx: &egui::Context) {
        if let Some(op) = self.vpn.op.take() {
            match op.rx.try_recv() {
                Ok(VpnMsg { result }) => {
                    self.vpn.busy = false;
                    match result {
                        Ok(msg) => {
                            let line = first_line(&msg).to_string();
                            self.vpn.log.push_front(format!("[ok] {line}"));
                            self.toast(line, false);
                            self.vpn.error = None;
                        }
                        Err(err) => {
                            let line = first_line(&err).to_string();
                            self.vpn.log.push_front(format!("[error] {line}"));
                            self.vpn.error = Some(err);
                            self.toast(line, true);
                        }
                    }
                    // Background operations may have changed assignments
                    // (import/delete), so reload the persisted store.
                    self.vpn.store = VpnStore::load();
                    self.refresh_vpn();
                    self.refresh_proton();
                }
                Err(TryRecvError::Empty) => {
                    self.vpn.op = Some(op);
                    ctx.request_repaint_after(Duration::from_millis(300));
                }
                Err(TryRecvError::Disconnected) => {
                    self.vpn.busy = false;
                    self.vpn.error = Some(format!("{} stopped unexpectedly.", op.label));
                }
            }
        }
        if self.page == Page::Vpn {
            let stale = self
                .vpn
                .last_refresh
                .map(|t| t.elapsed() > Duration::from_secs(3))
                .unwrap_or(true);
            if stale && !self.vpn.busy {
                self.refresh_vpn();
            }
            ctx.request_repaint_after(Duration::from_millis(900));
        }
    }

    fn poll_drop(&mut self) {
        if let Some(rx) = &self.drop_rx {
            if let Ok(result) = rx.try_recv() {
                self.drop.analyzing = false;
                self.drop_rx = None;
                match result {
                    Ok(analysis) => {
                        if analysis.severity >= Severity::Medium {
                            self.toast(
                                format!("{} : {}", analysis.severity.label(), analysis.path.display()),
                                analysis.severity.is_threat(),
                            );
                        } else {
                            self.toast("Scan complete: no threats detected.", false);
                        }
                        let auto_sandbox = self.settings.auto_sandbox
                            && !self.sandbox.running
                            && analysis.sandboxable
                            && analysis.severity >= Severity::Medium;
                        let sandbox_path = analysis.path.clone();
                        self.drop.analysis = Some(analysis);
                        if auto_sandbox {
                            self.toast(
                                "Suspicious file: automatic detonation in the isolated sandbox.",
                                false,
                            );
                            self.start_sandbox(&sandbox_path);
                        }
                    }
                    Err(e) => {
                        self.drop.error = Some(e.clone());
                        self.toast(e, true);
                    }
                }
            }
        }
    }

    fn poll_sandbox(&mut self) {
        let mut messages = Vec::new();
        if let Some(rx) = &self.sandbox.rx {
            while let Ok(msg) = rx.try_recv() {
                messages.push(msg);
            }
        }
        for msg in messages {
            match msg {
                SandboxMsg::Log(line) => {
                    self.sandbox.logs.push_back(line);
                    while self.sandbox.logs.len() > 500 {
                        self.sandbox.logs.pop_front();
                    }
                }
                SandboxMsg::Done(result) => {
                    self.sandbox.running = false;
                    self.sandbox.result = Some(result);
                    self.sandbox.rx = None;
                    self.toast("Detonation complete. Sandbox destroyed.", false);
                }
            }
        }
    }

    fn poll_db_update(&mut self) {
        let mut done = false;
        if let Some(rx) = &self.db_update.rx {
            while let Ok(line) = rx.try_recv() {
                if line == "__LDEF_DONE__" {
                    done = true;
                } else {
                    self.db_update.logs.push_back(line);
                    while self.db_update.logs.len() > 300 {
                        self.db_update.logs.pop_front();
                    }
                }
            }
        }
        if done {
            self.db_update.running = false;
            self.db_update.rx = None;
            self.toast("Signature databases reloaded.", false);
        }
    }

    fn handle_dropped(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        let Some(path) = dropped.iter().find_map(|f| f.path.clone()) else {
            return;
        };
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        // Dropping a WireGuard/OpenVPN profile lands on the VPN page instead
        // of being scanned as a random file.
        if matches!(ext.as_str(), "ovpn" | "wg")
            || (ext == "conf" && vpn::detect_kind(&path).is_some())
        {
            self.page = Page::Vpn;
            self.vpn.import_path = path.display().to_string();
            self.toast("VPN profile ready — choose a location and import it.", false);
            return;
        }
        if matches!(
            ext.as_str(),
            "hdb" | "hsb" | "msb" | "mdb" | "ndb" | "ldb" | "cvd" | "cld" | "csv" | "fp"
        ) {
            self.import_db_drop(path);
            return;
        }
        self.analyze_dropped(path);
    }

    fn ensure_system_info(&mut self) {
        if self.system_loaded {
            return;
        }
        self.system_loaded = true;
        let kernel = crate::engine::util::run_capture("uname", &["-r"]).unwrap_or_else(|| "Linux".into());
        let hostname = std::env::var("HOSTNAME")
            .ok()
            .or_else(|| crate::engine::util::run_capture("hostname", &[]))
            .unwrap_or_else(|| "This device".into());
        let mut firewall = "No firewall detected".to_string();
        let mut firewall_detail =
            "Install ufw, firewalld or nftables to filter network traffic.".to_string();
        let ufw_bin = if crate::engine::util::command_exists("ufw") { "ufw".to_string() }
            else if std::path::Path::new("/usr/sbin/ufw").exists() { "/usr/sbin/ufw".to_string() }
            else if std::path::Path::new("/sbin/ufw").exists() { "/sbin/ufw".to_string() }
            else { String::new() };
        if !ufw_bin.is_empty() {
            if let Some(out) = crate::engine::util::run_capture("sudo", &["-n", &ufw_bin, "status"]).or_else(|| crate::engine::util::run_capture(&ufw_bin, &["status"])) {
                if out.to_lowercase().contains("active") {
                    firewall = "Firewall active (ufw)".into();
                } else {
                    firewall = "Firewall inactive (ufw)".into();
                }
                firewall_detail = out.lines().take(8).collect::<Vec<_>>().join("\n");
            }
        } else if crate::engine::util::command_exists("firewall-cmd") {
            let active = crate::engine::util::run_capture("firewall-cmd", &["--state"])
                .map(|s| s.contains("running"))
                .unwrap_or(false);
            firewall = if active {
                "Firewall active (firewalld)".into()
            } else {
                "Firewall inactive (firewalld)".into()
            };
            firewall_detail = "Managed by firewalld.".into();
        } else if crate::engine::util::command_exists("nft") {
            firewall = "nftables detected".into();
            firewall_detail = "Use `sudo nft list ruleset` to inspect the rules.".into();
        }
        let mut apparmor = "AppArmor not detected".to_string();
        let mut apparmor_detail = String::new();
        let aa_enabled = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled")
            .map(|s| s.trim() == "Y")
            .unwrap_or(false);
        if aa_enabled {
            apparmor = "AppArmor active".into();
            let profiles = crate::engine::util::run_capture("aa-status", &["--profiles"])
                .map(|s| s.lines().count())
                .unwrap_or(0);
            apparmor_detail = format!("{profiles} profiles loaded. App confinement active.");
        } else if crate::engine::util::command_exists("getenforce") {
            if let Some(out) = crate::engine::util::run_capture("getenforce", &[]) {
                apparmor = format!("SELinux : {out}");
                apparmor_detail = "System SELinux policy.".into();
            }
        }
        let secure_boot = if let Ok(entries) = std::fs::read_dir("/sys/firmware/efi/efivars") {
            let mut value = "Disabled or unsupported".to_string();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("SecureBoot-") {
                    if let Ok(data) = std::fs::read(entry.path()) {
                        if data.len() >= 5 {
                            value = if data[4] == 1 {
                                "Enabled".into()
                            } else {
                                "Disabled".into()
                            };
                        }
                    }
                }
            }
            value
        } else {
            "Disabled or unsupported".into()
        };
        let luks = crate::engine::util::run_capture("lsblk", &["-o", "NAME,FSTYPE", "-P", "-n"])
            .map(|out| {
                if out.contains("crypto_LUKS") {
                    "LUKS encryption detected".to_string()
                } else {
                    "No LUKS volume detected".to_string()
                }
            })
            .unwrap_or_else(|| "Unknown".into());
        let tpm = if Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists() {
            "TPM 2.0 present".to_string()
        } else {
            "TPM not detected".to_string()
        };
        self.system = SystemInfo {
            kernel,
            hostname,
            firewall,
            firewall_detail,
            apparmor,
            apparmor_detail,
            secure_boot,
            luks,
            tpm,
            profiles: String::new(),
        };
    }
}

fn load_history() -> Vec<ScanReport> {
    let path = data_dir().join("history.json");
    let mut reports: Vec<ScanReport> = std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<ScanReport>>(&s).ok())
        .unwrap_or_default();
    // Drop reports created before the English migration: their stored labels
    // and dates are in French and cannot be rendered consistently.
    reports.retain(|r| !r.started.contains(" à "));
    reports
}

fn truncate_path(path: &Path, n: usize) -> String {
    let s = path.display().to_string();
    if s.chars().count() <= n {
        return s;
    }
    let tail: String = s.chars().rev().take(n.saturating_sub(2)).collect::<String>().chars().rev().collect();
    format!("…{tail}")
}

fn nav_row(
    ui: &mut egui::Ui,
    selected: bool,
    icon_kind: Icon,
    label: &str,
    badge: Option<(String, Color32)>,
) -> bool {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 44.0), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        ui.painter()
            .rect_filled(rect, Rounding::same(6.0), Color32::from_rgb(0x30, 0x30, 0x30));
    }
    if selected {
        ui.painter()
            .rect_filled(rect, Rounding::same(6.0), Color32::from_rgb(0x39, 0x39, 0x39));
        let bar = egui::Rect::from_min_size(
            rect.left_top() + Vec2::new(0.0, 8.0),
            Vec2::new(3.0, rect.height() - 16.0),
        );
        ui.painter().rect_filled(bar, Rounding::same(2.0), ui::ACCENT);
    }
    let ir = egui::Rect::from_center_size(
        egui::Pos2::new(rect.left() + 26.0, rect.center().y),
        Vec2::splat(22.0),
    );
    ui::icon(
        ui.painter(),
        ir,
        icon_kind,
        if selected { ui::ACCENT } else { ui::MUTED },
    );
    let text_color = if selected { ui::TEXT } else { egui::Color32::from_rgb(0xdd, 0xdd, 0xdd) };
    ui.painter().text(
        egui::Pos2::new(rect.left() + 48.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        ui::regular(13.5),
        text_color,
    );
    if let Some((text, color)) = badge {
        let galley = ui
            .painter()
            .layout_no_wrap(text, ui::regular(11.0), ui::TEXT);
        let pill = egui::Rect::from_min_size(
            egui::Pos2::new(rect.right() - 18.0 - galley.size().x, rect.center().y - 9.0),
            Vec2::new(galley.size().x + 10.0, 18.0),
        );
        ui.painter().rect_filled(pill, Rounding::same(9.0), color);
        ui.painter().galley(
            egui::Pos2::new(pill.center().x - galley.size().x / 2.0, pill.center().y - galley.size().y / 2.0),
            galley,
            ui::TEXT,
        );
    } else {
        ui::icon(
            ui.painter(),
            egui::Rect::from_center_size(
                egui::Pos2::new(rect.right() - 18.0, rect.center().y),
                Vec2::splat(12.0),
            ),
            Icon::Chevron,
            if selected { ui::TEXT } else { ui::FAINT },
        );
    }
    resp.clicked()
}

fn scan_status_color(count: u64) -> Color32 {
    if count > 0 {
        ui::RED
    } else {
        ui::GREEN
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.web_stop.store(true, Ordering::Relaxed);
    }
}

fn desktop_notify(title: &str, body: &str, critical: bool) {
    if !crate::engine::util::command_exists("notify-send") {
        return;
    }
    let title = title.to_string();
    let body = body.to_string();
    let _ = thread::Builder::new()
        .name("notification".into())
        .spawn(move || {
            let mut cmd = std::process::Command::new("notify-send");
            cmd.arg("-a")
                .arg("Linux Defender")
                .arg("-i")
                .arg("dialog-warning")
                .arg("-u")
                .arg(if critical { "critical" } else { "normal" })
                .arg(&title)
                .arg(&body)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let _ = cmd.status();
        });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan();
        self.poll_drop();
        self.poll_sandbox();
        self.poll_db_update();
        self.poll_web(ctx);
        self.poll_vpn(ctx);
        if !self.db_loading() {
            if let Some(path) = self.pending_analysis.take() {
                self.analyze_dropped(path);
            }
            if self.pending_quick {
                self.pending_quick = false;
                self.start_quick();
            }
        }
        self.handle_dropped(ctx);
        self.ensure_system_info();
        if self.db_loading() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if self.scan.is_some() || self.sandbox.running || self.drop.analyzing {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
        // The web-protection watcher runs in a background thread. Poll its
        // channel regularly so toasts, counters and alerts appear without
        // requiring user input.
        if self.settings.web_protection || self.settings.site_protection {
            ctx.request_repaint_after(Duration::from_millis(750));
        }
        if let Some(toast) = &self.toast {
            if toast.at.elapsed() > Duration::from_secs(5) {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(120));
            }
        }
        self.top_bar(ctx);
        self.sidebar(ctx);
        self.central(ctx);
        self.toast_ui(ctx);
        if self.confirm_full {
            self.full_scan_dialog(ctx);
        }
    }
}

impl App {
    fn top_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("titlebar")
            .exact_height(58.0)
            .frame(Frame::none().fill(ui::BG).inner_margin(Margin::symmetric(18.0, 8.0)))
            .show(ctx, |ui| {
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    let (r, resp) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        ui.painter().circle_filled(r.center(), 15.0, Color32::from_rgb(0x2e, 0x2e, 0x2e));
                    }
                    ui::icon(ui.painter(), r.shrink(5.0), Icon::Back, ui::MUTED);
                    if resp.clicked() {
                        self.page = if self.page == Page::Home {
                            Page::Protection
                        } else {
                            Page::Home
                        };
                    }
                    if self.scan.is_some() {
                        ui.add_space(10.0);
                        let (dot, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                        ui.painter().circle_filled(dot.center(), 3.5, ui::ACCENT);
                        ui.label(RichText::new("Scan in progress").size(12.0).color(ui::MUTED));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (avatar, aresp) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
                        if aresp.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        ui.painter().circle_filled(avatar.center(), 15.0, Color32::from_rgb(0x4a, 0x3d, 0x60));
                        ui::icon(ui.painter(), avatar.shrink(8.0), Icon::User, ui::TEXT);
                        ui.painter().circle_filled(
                            avatar.center() + Vec2::new(10.0, 10.0),
                            4.0,
                            if self.threats.is_empty() { ui::GREEN } else { ui::RED },
                        );
                        if aresp.clicked() {
                            self.page = Page::Settings;
                        }
                        ui.add_space(12.0);
                        let (r, sresp) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
                        ui::icon(ui.painter(), r.shrink(6.0), Icon::Gear, ui::MUTED);
                        if sresp.clicked() {
                            self.page = Page::Settings;
                        }
                        ui.add_space(8.0);
                        let search_frame = Frame::none()
                            .fill(ui::INPUT)
                            .rounding(Rounding::same(4.0))
                            .stroke(Stroke::new(1.0_f32, ui::BORDER))
                            .inner_margin(Margin::symmetric(9.0, 4.0));
                        search_frame.show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (ir, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                                ui::icon(ui.painter(), ir, Icon::Search, ui::FAINT);
                                ui.add_sized(
                                    [190.0, 22.0],
                                    TextEdit::singleline(&mut self.search)
                                        .hint_text("Search")
                                        .frame(false)
                                        .text_color(ui::TEXT),
                                );
                            });
                        });
                        if ui.input(|i| i.key_pressed(egui::Key::Enter)) && !self.search.trim().is_empty() {
                            self.search_navigate();
                        }
                    });
                });
            });
    }

    fn search_navigate(&mut self) {
        let q = self.search.to_lowercase();
        self.page = if q.contains("virus") || q.contains("threat") || q.contains("protection") {
            Page::Protection
        } else if q.contains("sandbox") || q.contains("sandbox") || q.contains("scan") {
            Page::Analyze
        } else if q.contains("quarantine") {
            Page::Quarantine
        } else if q.contains("database") || q.contains("signature") || q.contains("ai") {
            Page::Databases
        } else if q.contains("firewall") || q.contains("network") {
            Page::Firewall
        } else if q.contains("web") || q.contains("site") || q.contains("download") {
            Page::Web
        } else if q.contains("vpn")
            || q.contains("privacy")
            || q.contains("tunnel")
            || q.contains("wireguard")
            || q.contains("openvpn")
        {
            Page::Vpn
        } else if q.contains("application") || q.contains("apparmor") {
            Page::AppControl
        } else if q.contains("device") || q.contains("security") {
            Page::Device
        } else if q.contains("param") {
            Page::Settings
        } else {
            self.toast(format!("No results for “{}”.", self.search), false);
            Page::Home
        };
    }

    fn sidebar(&mut self, ctx: &egui::Context) {
        let q_count = self.quarantine.as_ref().map(|q| q.entries().len()).unwrap_or(0);
        let threat_count = self.threats.iter().filter(|d| d.severity.is_threat()).count();
        let loading = self.db_loading();
        let mut goto = None;
        egui::SidePanel::left("navigation")
            .exact_width(292.0)
            .resizable(false)
            .frame(Frame::none().fill(ui::SIDEBAR).inner_margin(Margin::symmetric(12.0, 14.0)))
            .show(ctx, |ui| {
                let (avatar, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
                ui.painter().circle_filled(avatar.center(), 19.0, Color32::from_rgb(0x4a, 0x3d, 0x60));
                ui::icon(ui.painter(), avatar.shrink(10.0), Icon::User, ui::TEXT);
                let status_text = if loading {
                    "Loading protection…"
                } else if threat_count > 0 {
                    "Threats detected"
                } else if self.scan.is_some() {
                    "Scan in progress"
                } else {
                    "Protection active"
                };
                let status_color = if threat_count > 0 {
                    ui::RED
                } else if loading {
                    ui::YELLOW
                } else {
                    ui::GREEN
                };
                ui.painter().text(
                    egui::Pos2::new(avatar.right() + 12.0, avatar.center().y - 8.0),
                    Align2::LEFT_CENTER,
                    "Device",
                    ui::bold(14.0),
                    ui::TEXT,
                );
                ui.painter().circle_filled(
                    egui::Pos2::new(avatar.right() + 17.0, avatar.center().y + 10.0),
                    4.0,
                    status_color,
                );
                ui.painter().text(
                    egui::Pos2::new(avatar.right() + 26.0, avatar.center().y + 10.0),
                    Align2::LEFT_CENTER,
                    status_text,
                    ui::regular(11.0),
                    ui::MUTED,
                );
                ui.add_space(22.0);
                if nav_row(ui, self.page == Page::Home, Icon::Home, "Home", None) {
                    goto = Some(Page::Home);
                }
                if nav_row(
                    ui,
                    self.page == Page::Protection,
                    Icon::Shield,
                    "Virus & threat protection",
                    if threat_count > 0 {
                        Some((threat_count.to_string(), ui::RED))
                    } else {
                        None
                    },
                ) {
                    goto = Some(Page::Protection);
                }
                if nav_row(
                    ui,
                    self.page == Page::Analyze,
                    Icon::Flask,
                    "Scan & sandbox",
                    None,
                ) {
                    goto = Some(Page::Analyze);
                }
                if nav_row(
                    ui,
                    self.page == Page::Quarantine,
                    Icon::Quarantine,
                    "Quarantine",
                    if q_count > 0 {
                        Some((q_count.to_string(), Color32::from_rgb(0x50, 0x50, 0x50)))
                    } else {
                        None
                    },
                ) {
                    goto = Some(Page::Quarantine);
                }
                if nav_row(
                    ui,
                    self.page == Page::Databases,
                    Icon::Database,
                    "Signature databases",
                    if self.db_status().errors > 0 {
                        Some(("!".into(), ui::YELLOW))
                    } else {
                        None
                    },
                ) {
                    goto = Some(Page::Databases);
                }
                ui.add_space(10.0);
                ui.painter().line_segment(
                    [ui.cursor().min, ui.cursor().min + Vec2::new(ui.available_width(), 0.0)],
                    Stroke::new(1.0_f32, Color32::from_rgb(0x34, 0x34, 0x34)),
                );
                ui.add_space(10.0);
                if nav_row(
                    ui,
                    self.page == Page::Firewall,
                    Icon::Firewall,
                    "Firewall & network",
                    None,
                ) {
                    goto = Some(Page::Firewall);
                }
                if nav_row(
                    ui,
                    self.page == Page::Web,
                    Icon::Globe,
                    "Web protection",
                    if !self.web.alerts.is_empty() {
                        Some((self.web.alerts.len().to_string(), ui::YELLOW))
                    } else {
                        None
                    },
                ) {
                    goto = Some(Page::Web);
                }
                if nav_row(
                    ui,
                    self.page == Page::Vpn,
                    Icon::Vpn,
                    "VPN & privacy",
                    if self.vpn.status.connected {
                        Some(("On".into(), ui::GREEN_DARK))
                    } else {
                        None
                    },
                ) {
                    goto = Some(Page::Vpn);
                }
                if nav_row(
                    ui,
                    self.page == Page::AppControl,
                    Icon::Grid,
                    "App & browser control",
                    None,
                ) {
                    goto = Some(Page::AppControl);
                }
                if nav_row(
                    ui,
                    self.page == Page::Device,
                    Icon::Monitor,
                    "Device security",
                    None,
                ) {
                    goto = Some(Page::Device);
                }
                ui.add_space(16.0);
                ui.painter().line_segment(
                    [ui.cursor().min, ui.cursor().min + Vec2::new(ui.available_width(), 0.0)],
                    Stroke::new(1.0_f32, Color32::from_rgb(0x34, 0x34, 0x34)),
                );
                ui.add_space(10.0);
                if nav_row(
                    ui,
                    self.page == Page::Settings,
                    Icon::Gear,
                    "Settings",
                    None,
                ) {
                    goto = Some(Page::Settings);
                }
                let footer_y = ui.cursor().min.y + 18.0;
                ui.painter().text(
                    egui::Pos2::new(12.0, footer_y),
                    Align2::LEFT_TOP,
                    "Linux Defender 1.0",
                    ui::regular(10.5),
                    ui::FAINT,
                );
                ui.painter().text(
                    egui::Pos2::new(12.0, footer_y + 14.0),
                    Align2::LEFT_TOP,
                    "Rust engine • local ThreatNet-Lite",
                    ui::regular(10.0),
                    ui::FAINT,
                );
            });
        if let Some(p) = goto {
            self.page = p;
        }
    }

    fn central(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(Frame::none().fill(ui::BG))
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .id_salt(format!("page-{:?}", self.page))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(24.0);
                        let avail = ui.available_width();
                        let content = (avail - 72.0).clamp(320.0, 1080.0);
                        ui.horizontal(|ui| {
                            ui.add_space(((avail - content) / 2.0).max(18.0));
                            ui.vertical(|ui| {
                                ui.set_width(content);
                                match self.page {
                                    Page::Home => self.page_home(ui),
                                    Page::Protection => self.page_protection(ui),
                                    Page::Analyze => self.page_analyze(ui),
                                    Page::Quarantine => self.page_quarantine(ui),
                                    Page::Databases => self.page_databases(ui),
                                    Page::Firewall => self.page_firewall(ui),
                                    Page::Web => self.page_web(ui),
                                    Page::Vpn => self.page_vpn(ui),
                                    Page::AppControl => self.page_app_control(ui),
                                    Page::Device => self.page_device(ui),
                                    Page::Settings => self.page_settings(ui),
                                }
                                ui.add_space(42.0);
                            });
                        });
                    });
            });
    }

    fn page_header(&self, ui: &mut egui::Ui, title: &str, subtitle: &str) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui::heading(ui, title, 27.0);
                ui.add_space(2.0);
                ui::subheading(ui, subtitle);
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.db_loading() {
                    ui.spinner();
                }
            });
        });
        ui.add_space(18.0);
    }

    fn page_home(&mut self, ui: &mut egui::Ui) {
        let threat_count = self.threats.iter().filter(|d| d.severity.is_threat()).count();
        let loading = self.db_loading();
        let scan_active = self.scan.is_some();
        let last = self.last_report.clone();
        let (state_title, state_sub, state_color, state_symbol) = if threat_count > 0 {
            (
                "Your device needs attention".to_string(),
                format!("{threat_count} threat(s) detected. Check virus & threat protection."),
                ui::RED,
                ShieldSymbol::Warning,
            )
        } else if loading {
            (
                "Initializing protection".to_string(),
                "Loading signature databases and the local model…".to_string(),
                ui::ACCENT,
                ShieldSymbol::None,
            )
        } else if scan_active {
            (
                "Scanning your device".to_string(),
                "You can keep using your computer.".to_string(),
                ui::ACCENT,
                ShieldSymbol::Check,
            )
        } else {
            (
                "Your device is protected".to_string(),
                match &last {
                    Some(r) => format!(
                        "Last scan on {} • {} file(s) checked.",
                        r.started,
                        r.stats.files_seen
                    ),
                    None => "Protection active. Start a scan to check your device."
                        .to_string(),
                },
                ui::GREEN,
                ShieldSymbol::Check,
            )
        };
        let mut action: Option<&str> = None;
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(74.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 36.0, state_color.gamma_multiply(0.12));
                ui::draw_shield(ui.painter(), r.shrink(13.0), state_color, state_symbol);
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(state_title).font(ui::bold(22.0)).color(ui::TEXT));
                    ui.add_space(2.0);
                    ui.label(RichText::new(state_sub).size(13.0).color(ui::MUTED));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui::pill(
                            ui,
                            if loading { "Databases loading" } else { "Real-time protection: on demand" },
                            ui::BLUE_PILL,
                            ui::ACCENT,
                        );
                        ui::pill(
                            ui,
                            &format!(
                                "{} signatures",
                                self.db_status().hash_signatures
                                    + self.db_status().pattern_signatures
                                    + self.db_status().logical_signatures
                            ),
                            Color32::from_rgb(0x30, 0x38, 0x30),
                            ui::GREEN,
                        );
                        ui::pill(ui, "Local AI", Color32::from_rgb(0x32, 0x2f, 0x40), Color32::from_rgb(0xd3, 0xb8, 0xff));
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui::accent_button(ui, "Quick scan").clicked() {
                        action = Some("quick");
                    }
                    if ui::secondary_button(ui, "Manage").clicked() {
                        action = Some("protection");
                    }
                });
            });
        });
        if let Some(a) = action {
            match a {
                "quick" => self.start_quick(),
                "protection" => self.page = Page::Protection,
                _ => {}
            }
        }
        if scan_active {
            ui.add_space(14.0);
            self.scan_progress_card(ui);
        }
        ui.add_space(18.0);
        let db = self.db_status();
        let q_count = self.quarantine.as_ref().map(|q| q.entries().len()).unwrap_or(0);
        let mut goto = None;
        let cards = [
            (
                Icon::Shield,
                "Protection against viruses and threats",
                if threat_count > 0 { "Recommended action" } else { "No action needed" },
                if threat_count > 0 { ui::RED } else { ui::GREEN },
                format!(
                    "{} signatures • {} suspects",
                    db.hash_signatures + db.pattern_signatures + db.logical_signatures,
                    self.threats.len()
                ),
                Page::Protection,
            ),
            (
                Icon::Firewall,
                "Firewall & network protection",
                &self.system.firewall,
                if self.system.firewall.to_lowercase().contains("active") || self.system.firewall.contains("nftables") { ui::GREEN } else { ui::YELLOW },
                self.system.firewall_detail.lines().next().unwrap_or("Network traffic monitoring").to_string(),
                Page::Firewall,
            ),
            (
                Icon::Globe,
                "Web protection",
                if self.settings.web_protection || self.settings.site_protection {
                    "Downloads and websites monitored"
                } else {
                    "Turned off"
                },
                if !self.web.alerts.is_empty() {
                    ui::YELLOW
                } else if self.settings.web_protection || self.settings.site_protection {
                    ui::GREEN
                } else {
                    ui::YELLOW
                },
                format!(
                    "{} blocked domains • {} downloads checked • {} website alerts",
                    self.web.blocklist_count,
                    self.web.scanned,
                    self.web.alerts.len()
                ),
                Page::Web,
            ),
            (
                Icon::Vpn,
                "VPN & privacy",
                if self.vpn.status.connected {
                    "Connected through your own server"
                } else if self.vpn.store.assignments.is_empty() {
                    "No profile configured"
                } else {
                    "Ready to connect"
                },
                if self.vpn.status.connected {
                    ui::GREEN
                } else if self.vpn.store.assignments.is_empty() {
                    ui::MUTED
                } else {
                    ui::ACCENT
                },
                format!(
                    "{} of 10 locations configured • self-hosted",
                    self.vpn.store.assignments.len()
                ),
                Page::Vpn,
            ),
            (
                Icon::Grid,
                "App & browser control",
                &self.system.apparmor,
                if self.system.apparmor.contains("active") || self.system.apparmor.contains("SELinux") { ui::GREEN } else { ui::YELLOW },
                self.system.apparmor_detail.clone(),
                Page::AppControl,
            ),
            (
                Icon::Monitor,
                "Device security",
                if self.system.secure_boot == "Enabled" { "Secure Boot active" } else { "Secure Boot inactive" },
                if self.system.secure_boot == "Enabled" { ui::GREEN } else { ui::YELLOW },
                format!("Kernel {} • {}", self.system.kernel, self.system.luks),
                Page::Device,
            ),
        ];
        let two_columns = ui.available_width() > 720.0;
        if two_columns {
            ui.columns(2, |cols| {
                for (i, card) in cards.iter().enumerate() {
                    let (resp, _) = home_tile(&mut cols[i % 2], card);
                    if resp {
                        goto = Some(card.5);
                    }
                }
            });
        } else {
            for card in &cards {
                let (resp, _) = home_tile(ui, card);
                if resp {
                    goto = Some(card.5);
                }
            }
        }
        if let Some(p) = goto {
            self.page = p;
        }
        ui.add_space(18.0);
        ui.horizontal(|ui| {
            ui::heading(ui, "Protection history", 19.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui::link_button(ui, "Show all").clicked() {
                    self.page = Page::Protection;
                }
            });
        });
        ui.add_space(8.0);
        ui::card(ui, |ui| {
            if self.history.is_empty() {
                ui::empty_state(
                    ui,
                    Icon::Shield,
                    "No protection events",
                    "Scans and detected threats will appear here.",
                );
            } else {
                for (i, report) in self.history.iter().take(4).enumerate() {
                    if i > 0 {
                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(6.0);
                    }
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 15.0, if report.stats.threats > 0 { ui::RED_DARK } else { ui::GREEN_DARK });
                        ui::icon(ui.painter(), r.shrink(8.0), if report.stats.threats > 0 { Icon::Warning } else { Icon::Check }, if report.stats.threats > 0 { ui::RED } else { ui::GREEN });
                        ui.add_space(6.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(report.kind.label()).size(13.5).color(ui::TEXT));
                            ui.label(RichText::new(format!("{} • {} file(s)", report.started, report.stats.files_seen)).size(11.5).color(ui::MUTED));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if report.stats.threats > 0 {
                                ui::pill(ui, &format!("{} threat(s)", report.stats.threats), ui::RED_DARK, ui::RED);
                            } else {
                                ui::pill(ui, "No threats", ui::GREEN_DARK, ui::GREEN);
                            }
                        });
                    });
                }
            }
        });
        if q_count > 0 {
            ui.add_space(14.0);
            let mut open_q = false;
            ui::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(22.0)), Icon::Quarantine, ui::MUTED);
                    ui.add_space(28.0);
                    ui.label(RichText::new(format!("{q_count} item(s) in quarantine")).size(13.0).color(ui::TEXT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui::link_button(ui, "Manage").clicked() {
                            open_q = true;
                        }
                    });
                });
            });
            if open_q {
                self.page = Page::Quarantine;
            }
        }
    }

    fn scan_progress_card(&mut self, ui: &mut egui::Ui) {
        let Some(scan) = &self.scan else { return };
        let p = self.progress.clone();
        let paused = scan.paused.load(Ordering::Relaxed);
        let mut pause = false;
        let mut stop = false;
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(22.0).color(ui::ACCENT));
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(p.kind.unwrap_or(ScanKind::Quick).label()).font(ui::bold(16.0)).color(ui::TEXT));
                    ui.label(RichText::new(format!("{} files seen • {} deeply analyzed • {} signatures", p.files_seen, p.files_deep, p.files_hashed)).size(12.0).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui::danger_button(ui, "Stop").clicked() {
                        stop = true;
                    }
                    if ui::secondary_button(ui, if paused { "Resume" } else { "Pause" }).clicked() {
                        pause = true;
                    }
                });
            });
            ui.add_space(10.0);
            let t = ui.input(|i| i.time) as f32;
            let fraction = if p.files_seen == 0 { 0.04 } else { ((t * 0.22) % 0.94) + 0.03 };
            ui::progress_bar(ui, fraction, 6.0);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(truncate_path(Path::new(&p.current), 90)).size(11.5).color(ui::MUTED));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(format!("{} • {} analyzed", format_duration(p.elapsed.as_millis() as u64), format_bytes(p.bytes_hashed))).size(11.5).color(ui::MUTED));
                });
            });
        });
        if let Some(scan) = &self.scan {
            if pause {
                let v = !scan.paused.load(Ordering::Relaxed);
                scan.paused.store(v, Ordering::Relaxed);
            }
            if stop {
                scan.cancel.store(true, Ordering::Relaxed);
            }
        }
    }
}

impl App {
    fn page_protection(&mut self, ui: &mut egui::Ui) {
        self.page_header(
            ui,
            "Protection against viruses and threats",
            "Monitor threats, run scans and manage quarantine.",
        );
        let loading = self.db_loading();
        let db = self.db_status();
        let threats = self.threats.clone();
        let threat_count = threats.iter().filter(|d| d.severity.is_threat()).count();
        let suspect_count = threats.len().saturating_sub(threat_count);
        let scan_active = self.scan.is_some();
        let mut action: Option<&str> = None;
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let color = if threat_count > 0 { ui::RED } else if loading { ui::ACCENT } else { ui::GREEN };
                let (r, _) = ui.allocate_exact_size(Vec2::splat(66.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 32.0, color.gamma_multiply(0.12));
                ui::draw_shield(
                    ui.painter(),
                    r.shrink(11.0),
                    color,
                    if threat_count > 0 { ShieldSymbol::Warning } else if loading { ShieldSymbol::None } else { ShieldSymbol::Check },
                );
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(if threat_count > 0 {
                            "Threats were detected"
                        } else if loading {
                            "Loading databases…"
                        } else {
                            "Your device is protected"
                        })
                        .font(ui::bold(20.0))
                        .color(ui::TEXT),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} active signatures • {} hashes • {} binary patterns",
                            db.hash_signatures + db.pattern_signatures + db.logical_signatures,
                            db.hash_signatures,
                            db.pattern_signatures
                        ))
                        .size(12.5)
                        .color(ui::MUTED),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if threat_count > 0 {
                            ui::pill(ui, &format!("{threat_count} threat(s)"), ui::RED_DARK, ui::RED);
                        } else {
                            ui::pill(ui, "No active threats", ui::GREEN_DARK, ui::GREEN);
                        }
                        if suspect_count > 0 {
                            ui::pill(ui, &format!("{suspect_count} suspect(s)"), Color32::from_rgb(0x4a, 0x42, 0x22), ui::YELLOW);
                        }
                        ui::pill(ui, &format!("{} parameters", crate::engine::ml::ThreatNet::global().parameter_count()), Color32::from_rgb(0x32, 0x2f, 0x40), Color32::from_rgb(0xd3, 0xb8, 0xff));
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui::accent_button(ui, "Quick scan").clicked() {
                        action = Some("quick");
                    }
                    if ui::secondary_button(ui, "Full scan").clicked() {
                        action = Some("full");
                    }
                    if ui::secondary_button(ui, "Options").clicked() {
                        action = Some("options");
                    }
                });
            });
        });
        if let Some(a) = action {
            match a {
                "quick" => self.start_quick(),
                "full" => self.confirm_full = true,
                "options" => self.show_options = !self.show_options,
                _ => {}
            }
        }
        if self.show_options {
            ui.add_space(12.0);
            ui::card(ui, |ui| {
                ui::heading(ui, "Scan options", 16.0);
                ui.add_space(6.0);
                ui.label(RichText::new("Quick scan: download folders, desktop, documents, startup items, local binaries and /tmp.").size(12.5).color(ui::MUTED));
                ui.label(RichText::new("Full scan: the entire file system, excluding virtual folders and excluded caches. Unchanged files already scanned are retrieved instantly from the cache.").size(12.5).color(ui::MUTED));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui::accent_button(ui, "Start quick scan").clicked() {
                        self.start_quick();
                    }
                    if ui::secondary_button(ui, "Start full scan").clicked() {
                        self.confirm_full = true;
                    }
                    if ui::link_button(ui, "Drag and drop a file or folder to analyze").clicked() {
                        self.page = Page::Analyze;
                    }
                });
            });
        }
        if scan_active {
            ui.add_space(14.0);
            self.scan_progress_card(ui);
        }
        ui.add_space(18.0);
        ui::heading(ui, "Current threats", 19.0);
        ui.add_space(8.0);
        if threats.is_empty() {
            ui::card(ui, |ui| {
                ui::empty_state(
                    ui,
                    Icon::Shield,
                    "No threats detected",
                    "Scan results will appear here, with quarantine actions.",
                );
            });
        } else {
            let mut quarantine: Option<Detection> = None;
            let mut sandbox_path: Option<PathBuf> = None;
            let mut ignore: Option<PathBuf> = None;
            for det in &threats {
                ui::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        let color = ui::severity_color(det.severity);
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 18.0, color.gamma_multiply(0.14));
                        ui::icon(ui.painter(), r.shrink(9.0), Icon::Virus, color);
                        ui.add_space(6.0);
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&det.name).font(ui::bold(14.0)).color(ui::TEXT));
                                ui::pill(ui, det.severity.label(), color.gamma_multiply(0.18), color);
                            });
                            ui.label(RichText::new(det.path.display().to_string()).size(11.5).color(ui::MUTED));
                            if let Some(detail) = det.details.first() {
                                ui.label(RichText::new(detail).size(11.5).color(ui::FAINT));
                            }
                            if let Some(note) = &det.ai_note {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!("AI quick interpretation: {note}"))
                                        .size(11.0)
                                        .color(ui::MUTED),
                                );
                            }
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui::danger_button(ui, "Quarantine").clicked() {
                                quarantine = Some(det.clone());
                            }
                            if ui::secondary_button(ui, "Sandbox").clicked() {
                                sandbox_path = Some(det.path.clone());
                            }
                            if ui::link_button(ui, "Ignore").clicked() {
                                ignore = Some(det.path.clone());
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
            if let Some(d) = quarantine {
                self.quarantine_detection(&d);
            }
            if let Some(p) = sandbox_path {
                self.page = Page::Analyze;
                self.drop.path = Some(p.clone());
                self.drop.is_dir = false;
                self.drop.analysis = None;
                self.drop.analyzing = false;
                self.start_sandbox(&p);
            }
            if let Some(p) = ignore {
                self.threats.retain(|d| d.path != p);
            }
        }
        ui.add_space(18.0);
        ui::heading(ui, "Protection settings", 19.0);
        ui.add_space(8.0);
        let mut ai = self.settings.ai_triage;
        let mut auto_q = self.settings.auto_quarantine;
        let mut patterns = self.settings.scan_patterns;
        let mut changed = false;
        ui::card(ui, |ui| {
            changed |= setting_row(
                ui,
                "AI triage",
                "ThreatNet-Lite ranks files and reserves heavy analysis for the most suspicious. 100% local.",
                &mut ai,
            );
            changed |= setting_row(
                ui,
                "Binary pattern scan",
                "Compares content against ClamAV .ndb / .ldb signatures in addition to exact hashes.",
                &mut patterns,
            );
            changed |= setting_row(
                ui,
                "Automatic quarantine",
                "Automatically quarantines high threats in encrypted quarantine at the end of a scan.",
                &mut auto_q,
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui::link_button(ui, "Manage signature databases").clicked() {
                    self.page = Page::Databases;
                }
                if ui::link_button(ui, "View quarantine").clicked() {
                    self.page = Page::Quarantine;
                }
            });
        });
        if changed {
            self.settings.ai_triage = ai;
            self.settings.auto_quarantine = auto_q;
            self.settings.scan_patterns = patterns;
            self.persist_settings();
        }
        ui.add_space(18.0);
        ui.horizontal(|ui| {
            ui::heading(ui, "Scan history", 19.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("{} entry/entries", self.history.len())).size(12.0).color(ui::FAINT));
            });
        });
        ui.add_space(8.0);
        ui::card(ui, |ui| {
            if self.history.is_empty() {
                ui::empty_state(ui, Icon::Clock, "No scans yet", "Start a quick or full scan to begin.");
            } else {
                for (i, report) in self.history.iter().take(8).enumerate() {
                    if i > 0 {
                        ui.add_space(5.0);
                        ui.separator();
                        ui.add_space(5.0);
                    }
                    ui.horizontal(|ui| {
                        let color = if report.stats.threats > 0 { ui::RED } else { ui::GREEN };
                        ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(18.0)), if report.stats.threats > 0 { Icon::Warning } else { Icon::Check }, color);
                        ui.add_space(26.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(report.kind.label()).size(13.0).color(ui::TEXT));
                            ui.label(RichText::new(format!("{} • {} files • {} analyzed • {}", report.started, report.stats.files_seen, report.stats.files_deep, format_duration(report.duration_ms))).size(11.0).color(ui::MUTED));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format!("{} threat(s)", report.stats.threats)).size(11.5).color(color));
                        });
                    });
                }
            }
        });
        if !self.scan_logs.is_empty() {
            ui.add_space(14.0);
            ui.collapsing("Scan log", |ui| {
                for line in self.scan_logs.iter().rev().take(30).rev() {
                    ui.label(RichText::new(line).size(11.0).monospace().color(ui::MUTED));
                }
            });
        }
    }

    fn page_analyze(&mut self, ui: &mut egui::Ui) {
        self.page_header(
            ui,
            "Scan & sandbox",
            "Drop a file or folder. Static analysis precedes isolated detonation.",
        );
        let mut analyze_manual = false;
        ui::card(ui, |ui| {
            let (rect, resp) = ui.allocate_exact_size(
                Vec2::new(ui.available_width(), 142.0),
                Sense::click(),
            );
            let hovered = ui.input(|i| !i.raw.hovered_files.is_empty());
            let active = hovered || resp.hovered();
            let fill = if active { Color32::from_rgb(0x24, 0x39, 0x46) } else { Color32::from_rgb(0x23, 0x23, 0x23) };
            ui.painter().rect_filled(rect, Rounding::same(8.0), fill);
            dashed_rect(ui.painter(), rect.shrink(6.0), if active { ui::ACCENT } else { ui::BORDER });
            let icon_rect = egui::Rect::from_center_size(rect.center() + Vec2::new(0.0, -28.0), Vec2::splat(38.0));
            ui::icon(ui.painter(), icon_rect, Icon::Folder, if active { ui::ACCENT } else { ui::MUTED });
            ui.painter().text(
                rect.center() + Vec2::new(0.0, 14.0),
                Align2::CENTER_CENTER,
                "Drop a file or folder here",
                ui::bold(16.0),
                if active { ui::TEXT } else { ui::TEXT },
            );
            ui.painter().text(
                rect.center() + Vec2::new(0.0, 36.0),
                Align2::CENTER_CENTER,
                "Analyzes content, code, signatures and behavior",
                ui::regular(12.0),
                ui::MUTED,
            );
            if resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.add_sized(
                    [ui.available_width() - 120.0, 32.0],
                    TextEdit::singleline(&mut self.manual_path)
                        .hint_text("…or enter an absolute path (/home/me/file, /usr/bin/binary)")
                        .text_color(ui::TEXT),
                );
                if ui::accent_button(ui, "Analyze").clicked() {
                    analyze_manual = true;
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new("The file is never executed during analysis. Detonation happens in a disposable space without network or /home access.")
                    .size(11.0)
                    .color(ui::FAINT),
            );
        });
        if analyze_manual {
            let p = PathBuf::from(self.manual_path.trim());
            if p.exists() {
                self.analyze_dropped(p);
            } else {
                self.toast("Path not found.", true);
            }
        }
        let Some(dropped_path) = self.drop.path.clone() else {
            ui.add_space(18.0);
            ui::card(ui, |ui| {
                ui::heading(ui, "What the engine does", 17.0);
                ui.add_space(6.0);
                for (icon_kind, title, text) in [
                    (Icon::Scan, "Deep static analysis", "SHA-256/SHA-1/MD5 hashes, ELF/PE headers, imports, sections, entropy, strings, obfuscation and behavioral rules."),
                    (Icon::Database, "Extensible signature databases", "Import full ClamAV databases, abuse.ch / MalwareBazaar exports, hash lists or CVD files."),
                    (Icon::Sparkle, "Ultra-light AI triage", "ThreatNet-Lite (1,297 parameters) runs on the CPU, without network, and fits in a fraction of 4 GB of RAM."),
                    (Icon::Flask, "Isolated detonation", "bubblewrap confines execution: network cut, read-only system, /home hidden, CPU/RAM limits, artifacts collected then destroyed."),
                ] {
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 14.0, Color32::from_rgb(0x32, 0x32, 0x32));
                        ui::icon(ui.painter(), r.shrink(7.0), icon_kind, ui::ACCENT);
                        ui.add_space(6.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(title).font(ui::bold(13.0)).color(ui::TEXT));
                            ui.label(RichText::new(text).size(11.5).color(ui::MUTED));
                        });
                    });
                    ui.add_space(4.0);
                }
            });
            return;
        };
        ui.add_space(16.0);
        if self.drop.is_dir {
            self.drop_folder_panel(ui, &dropped_path);
        } else {
            self.drop_file_panel(ui, &dropped_path);
        }
        if self.sandbox.target.is_some() && self.drop.analysis.is_none() {
            ui.add_space(16.0);
            self.sandbox_panel(ui);
        }
    }

    fn drop_file_panel(&mut self, ui: &mut egui::Ui, path: &Path) {
        let meta = std::fs::metadata(path).ok();
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 19.0, Color32::from_rgb(0x32, 0x32, 0x32));
                ui::icon(ui.painter(), r.shrink(9.0), Icon::File, ui::ACCENT);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default())
                            .font(ui::bold(16.0))
                            .color(ui::TEXT),
                    );
                    ui.label(RichText::new(path.display().to_string()).size(11.5).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui::secondary_button(ui, "Open folder").clicked() {
                        if let Some(parent) = path.parent() {
                            open_in_file_manager(parent);
                        }
                    }
                    if let Some(m) = &meta {
                        ui::pill(ui, &format_bytes(m.len()), Color32::from_rgb(0x33, 0x33, 0x33), ui::MUTED);
                    }
                });
            });
        });
        ui.add_space(12.0);
        if self.drop.analyzing {
            ui::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(26.0).color(ui::ACCENT));
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Deep static analysis…").font(ui::bold(16.0)).color(ui::TEXT));
                        ui.label(RichText::new("Hashing, signatures, headers, entropy, strings and the ThreatNet-Lite model.").size(12.0).color(ui::MUTED));
                    });
                });
            });
            return;
        }
        if let Some(err) = &self.drop.error {
            ui::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(24.0)), Icon::Warning, ui::RED);
                    ui.add_space(30.0);
                    ui.label(RichText::new(err).size(13.0).color(ui::RED));
                });
            });
            return;
        }
        let Some(analysis) = self.drop.analysis.clone() else { return };
        let color = ui::severity_color(analysis.severity);
        let verdict = match analysis.severity {
            Severity::Critical => "Critical threat detected",
            Severity::High => "Threat detected",
            Severity::Medium => "Suspicious file",
            Severity::Low => "Low risk",
            Severity::Info => "No threats detected",
        };
        let mut start_sandbox = false;
        let mut quarantine = false;
        let mut recopy_hash = false;
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(64.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 31.0, color.gamma_multiply(0.12));
                ui::draw_shield(
                    ui.painter(),
                    r.shrink(12.0),
                    color,
                    if analysis.severity.is_threat() { ShieldSymbol::Warning } else if analysis.severity == Severity::Medium { ShieldSymbol::Warning } else { ShieldSymbol::Check },
                );
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(verdict).font(ui::bold(21.0)).color(color));
                    ui.add_space(2.0);
                    ui.label(RichText::new(format!(
                        "Risk score {:.1}% • AI model {:.1}% • Type {}",
                        analysis.score * 100.0,
                        analysis.ml_score * 100.0,
                        analysis.kind
                    )).size(12.5).color(ui::MUTED));
                    ui.add_space(6.0);
                    ui::progress_bar(ui, analysis.score, 7.0);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if analysis.sandboxable
                        && ui::accent_button(ui, "Run in sandbox").clicked()
                    {
                        start_sandbox = true;
                    }
                    if ui::danger_button(ui, "Quarantine").clicked() {
                        quarantine = true;
                    }
                });
            });
        });
        if self
            .sandbox
            .target
            .as_ref()
            .map_or(false, |p| p == &analysis.path)
        {
            ui.add_space(12.0);
            self.sandbox_panel(ui);
        }
        if start_sandbox {
            if analysis.sandboxable {
                self.start_sandbox(&analysis.path);
            } else {
                self.toast("Non-executable file: detonation would add nothing. Static analysis only.", true);
            }
        }
        if quarantine {
            self.quarantine_detection(&analysis.detection());
        }
        if !analysis.sandboxable {
            ui.add_space(6.0);
            ui.label(
                RichText::new("This file type cannot run natively: the sandbox is reserved for ELF files and scripts with an interpreter.")
                    .size(11.0)
                    .color(ui::FAINT),
            );
        }
        ui.add_space(12.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "File details", 16.0);
            ui.add_space(6.0);
            egui::Grid::new("file-details").num_columns(2).spacing([24.0, 6.0]).show(ui, |ui| {
                detail_row(ui, "Size", &format_bytes(analysis.size));
                detail_row(ui, "Detected type", &analysis.kind);
                detail_row(ui, "Executable", if analysis.executable { "Yes" } else { "Non" });
                if let Some(shebang) = &analysis.shebang {
                    detail_row(ui, "Shebang", shebang);
                }
                if let Some(elf) = &analysis.elf {
                    detail_row(ui, "Architecture", &format!("{} • {}", elf.class, elf.machine));
                    detail_row(ui, "Liaison", if elf.static_linked { "Static" } else { "Dynamic" });
                    detail_row(ui, "Sections", &elf.sections.to_string());
                }
                if let Some(pe) = &analysis.pe {
                    detail_row(ui, "Architecture", &format!("PE • {}", pe.machine));
                    detail_row(ui, "Sections", &pe.sections.to_string());
                }
                detail_row(ui, "SHA-256", &analysis.sha256);
                detail_row(ui, "MD5", &analysis.md5);
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui::link_button(ui, "Copy SHA-256").clicked() {
                    recopy_hash = true;
                }
                if ui::link_button(ui, "Analyze again").clicked() {
                    self.analyze_dropped(analysis.path.clone());
                }
            });
        });
        if recopy_hash {
            ui.ctx().copy_text(analysis.sha256.clone());
            self.toast("SHA-256 copied to the clipboard.", false);
        }
        ui.add_space(12.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Why this verdict?", 16.0);
            ui.add_space(4.0);
            if analysis.findings.is_empty() {
                ui.label(RichText::new("No strong signal detected. The file remains unknown: a “clean” verdict is not an absolute guarantee.").size(12.0).color(ui::MUTED));
            } else {
                for finding in &analysis.findings {
                    ui.horizontal(|ui| {
                        let color = if finding.weight > 0.5 { ui::RED } else if finding.weight > 0.2 { ui::YELLOW } else { ui::MUTED };
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 3.5, color);
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&finding.title).font(ui::bold(13.0)).color(ui::TEXT));
                                ui::pill(ui, &finding.engine, Color32::from_rgb(0x33, 0x33, 0x33), ui::MUTED);
                                ui::pill(ui, &finding.category, Color32::from_rgb(0x33, 0x33, 0x33), ui::MUTED);
                            });
                            ui.label(RichText::new(&finding.detail).size(11.5).color(ui::MUTED));
                        });
                    });
                    ui.add_space(6.0);
                }
            }
        });
        ui.add_space(12.0);
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                ui::icon(ui.painter(), r, Icon::Sparkle, Color32::from_rgb(0xd3, 0xb8, 0xff));
                ui.add_space(30.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("ThreatNet-Lite — local reasoning").font(ui::bold(15.0)).color(ui::TEXT));
                    ui.label(RichText::new(format!("{} v{} • {} parameters • no data sent", crate::engine::ml::ThreatNet::global().name(), crate::engine::ml::ThreatNet::global().version(), crate::engine::ml::ThreatNet::global().parameter_count())).size(11.0).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(format!("{:.1}% risk", analysis.ml_score * 100.0)).font(ui::bold(14.0)).color(if analysis.ml_score > 0.7 { ui::RED } else if analysis.ml_score > 0.4 { ui::YELLOW } else { ui::GREEN }));
                });
            });
            ui.add_space(8.0);
            ui::progress_bar(ui, analysis.ml_score, 6.0);
            ui.add_space(8.0);
            if analysis.top_features.is_empty() {
                ui.label(RichText::new("Few salient features.").size(11.5).color(ui::MUTED));
            } else {
                ui.label(RichText::new("Features that most influenced the model:").size(11.0).color(ui::FAINT));
                for (name, value) in analysis.top_features.iter().take(6) {
                    ui.horizontal(|ui| {
                        ui.add_sized([220.0, 16.0], egui::Label::new(RichText::new(name).size(11.0).color(ui::MUTED)));
                        let (bar, _) = ui.allocate_exact_size(Vec2::new(ui.available_width() - 60.0, 8.0), Sense::hover());
                        ui.painter().rect_filled(bar, Rounding::same(4.0), Color32::from_rgb(0x1a, 0x1a, 0x1a));
                        let mut fill = bar;
                        fill.set_width((bar.width() * value.clamp(0.0, 1.0)).max(3.0));
                        ui.painter().rect_filled(fill, Rounding::same(4.0), Color32::from_rgb(0xd3, 0xb8, 0xff));
                        ui.label(RichText::new(format!("{value:.2}")).size(10.0).color(ui::FAINT));
                    });
                }
            }
        });
        if !analysis.strings.is_empty() {
            ui.add_space(12.0);
            ui.collapsing("Interesting strings and indicators", |ui| {
                Frame::none()
                    .fill(Color32::from_rgb(0x14, 0x14, 0x14))
                    .rounding(Rounding::same(5.0))
                    .inner_margin(Margin::same(12.0))
                    .show(ui, |ui| {
                        ScrollArea::vertical()
                            .max_height(180.0)
                            .id_salt("strings-preview")
                            .show(ui, |ui| {
                                for s in analysis.strings.iter().take(40) {
                                    ui.label(RichText::new(s).monospace().size(10.5).color(Color32::from_rgb(0xc8, 0xe6, 0xc0)));
                                }
                            });
                    });
            });
        }
    }

    fn drop_folder_panel(&mut self, ui: &mut egui::Ui, path: &Path) {
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(46.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 22.0, Color32::from_rgb(0x2e, 0x3b, 0x48));
                ui::icon(ui.painter(), r.shrink(10.0), Icon::Folder, ui::ACCENT);
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| path.display().to_string()))
                            .font(ui::bold(17.0))
                            .color(ui::TEXT),
                    );
                    ui.label(RichText::new(path.display().to_string()).size(11.5).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui::secondary_button(ui, "Open folder").clicked() {
                        open_in_file_manager(path);
                    }
                    if self.drop.analyzing {
                        ui.add(egui::Spinner::new().size(18.0).color(ui::ACCENT));
                    }
                });
            });
        });
        if self.drop.analyzing {
            ui.add_space(12.0);
            self.scan_progress_card(ui);
        }
        if let Some(report) = self.drop.folder_report.clone() {
            ui.add_space(12.0);
            ui::card(ui, |ui| {
                ui.horizontal(|ui| {
                    let color = if report.stats.threats > 0 { ui::RED } else { ui::GREEN };
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 17.0, color.gamma_multiply(0.12));
                    ui::icon(ui.painter(), r.shrink(9.0), if report.stats.threats > 0 { Icon::Warning } else { Icon::Check }, color);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(if report.stats.threats > 0 { "Threats detected in the folder" } else { "Folder analyzed: no threats" }).font(ui::bold(16.0)).color(ui::TEXT));
                        ui.label(RichText::new(format!("{} files • {} deeply analyzed • {} suspects • {}", report.stats.files_seen, report.stats.files_deep, report.stats.suspects, format_duration(report.duration_ms))).size(11.5).color(ui::MUTED));
                    });
                });
            });
            if !self.threats.is_empty() {
                ui.add_space(10.0);
                let mut quarantine: Option<Detection> = None;
                for det in self.threats.clone() {
                    ui::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            let color = ui::severity_color(det.severity);
                            ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(22.0)), Icon::Virus, color);
                            ui.add_space(28.0);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&det.name).font(ui::bold(13.0)).color(ui::TEXT));
                                ui.label(RichText::new(det.path.display().to_string()).size(11.0).color(ui::MUTED));
                                if let Some(note) = &det.ai_note {
                                    ui.label(
                                        RichText::new(format!("AI quick interpretation: {note}"))
                                            .size(10.5)
                                            .color(ui::MUTED),
                                    );
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui::danger_button(ui, "Quarantine").clicked() {
                                    quarantine = Some(det.clone());
                                }
                                ui::pill(ui, det.severity.label(), color.gamma_multiply(0.18), color);
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
                if let Some(d) = quarantine {
                    self.quarantine_detection(&d);
                }
            }
        }
    }

    fn sandbox_panel(&mut self, ui: &mut egui::Ui) {
        let target = self.sandbox.target.clone().unwrap_or_default();
        let running = self.sandbox.running;
        let mut clear = false;
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 15.0, Color32::from_rgb(0x2d, 0x3d, 0x4a));
                ui::icon(ui.painter(), r.shrink(8.0), Icon::Flask, ui::ACCENT);
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Isolated sandbox").font(ui::bold(16.0)).color(ui::TEXT));
                    ui.label(RichText::new(target.display().to_string()).size(11.5).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if running {
                        ui.add(egui::Spinner::new().size(18.0).color(ui::ACCENT));
                        ui.label(RichText::new("Detonating…").size(11.0).color(ui::ACCENT));
                    } else if ui::link_button(ui, "Clear").clicked() {
                        clear = true;
                    }
                });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui::pill(ui, if self.settings.sandbox_network { "Network enabled" } else { "Network disabled" }, if self.settings.sandbox_network { Color32::from_rgb(0x4a, 0x2a, 0x2a) } else { ui::GREEN_DARK }, if self.settings.sandbox_network { ui::RED } else { ui::GREEN });
                ui::pill(ui, "/home hidden", ui::BLUE_PILL, ui::ACCENT);
                ui::pill(ui, "Read-only system", ui::BLUE_PILL, ui::ACCENT);
                ui::pill(ui, &format!("RAM {} MB", self.settings.sandbox_memory_mb), Color32::from_rgb(0x33, 0x33, 0x33), ui::MUTED);
                ui::pill(ui, &format!("{} s max", self.settings.sandbox_timeout_secs), Color32::from_rgb(0x33, 0x33, 0x33), ui::MUTED);
                ui::pill(ui, if sandbox::available() { "bubblewrap" } else { "bwrap absent" }, if sandbox::available() { ui::GREEN_DARK } else { ui::RED_DARK }, if sandbox::available() { ui::GREEN } else { ui::RED });
            });
            ui.add_space(8.0);
            Frame::none()
                .fill(Color32::from_rgb(0x10, 0x10, 0x10))
                .rounding(Rounding::same(5.0))
                .inner_margin(Margin::same(12.0))
                .show(ui, |ui| {
                    ScrollArea::vertical()
                        .max_height(260.0)
                        .stick_to_bottom(true)
                        .id_salt("sandbox-console")
                        .show(ui, |ui| {
                            if self.sandbox.logs.is_empty() {
                                ui.label(RichText::new("Waiting for output…").monospace().size(11.0).color(ui::FAINT));
                            }
                            for line in &self.sandbox.logs {
                                let color = if line.contains("ERROR") || line.contains("failed") {
                                    ui::RED
                                } else if line.starts_with("—") {
                                    ui::YELLOW
                                } else {
                                    Color32::from_rgb(0xc8, 0xd8, 0xc0)
                                };
                                ui.label(RichText::new(line).monospace().size(10.5).color(color));
                            }
                        });
                });
            if let Some(result) = &self.sandbox.result {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let color = if result.timed_out || result.exit_code.unwrap_or(0) != 0 { ui::YELLOW } else { ui::GREEN };
                    ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(18.0)), if result.timed_out { Icon::Clock } else { Icon::Check }, color);
                    ui.add_space(26.0);
                    ui.label(RichText::new(if result.timed_out {
                        format!("Time limit reached ({:.1} s) — process killed.", result.duration_ms as f64 / 1000.0)
                    } else {
                        format!("Completed in {:.1} s • exit code {:?} • sandbox destroyed", result.duration_ms as f64 / 1000.0, result.exit_code)
                    }).size(12.0).color(color));
                });
                if !result.artifacts.is_empty() {
                    ui.label(RichText::new(format!("Artifacts observed then removed: {}", result.artifacts.join(", "))).size(11.0).color(ui::YELLOW));
                }
                if let Some(err) = &result.error {
                    ui.label(RichText::new(err).size(11.5).color(ui::RED));
                }
            }
        });
        if clear {
            self.sandbox = SandboxState::default();
        }
    }
}

impl App {
    fn page_quarantine(&mut self, ui: &mut egui::Ui) {
        self.page_header(
            ui,
            "Quarantine",
            "Isolated files are encrypted with ChaCha20-Poly1305 and can no longer execute.",
        );
        let Some(q) = &self.quarantine else {
            ui::card(ui, |ui| {
                ui::empty_state(ui, Icon::Warning, "Quarantine unavailable", self.quarantine_error.as_deref().unwrap_or("Cannot access folder."));
            });
            return;
        };
        let entries = q.entries().to_vec();
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 18.0, ui::GREEN_DARK);
                ui::icon(ui.painter(), r.shrink(8.0), Icon::Lock, ui::GREEN);
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(format!("{} item(s) in quarantine", entries.len())).font(ui::bold(16.0)).color(ui::TEXT));
                    ui.label(RichText::new("Local encryption • restore possible to the original location").size(11.5).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !entries.is_empty() && ui::danger_button(ui, "Delete all").clicked() {
                        self.confirm_full = false;
                        self.toast("Delete items individually to avoid mistakes.", true);
                    }
                });
            });
        });
        ui.add_space(16.0);
        if entries.is_empty() {
            ui::card(ui, |ui| {
                ui::empty_state(ui, Icon::Quarantine, "Quarantine is empty", "Files quarantined from a scan will appear here.");
            });
            return;
        }
        let mut action: Option<(String, &str)> = None;
        for entry in &entries {
            ui::card(ui, |ui| {
                ui.horizontal(|ui| {
                    let color = ui::severity_color(entry.meta.severity);
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 19.0, Color32::from_rgb(0x32, 0x32, 0x32));
                    ui::icon(ui.painter(), r.shrink(9.0), Icon::Quarantine, color);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&entry.meta.name).font(ui::bold(14.0)).color(ui::TEXT));
                            ui::pill(ui, entry.meta.severity.label(), color.gamma_multiply(0.18), color);
                        });
                        ui.label(RichText::new(entry.meta.original_path.display().to_string()).size(11.5).color(ui::MUTED));
                        ui.label(RichText::new(format!("{} • {} • SHA-256 {}", entry.meta.quarantined_at, format_bytes(entry.meta.size), short_hash(&entry.meta.sha256))).size(10.5).color(ui::FAINT));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui::danger_button(ui, "Delete").clicked() {
                            action = Some((entry.meta.id.clone(), "delete"));
                        }
                        if ui::secondary_button(ui, "Restore").clicked() {
                            action = Some((entry.meta.id.clone(), "restore"));
                        }
                    });
                });
            });
            ui.add_space(8.0);
        }
        if let Some((id, kind)) = action {
            if let Some(q) = self.quarantine.as_mut() {
                if kind == "restore" {
                    match q.restore(&id) {
                        Ok(path) => self.toast(format!("File restored: {}", path.display()), false),
                        Err(e) => self.toast(format!("Restore failed: {e}"), true),
                    }
                } else {
                    match q.delete(&id) {
                        Ok(_) => self.toast("File removed from quarantine.", false),
                        Err(e) => self.toast(format!("Deletion failed: {e}"), true),
                    }
                }
            }
        }
        ui.add_space(6.0);
        let mut open_dir = false;
        ui.horizontal(|ui| {
            if ui::link_button(ui, "Open quarantine folder").clicked() {
                open_dir = true;
            }
        });
        if open_dir {
            open_in_file_manager(&crate::engine::settings::data_dir().join("quarantine"));
        }
    }

    fn page_databases(&mut self, ui: &mut egui::Ui) {
        self.page_header(
            ui,
            "Signature databases",
            "Dozens of formats and millions of possible fingerprints: the engine loads everything you provide.",
        );
        let db = self.db_status();
        let mut reload = false;
        let mut update = false;
        let mut open_dir = false;
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(44.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 21.0, if db.loading { ui::BLUE_PILL } else { ui::GREEN_DARK });
                ui::icon(ui.painter(), r.shrink(10.0), if db.loading { Icon::Refresh } else { Icon::Database }, if db.loading { ui::ACCENT } else { ui::GREEN });
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(if db.loading { "Loading signatures…" } else { "Signature engine operational" }).font(ui::bold(17.0)).color(ui::TEXT));
                    ui.label(RichText::new(&db.message).size(11.5).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add_enabled(!db.loading, egui::Button::new(RichText::new("Reload").size(13.0)).min_size(Vec2::new(0.0, 32.0))).clicked() {
                        reload = true;
                    }
                    if ui.add_enabled(!self.db_update.running, egui::Button::new(RichText::new("Update").size(13.0)).min_size(Vec2::new(0.0, 32.0))).clicked() {
                        update = true;
                    }
                    if ui::link_button(ui, "Open folder").clicked() {
                        open_dir = true;
                    }
                });
            });
            if db.loading {
                ui.add_space(10.0);
                ui::progress_bar(ui, db.progress, 6.0);
                ui.add_space(4.0);
                ui.label(RichText::new(truncate_path(Path::new(&db.message), 100)).size(10.5).color(ui::FAINT));
            }
            ui.add_space(12.0);
            egui::Grid::new("db-stats").num_columns(4).spacing([22.0, 8.0]).show(ui, |ui| {
                db_stat(ui, "Hashes", &db.hash_signatures.to_string());
                db_stat(ui, "Binary patterns", &db.pattern_signatures.to_string());
                db_stat(ui, "Logical signatures", &db.logical_signatures.to_string());
                db_stat(ui, "False positives", &db.trusted_hashes.to_string());
                ui.end_row();
                db_stat(ui, "Source files", &db.files_loaded.to_string());
                db_stat(ui, "Data read", &format_bytes(db.source_bytes));
                db_stat(ui, "Errors", &db.errors.to_string());
                db_stat(ui, "Last load", &db.last_loaded);
                ui.end_row();
            });
            ui.add_space(8.0);
            ui.label(RichText::new(format!("Folder: {}", db.directory)).size(11.0).color(ui::FAINT));
        });
        if reload {
            let engine = self.engine.clone();
            thread::spawn(move || engine.load_databases());
            self.toast("Database reload started.", false);
        }
        if update {
            self.start_db_update();
        }
        if open_dir {
            open_in_file_manager(Path::new(&db.directory));
        }
        if self.db_update.running || !self.db_update.logs.is_empty() {
            ui.add_space(12.0);
            ui::card(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.db_update.running {
                        ui.add(egui::Spinner::new().size(16.0).color(ui::ACCENT));
                    }
                    ui.label(RichText::new("Database update").font(ui::bold(14.0)).color(ui::TEXT));
                });
                Frame::none()
                    .fill(Color32::from_rgb(0x12, 0x12, 0x12))
                    .rounding(Rounding::same(4.0))
                    .inner_margin(Margin::same(10.0))
                    .show(ui, |ui| {
                        ScrollArea::vertical().max_height(160.0).stick_to_bottom(true).id_salt("db-update-log").show(ui, |ui| {
                            for line in &self.db_update.logs {
                                ui.label(RichText::new(line).monospace().size(10.0).color(ui::MUTED));
                            }
                        });
                    });
            });
        }
        ui.add_space(16.0);
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
                ui::icon(ui.painter(), r, Icon::Sparkle, Color32::from_rgb(0xd3, 0xb8, 0xff));
                ui.add_space(34.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("ThreatNet-Lite").font(ui::bold(17.0)).color(ui::TEXT));
                    ui.label(RichText::new("Neural network 40 → 24 → 12 → 1 • 1,297 parameters • embedded model ~26 KB").size(11.5).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui::pill(ui, "100 % local", Color32::from_rgb(0x32, 0x2f, 0x40), Color32::from_rgb(0xd3, 0xb8, 0xff));
                    ui::pill(ui, "CPU", ui::BLUE_PILL, ui::ACCENT);
                    ui::pill(ui, "< 1 ms / file", ui::GREEN_DARK, ui::GREEN);
                });
            });
            ui.add_space(8.0);
            ui.label(RichText::new("The model does not replace signatures: it prioritizes analysis effort and flags unusual feature combinations. It fits comfortably in 4 GB of RAM, without a GPU or network connection.").size(12.0).color(ui::MUTED));
            ui.add_space(6.0);
            ui.collapsing("View the 40 features", |ui| {
                for chunk in crate::engine::ml::FEATURE_NAMES.chunks(2) {
                    ui.horizontal(|ui| {
                        for name in chunk {
                            ui.label(RichText::new(format!("• {name}")).size(10.5).color(ui::FAINT));
                        }
                    });
                }
            });
            ui.add_space(4.0);
            ui.label(RichText::new("Retraining: python3 tools/train_model.py (provided script, synthetic corpus or your own).").size(10.5).color(ui::FAINT));
        });
        ui.add_space(16.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Import databases", 16.0);
            ui.add_space(4.0);
            ui.label(RichText::new("Drop a database anywhere in the window, or copy it to the folder above and click Reload.").size(12.0).color(ui::MUTED));
            ui.add_space(6.0);
            for line in [
                "• ClamAV : .hdb, .hsb, .msb, .mdb, .ndb, .ldb, .fp, .cvd, .cld",
                "• Hashes: SHA-256 / SHA-1 / MD5 list, one per line (or a CSV field)",
                "• abuse.ch / MalwareBazaar exports: CSV with sha256_hash, md5_hash, signature, tags columns…",
                "• JSON and TXT: all 32, 40 or 64-character hexadecimal hashes are imported",
            ] {
                ui.label(RichText::new(line).size(11.5).color(ui::MUTED));
            }
            ui.add_space(8.0);
            ui.label(RichText::new("For official ClamAV databases: sudo apt install clamav, then freshclam --datadir=<folder shown>. .cvd files are extracted automatically.").size(10.5).color(ui::FAINT));
        });
    }

    fn firewall_refresh(&mut self) {
        let ufw_bin = if crate::engine::util::command_exists("ufw") {
            "ufw".to_string()
        } else if std::path::Path::new("/usr/sbin/ufw").exists() {
            "/usr/sbin/ufw".to_string()
        } else if std::path::Path::new("/sbin/ufw").exists() {
            "/sbin/ufw".to_string()
        } else {
            String::new()
        };
        let has_ufw = !ufw_bin.is_empty();
        let has_firewalld = crate::engine::util::command_exists("firewall-cmd");
        let backend = if has_ufw {
            "ufw".to_string()
        } else if has_firewalld {
            "firewalld".to_string()
        } else {
            "none".to_string()
        };
        self.firewall.backend = backend.clone();
        let (status, rules) = match backend.as_str() {
            "ufw" => {
                let status = crate::engine::util::run_capture("sudo", &["-n", &ufw_bin, "status", "verbose"])
                    .or_else(|| crate::engine::util::run_capture(&ufw_bin, &["status", "verbose"]))
                    .unwrap_or_else(|| "Unable to read ufw status (sudo permission may be required).".into());
                let rules = crate::engine::util::run_capture("sudo", &["-n", &ufw_bin, "status", "numbered"])
                    .or_else(|| crate::engine::util::run_capture(&ufw_bin, &["status", "numbered"]))
                    .unwrap_or_default();
                (status, rules)
            }
            "firewalld" => {
                let status = crate::engine::util::run_capture("sudo", &["-n", "firewall-cmd", "--state"])
                    .or_else(|| crate::engine::util::run_capture("firewall-cmd", &["--state"]))
                    .unwrap_or_else(|| "Unable to read firewalld state.".into());
                let rules = crate::engine::util::run_capture("sudo", &["-n", "firewall-cmd", "--list-all"])
                    .or_else(|| crate::engine::util::run_capture("firewall-cmd", &["--list-all"]))
                    .unwrap_or_default();
                (status, rules)
            }
            _ => {
                let status = "No ufw/firewalld backend detected. iptables/nftables may be present but not managed here.".to_string();
                let rules = crate::engine::util::run_capture("sudo", &["-n", "iptables", "-S"])
                    .or_else(|| crate::engine::util::run_capture("iptables", &["-S"]))
                    .unwrap_or_default();
                (status, rules)
            }
        };
        self.firewall.status = status;
        self.firewall.rules = rules;
        self.firewall.last_refresh = Some(Instant::now());
    }

    fn firewall_run(&mut self, label: &str, args: Vec<String>) {
        if self.firewall.busy {
            self.toast("A firewall operation is already running.", true);
            return;
        }
        self.firewall.busy = true;
        self.firewall.message = Some(format!("{label}..."));
        let owned: Vec<String> = args;
        let result = std::thread::spawn(move || {
            let mut cmd = std::process::Command::new("sudo");
            cmd.arg("-n");
            for a in &owned { cmd.arg(a); }
            match cmd.output() {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if out.status.success() {
                        if stdout.is_empty() { Ok(stderr) } else { Ok(stdout) }
                    } else {
                        let msg = if stderr.is_empty() { stdout } else { stderr };
                        Err(if msg.is_empty() { "Command failed.".into() } else { msg })
                    }
                }
                Err(e) => Err(e.to_string()),
            }
        }).join().unwrap_or_else(|_| Err("Firewall command panicked.".into()));
        self.firewall.busy = false;
        match result {
            Ok(msg) => {
                let m = if msg.trim().is_empty() { format!("{label}: done.") } else { msg };
                self.firewall.message = Some(m.clone());
                self.toast(m.lines().next().unwrap_or("Done").to_string(), false);
            }
            Err(e) => {
                self.firewall.message = Some(e.clone());
                self.toast(e.lines().next().unwrap_or("Firewall error").to_string(), true);
            }
        }
        self.system_loaded = false;
        self.ensure_system_info();
        self.firewall_refresh();
    }

    fn page_firewall(&mut self, ui: &mut egui::Ui) {
        if self.firewall.last_refresh.is_none() {
            self.firewall_refresh();
        }
        self.page_header(
            ui,
            "Firewall & network protection",
            "System network filtering status and configuration.",
        );
        let active = self.system.firewall.to_lowercase().contains("active")
            || self.system.firewall.contains("nftables");
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let color = if active { ui::GREEN } else { ui::YELLOW };
                let (r, _) = ui.allocate_exact_size(Vec2::splat(54.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 25.0, color.gamma_multiply(0.12));
                ui::icon(ui.painter(), r.shrink(12.0), Icon::Firewall, color);
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(&self.system.firewall).font(ui::bold(20.0)).color(ui::TEXT));
                    ui.label(RichText::new(format!("Backend: {}. Configure rules below (uses sudo).", self.firewall.backend)).size(12.0).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui::pill(ui, if active { "Firewall active" } else { "Check" }, if active { ui::GREEN_DARK } else { Color32::from_rgb(0x4a, 0x42, 0x22) }, if active { ui::GREEN } else { ui::YELLOW });
                    if ui::secondary_button(ui, "Refresh").clicked() {
                        self.system_loaded = false;
                        self.ensure_system_info();
                        self.firewall_refresh();
                    }
                });
            });
            if let Some(msg) = &self.firewall.message {
                ui.add_space(8.0);
                ui.label(RichText::new(msg).size(11.0).color(ui::MUTED));
            }
        });

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Firewall configuration", 16.0);
            ui.label(RichText::new("Manage firewall rules. Changes are applied to the system.").size(11.5).color(ui::MUTED));
            ui.add_space(8.0);

            if self.firewall.backend == "ufw" {
                ui.horizontal(|ui| {
                    if ui::accent_button(ui, "Enable UFW").clicked() {
                        self.firewall_run("Enable UFW", vec!["ufw".into(), "--force".into(), "enable".into()]);
                    }
                    if ui::danger_button(ui, "Disable UFW").clicked() {
                        self.firewall_run("Disable UFW", vec!["ufw".into(), "disable".into()]);
                    }
                    if ui::secondary_button(ui, "Default deny incoming").clicked() {
                        self.firewall_run("Default deny incoming", vec!["ufw".into(), "default".into(), "deny".into(), "incoming".into()]);
                    }
                    if ui::secondary_button(ui, "Default allow outgoing").clicked() {
                        self.firewall_run("Default allow outgoing", vec!["ufw".into(), "default".into(), "allow".into(), "outgoing".into()]);
                    }
                });
                ui.add_space(10.0);
                ui.label(RichText::new("Add rule").font(ui::bold(13.0)).color(ui::TEXT));
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Action").size(11.0).color(ui::MUTED));
                    egui::ComboBox::from_id_salt("fw-action").selected_text(&self.firewall.rule_action).width(90.0).show_ui(ui, |ui| {
                        for v in ["allow", "deny", "reject", "limit"] {
                            if ui.selectable_label(self.firewall.rule_action == v, v).clicked() { self.firewall.rule_action = v.to_string(); }
                        }
                    });
                    ui.label(RichText::new("Port").size(11.0).color(ui::MUTED));
                    Frame::none().fill(ui::INPUT).rounding(Rounding::same(4.0)).stroke(Stroke::new(1.0_f32, ui::BORDER)).inner_margin(Margin::symmetric(8.0, 4.0)).show(ui, |ui| {
                        ui.add_sized([80.0, 18.0], TextEdit::singleline(&mut self.firewall.port).hint_text("22").frame(false).text_color(ui::TEXT));
                    });
                    ui.label(RichText::new("Proto").size(11.0).color(ui::MUTED));
                    egui::ComboBox::from_id_salt("fw-proto").selected_text(&self.firewall.proto).width(70.0).show_ui(ui, |ui| {
                        for v in ["tcp", "udp"] {
                            if ui.selectable_label(self.firewall.proto == v, v).clicked() { self.firewall.proto = v.to_string(); }
                        }
                    });
                    ui.label(RichText::new("From (optional)").size(11.0).color(ui::MUTED));
                    Frame::none().fill(ui::INPUT).rounding(Rounding::same(4.0)).stroke(Stroke::new(1.0_f32, ui::BORDER)).inner_margin(Margin::symmetric(8.0, 4.0)).show(ui, |ui| {
                        ui.add_sized([140.0, 18.0], TextEdit::singleline(&mut self.firewall.source).hint_text("any / 192.168.1.0/24").frame(false).text_color(ui::TEXT));
                    });
                    if ui::accent_button(ui, "Apply rule").clicked() {
                        let port = self.firewall.port.trim().to_string();
                        let proto = self.firewall.proto.trim().to_string();
                        let action = self.firewall.rule_action.trim().to_string();
                        let src = self.firewall.source.trim().to_string();
                        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit() || c == ':' ) {
                            self.toast("Enter a valid port (e.g. 22 or 8000:8100).".to_string(), true);
                        } else {
                            let mut args = vec!["ufw".to_string(), action.clone()];
                            if !src.is_empty() && src != "any" {
                                args.push("from".into()); args.push(src.clone()); args.push("to".into()); args.push("any".into()); args.push("port".into()); args.push(port.clone()); args.push("proto".into()); args.push(proto.clone());
                            } else {
                                args.push(format!("{port}/{proto}"));
                            }
                            self.firewall_run(&format!("UFW {action} {port}/{proto}"), args);
                        }
                    }
                });
                ui.add_space(6.0);
                ui.label(RichText::new("Tip: for a desktop, common setup is: default deny incoming + default allow outgoing + allow SSH only if needed.").size(10.5).color(ui::FAINT));
            } else if self.firewall.backend == "firewalld" {
                ui.horizontal(|ui| {
                    if ui::accent_button(ui, "Start firewalld").clicked() {
                        self.firewall_run("Start firewalld", vec!["systemctl".into(), "start".into(), "firewalld".into()]);
                    }
                    if ui::danger_button(ui, "Stop firewalld").clicked() {
                        self.firewall_run("Stop firewalld", vec!["systemctl".into(), "stop".into(), "firewalld".into()]);
                    }
                });
                ui.add_space(6.0);
                ui.label(RichText::new("Basic firewalld controls shown. Use firewall-cmd for advanced zone/service rules.").size(10.5).color(ui::FAINT));
            } else {
                ui.label(RichText::new("No UFW/firewalld backend detected.").size(12.0).color(ui::YELLOW));
                ui.add_space(6.0);
                if ui::accent_button(ui, "Install UFW (apt)").clicked() {
                    self.firewall_run("Install UFW", vec!["apt-get".into(), "install".into(), "-y".into(), "ufw".into()]);
                }
                ui.add_space(6.0);
                ui.label(RichText::new("After installing UFW, click Refresh, then Enable UFW.").size(10.5).color(ui::FAINT));
            }
        });

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Current rules / status", 16.0);
            let detail = if !self.firewall.rules.trim().is_empty() { self.firewall.rules.clone() } else { self.firewall.status.clone() };
            if detail.trim().is_empty() {
                ui.label(RichText::new("No information available.").size(11.0).color(ui::FAINT));
            } else {
                Frame::none().fill(Color32::from_rgb(0x14, 0x14, 0x14)).rounding(Rounding::same(4.0)).inner_margin(Margin::same(10.0)).show(ui, |ui| {
                    ScrollArea::both().max_height(220.0).id_salt("fw-rules").show(ui, |ui| {
                        for line in detail.lines().take(120) {
                            let color = if line.to_lowercase().contains("deny") || line.to_lowercase().contains("reject") { ui::RED }
                                else if line.to_lowercase().contains("allow") { ui::GREEN }
                                else { ui::MUTED };
                            ui.add(egui::Label::new(RichText::new(line).monospace().size(10.0).color(color)).wrap_mode(egui::TextWrapMode::Extend));
                        }
                    });
                });
            }
        });

        ui.add_space(14.0);
        let ports = crate::engine::util::run_capture("ss", &["-tulpn"]).unwrap_or_default();
        ui::card(ui, |ui| {
            ui::heading(ui, "Listening services", 16.0);
            ui.label(RichText::new("TCP/UDP connections open on this device. Close anything unnecessary.").size(11.5).color(ui::MUTED));
            ui.add_space(6.0);
            if ports.trim().is_empty() {
                ui.label(RichText::new("No information (ss unavailable or insufficient permissions).").size(11.0).color(ui::FAINT));
            } else {
                Frame::none().fill(Color32::from_rgb(0x14, 0x14, 0x14)).rounding(Rounding::same(4.0)).inner_margin(Margin::same(10.0)).show(ui, |ui| {
                    ScrollArea::both().max_height(240.0).id_salt("ports").show(ui, |ui| {
                        for line in ports.lines().take(80) {
                            let color = if line.contains("0.0.0.0") || line.contains("[::]") { ui::YELLOW } else { ui::MUTED };
                            ui.add(egui::Label::new(RichText::new(line).monospace().size(10.0).color(color)).wrap_mode(egui::TextWrapMode::Extend));
                        }
                    });
                });
            }
        });
    }

    fn page_web(&mut self, ui: &mut egui::Ui) {
        self.page_header(
            ui,
            "Web protection",
            "Scans files downloaded from the web and warns you about malicious websites.",
        );
        let online = self.settings.web_protection || self.settings.site_protection;
        let mut update_clicked = false;
        let mut test_clicked = false;
        let mut save_clicked = false;

        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let color = if online { ui::GREEN } else { ui::YELLOW };
                let (r, _) = ui.allocate_exact_size(Vec2::splat(54.0), Sense::hover());
                ui.painter()
                    .circle_filled(r.center(), 25.0, color.gamma_multiply(0.12));
                ui::icon(ui.painter(), r.shrink(12.0), Icon::Globe, color);
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(if online {
                            "Web protection is active"
                        } else {
                            "Web protection is off"
                        })
                        .font(ui::bold(20.0))
                        .color(ui::TEXT),
                    );
                    ui.label(
                        RichText::new(
                            "Downloads are checked automatically and browser history is compared locally with a malicious-domain blocklist.",
                        )
                        .size(12.0)
                        .color(ui::MUTED),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui::pill(
                        ui,
                        &format!("{} blocked domains", self.web.blocklist_count),
                        ui::BLUE_PILL,
                        ui::ACCENT,
                    );
                    ui::pill(
                        ui,
                        &format!("{} downloads checked", self.web.scanned),
                        Color32::from_rgb(0x30, 0x38, 0x30),
                        ui::GREEN,
                    );
                });
            });
        });

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Protection settings", 16.0);
            ui.add_space(6.0);
            if setting_row(
                ui,
                "Scan files downloaded from the web",
                "Watches the download folders below and analyses every new file as soon as it is complete.",
                &mut self.settings.web_protection,
            ) {
                self.persist_settings();
            }
            if setting_row(
                ui,
                "Warn me about malicious websites",
                "Reads the local browser history (Chrome, Chromium, Edge, Brave, Vivaldi and Firefox) and shows a notification when a visited domain appears in the blocklist. No browsing data leaves this computer.",
                &mut self.settings.site_protection,
            ) {
                self.persist_settings();
            }
            ui.add_space(8.0);
            ui.label(RichText::new("Blocklist source").size(12.5).color(ui::MUTED));
            Frame::none()
                .fill(ui::INPUT)
                .rounding(Rounding::same(4.0))
                .stroke(Stroke::new(1.0_f32, ui::BORDER))
                .inner_margin(Margin::symmetric(9.0, 4.0))
                .show(ui, |ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.settings.blocklist_url)
                            .desired_width(f32::INFINITY)
                            .text_color(ui::TEXT),
                    );
                });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui::secondary_button(ui, "Update blocklist").clicked() {
                    update_clicked = true;
                }
                if ui::secondary_button(ui, "Send test notification").clicked() {
                    test_clicked = true;
                }
                if ui::link_button(ui, "Save blocklist source").clicked() {
                    self.persist_settings();
                }
            });
            if let Some(error) = &self.web.error {
                ui.add_space(4.0);
                ui.label(RichText::new(error).size(10.5).color(ui::RED));
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Blocklist: {} domains • updated {}",
                    self.web.blocklist_count,
                    if self.web.blocklist_updated.is_empty() {
                        "never".to_string()
                    } else {
                        self.web.blocklist_updated.clone()
                    }
                ))
                .size(10.5)
                .color(ui::FAINT),
            );
        });

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Watched download folders", 16.0);
            ui.label(
                RichText::new(
                    "One folder per line. Files are scanned when they finish downloading; partial names such as .part or .crdownload are ignored.",
                )
                .size(11.5)
                .color(ui::MUTED),
            );
            ui.add_space(6.0);
            Frame::none()
                .fill(ui::INPUT)
                .rounding(Rounding::same(4.0))
                .stroke(Stroke::new(1.0_f32, ui::BORDER))
                .inner_margin(Margin::symmetric(9.0, 6.0))
                .show(ui, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut self.download_dirs_text)
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .text_color(ui::TEXT)
                            .font(egui::TextStyle::Monospace),
                    );
                });
            ui.add_space(6.0);
            if ui::secondary_button(ui, "Save folders").clicked() {
                save_clicked = true;
            }
        });

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::hover());
                ui::icon(ui.painter(), r, Icon::Warning, ui::YELLOW);
                ui.add_space(28.0);
                ui::heading(ui, "Malicious website alerts", 16.0);
            });
            ui.label(
                RichText::new(
                    "When a match is found, Linux Defender shows a desktop notification and a short in-app banner: “Potentially dangerous website”. It does not block the browser and never reads page content.",
                )
                .size(11.5)
                .color(ui::MUTED),
            );
            ui.add_space(6.0);
            if self.web.alerts.is_empty() {
                ui.label(
                    RichText::new("No malicious website detected yet.")
                        .size(11.5)
                        .color(ui::FAINT),
                );
            } else {
                for alert in self.web.alerts.iter().take(20) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{}  {}", alert.at, alert.domain))
                                .size(11.5)
                                .color(ui::TEXT),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new("notification sent")
                                    .size(10.0)
                                    .color(ui::FAINT),
                            );
                        });
                    });
                }
            }
        });

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Recent download checks", 16.0);
            ui.add_space(4.0);
            if self.web.downloads.is_empty() {
                ui.label(
                    RichText::new("No downloaded file analysed yet.")
                        .size(11.5)
                        .color(ui::FAINT),
                );
            } else {
                for (at, severity, path, finding) in self.web.downloads.iter().take(25) {
                    let color = if severity == "Critical" || severity == "High" {
                        ui::RED
                    } else if severity == "Medium" {
                        ui::YELLOW
                    } else {
                        ui::GREEN
                    };
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(path)
                                    .size(11.5)
                                    .color(ui::TEXT)
                                    .monospace(),
                            );
                            ui.label(
                                RichText::new(format!("{} • {} • {}", at, severity, finding))
                                    .size(10.5)
                                    .color(ui::MUTED),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui::pill(ui, severity, Color32::from_rgb(0x30, 0x30, 0x30), color);
                        });
                    });
                }
            }
        });

        if !self.web.log.is_empty() {
            ui.add_space(14.0);
            ui::card(ui, |ui| {
                ui::heading(ui, "Web protection log", 16.0);
                ui.add_space(4.0);
                for line in self.web.log.iter().take(12) {
                    ui.label(
                        RichText::new(line)
                            .size(10.5)
                            .monospace()
                            .color(ui::MUTED),
                    );
                }
            });
        }

        if save_clicked {
            self.persist_settings();
        }
        if update_clicked {
            let url = if self.settings.blocklist_url.trim().is_empty() {
                web::DEFAULT_BLOCKLIST_URL.to_string()
            } else {
                self.settings.blocklist_url.clone()
            };
            web::update_blocklist_async(url, self.web_tx.clone());
            self.toast("Updating the malicious-site blocklist…", false);
        }
        if test_clicked {
            let alert = SiteAlert {
                domain: "phishing.test".to_string(),
                url: "test".to_string(),
                at: chrono::Local::now().format("%d/%m/%Y %H:%M").to_string(),
            };
            desktop_notify(
                "Potentially dangerous website",
                "phishing.test\nThis is a test notification. No real website was visited.",
                true,
            );
            self.toast("Potentially dangerous website: phishing.test (test)", true);
            self.web.alerts.push_front(alert);
        }
    }

    fn page_vpn(&mut self, ui: &mut egui::Ui) {
        self.page_header(
            ui,
            "VPN & privacy",
            "Connect through your own WireGuard or OpenVPN servers, managed by NetworkManager.",
        );

        let status = self.vpn.status.clone();
        let connections = self.vpn.connections.clone();
        let nmcli = self.vpn.nmcli;
        let openvpn_ready = self.vpn.openvpn_ready;
        let assigned_count = self.vpn.store.assignments.len();
        let active_loc = status
            .connection
            .as_ref()
            .and_then(|conn| {
                self.vpn
                    .store
                    .assignments
                    .iter()
                    .find(|(_, c)| *c == conn)
                    .map(|(code, _)| code.clone())
            })
            .as_deref()
            .and_then(vpn::location);
        let primary = self
            .vpn
            .store
            .assignments
            .iter()
            .find(|(_, name)| connections.iter().any(|c| &c.name == *name))
            .map(|(code, name)| (code.clone(), name.clone()));

        let proton = self.vpn.proton.clone();
        let proton_elapsed = self
            .vpn
            .proton_connected_since
            .map(|t| format_duration(t.elapsed().as_millis() as u64));
        let (title, subtitle) = if !nmcli && !proton.installed {
            (
                "VPN support unavailable".to_string(),
                "Install NetworkManager or Proton VPN CLI to manage VPN connections.".to_string(),
            )
        } else if proton.connected {
            let where_ = proton
                .country
                .clone()
                .or_else(|| proton.server.clone())
                .unwrap_or_else(|| "Proton VPN".to_string());
            let elapsed = proton_elapsed
                .clone()
                .map(|e| format!(" • session: {e}"))
                .unwrap_or_default();
            (
                format!("Proton VPN connected — {where_}"),
                format!(
                    "Proton VPN (Free). Remaining connection time: {}{}.",
                    proton.remaining, elapsed
                ),
            )
        } else if status.connected {
            let where_ = active_loc
                .map(|l| format!("{} ({})", l.country, l.city))
                .unwrap_or_else(|| {
                    status
                        .connection
                        .clone()
                        .unwrap_or_else(|| "your server".to_string())
                });
            (
                format!("VPN connected — {where_}"),
                format!(
                    "Traffic is routed through your own server{}. No third-party VPN provider.",
                    status
                        .address
                        .as_ref()
                        .map(|a| format!(" • tunnel address {a}"))
                        .unwrap_or_default()
                ),
            )
        } else if assigned_count == 0 && !proton.installed {
            (
                "No VPN profile configured".to_string(),
                "Import a WireGuard or OpenVPN client profile generated by your own server.".to_string(),
            )
        } else if assigned_count == 0 && proton.installed {
            (
                "VPN ready — not connected".to_string(),
                "Use Proton VPN (Free) below or import your own server profile.".to_string(),
            )
        } else {
            (
                "VPN ready — not connected".to_string(),
                "Choose a location below and connect through your own server.".to_string(),
            )
        };

        let mut action: Option<VpnUiAction> = None;

        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let color = if !nmcli && !proton.installed {
                    ui::YELLOW
                } else if status.connected || proton.connected {
                    ui::GREEN
                } else {
                    ui::MUTED
                };
                let (r, _) = ui.allocate_exact_size(Vec2::splat(54.0), Sense::hover());
                ui.painter()
                    .circle_filled(r.center(), 25.0, color.gamma_multiply(0.12));
                ui::icon(ui.painter(), r.shrink(12.0), Icon::Vpn, color);
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).font(ui::bold(20.0)).color(ui::TEXT));
                    ui.label(RichText::new(subtitle).size(12.0).color(ui::MUTED));
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui::pill(
                            ui,
                            "WireGuard",
                            if nmcli {
                                Color32::from_rgb(0x30, 0x38, 0x30)
                            } else {
                                Color32::from_rgb(0x4a, 0x42, 0x22)
                            },
                            if nmcli { ui::GREEN } else { ui::YELLOW },
                        );
                        if openvpn_ready {
                            ui::pill(ui, "OpenVPN", Color32::from_rgb(0x30, 0x38, 0x30), ui::GREEN);
                        } else {
                            ui::pill(
                                ui,
                                "OpenVPN plugin missing",
                                Color32::from_rgb(0x4a, 0x42, 0x22),
                                ui::YELLOW,
                            );
                        }
                        match status.handshake_ok {
                            Some(true) => ui::pill(
                                ui,
                                "Handshake verified",
                                ui::GREEN_DARK,
                                ui::GREEN,
                            ),
                            Some(false) => ui::pill(
                                ui,
                                "No recent handshake",
                                Color32::from_rgb(0x4a, 0x42, 0x22),
                                ui::YELLOW,
                            ),
                            None => {}
                        }
                        if proton.connected {
                            let elapsed = proton_elapsed
                                .as_ref()
                                .map(|e| format!(" • {e}"))
                                .unwrap_or_default();
                            ui::pill(
                                ui,
                                &format!("Remaining time: {}{}", proton.remaining, elapsed),
                                ui::GREEN_DARK,
                                ui::GREEN,
                            );
                        }
                        ui::pill(
                            ui,
                            &format!("{assigned_count} of 10 locations configured"),
                            ui::BLUE_PILL,
                            ui::ACCENT,
                        );
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui::secondary_button(ui, "Refresh").clicked() {
                        action = Some(VpnUiAction::Refresh);
                    }
                    if proton.connected {
                        if ui::danger_button(ui, "Disconnect Proton").clicked() {
                            action = Some(VpnUiAction::ProtonDisconnect);
                        }
                    } else if status.connected {
                        if let Some(name) = &status.connection {
                            if ui::danger_button(ui, "Disconnect").clicked() {
                                action = Some(VpnUiAction::Disconnect(name.clone()));
                            }
                        }
                    } else if let Some((_, name)) = &primary {
                        if ui::accent_button(ui, "Connect").clicked() {
                            action = Some(VpnUiAction::Connect(name.clone()));
                        }
                    } else if proton.installed && proton.signed_in {
                        if ui::accent_button(ui, "Connect Proton (Free)").clicked() {
                            action = Some(VpnUiAction::ProtonConnect(None));
                        }
                    }
                    if self.vpn.busy {
                        ui.spinner();
                    }
                });
            });
            if !nmcli {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "NetworkManager is required. On Debian/Ubuntu: sudo apt install network-manager",
                    )
                    .size(11.0)
                    .color(ui::YELLOW),
                );
            }
            if status.handshake_ok == Some(false) {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "NetworkManager reports the tunnel interface as up, but WireGuard has no handshake in the last 3 minutes. Check that the server endpoint, public key and firewall are correct.",
                    )
                    .size(11.0)
                    .color(ui::YELLOW),
                );
            }
            if let Some(error) = &self.vpn.error {
                ui.add_space(8.0);
                ui.label(RichText::new(error).size(11.0).color(ui::RED));
            }
        });

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Proton VPN (Free)", 16.0);
            ui.label(
                RichText::new(
                    "Use Proton VPN's free subscription directly from Linux Defender (official proton-vpn-cli). No paid VPN required.",
                )
                .size(11.5)
                .color(ui::MUTED),
            );
            ui.add_space(8.0);

            let p = self.vpn.proton.clone();
            let connected_for = self
                .vpn
                .proton_connected_since
                .map(|t| format_duration(t.elapsed().as_millis() as u64));
            ui.horizontal_wrapped(|ui| {
                if !p.installed {
                    ui::pill(ui, "CLI not installed", Color32::from_rgb(0x4a, 0x42, 0x22), ui::YELLOW);
                } else if p.connected {
                    ui::pill(ui, "Connected", ui::GREEN_DARK, ui::GREEN);
                } else {
                    ui::pill(ui, "Disconnected", ui::BLUE_PILL, ui::ACCENT);
                }
                ui::pill(ui, "Plan: Free", ui::BLUE_PILL, ui::ACCENT);
                let remaining = if p.connected { &p.remaining } else { "Unlimited (Free plan)" };
                ui::pill(ui, &format!("Remaining time: {remaining}"), ui::BLUE_PILL, ui::ACCENT);
                if let Some(country) = &p.country {
                    ui::pill(ui, &format!("Country: {country}"), ui::BLUE_PILL, ui::ACCENT);
                }
            });
            ui.add_space(6.0);

            if p.connected {
                let mut details = String::new();
                if let Some(server) = &p.server { details.push_str(&format!("Server: {server}")); }
                if let Some(ip) = &p.ip {
                    if !details.is_empty() { details.push_str("  •  "); }
                    details.push_str(&format!("IP: {ip}"));
                }
                if let Some(proto) = &p.protocol {
                    if !details.is_empty() { details.push_str("  •  "); }
                    details.push_str(&format!("Protocol: {proto}"));
                }
                if let Some(elapsed) = &connected_for {
                    if !details.is_empty() { details.push_str("  •  "); }
                    details.push_str(&format!("Session time: {elapsed}"));
                }
                if !details.is_empty() {
                    ui.label(RichText::new(details).size(11.5).color(ui::TEXT));
                }
            } else if p.installed && !p.signed_in {
                ui.label(
                    RichText::new(
                        "Not signed in. Sign in with your free Proton account, then come back.",
                    )
                    .size(11.5)
                    .color(ui::YELLOW),
                );
            } else if p.installed {
                ui.label(
                    RichText::new("Signed in. Connect to a Proton VPN Free server.")
                        .size(11.5)
                        .color(ui::MUTED),
                );
            } else {
                ui.label(
                    RichText::new(
                        "Install the official CLI: sudo apt install proton-vpn-cli (then sign in with: protonvpn signin).",
                    )
                    .size(11.5)
                    .color(ui::YELLOW),
                );
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if p.installed {
                    if p.connected {
                        if ui::danger_button(ui, "Disconnect Proton").clicked() {
                            action = Some(VpnUiAction::ProtonDisconnect);
                        }
                    } else {
                        if ui::accent_button(ui, "Connect (Free)").clicked() {
                            action = Some(VpnUiAction::ProtonConnect(None));
                        }
                        // Quick free-country picks (Proton Free commonly offers these)
                        for (code, label) in [("NL", "NL"), ("US", "US"), ("JP", "JP"), ("PL", "PL"), ("RO", "RO")] {
                            if ui::secondary_button(ui, label).clicked() {
                                action = Some(VpnUiAction::ProtonConnect(Some(code.to_string())));
                            }
                        }
                    }
                }
                if p.installed && !p.signed_in {
                    if ui::secondary_button(ui, "Sign in (terminal)").clicked() {
                        action = Some(VpnUiAction::ProtonSignIn);
                    }
                }
                if ui::secondary_button(ui, "Refresh Proton").clicked() {
                    action = Some(VpnUiAction::ProtonRefresh);
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Proton Free: no data cap, no time limit. Server/country availability depends on your Proton account and plan.",
                )
                .size(10.5)
                .color(ui::FAINT),
            );
        });

        ui.add_space(14.0);
        let mut import_code = self.vpn.import_code.clone();
        ui::card(ui, |ui| {
            ui::heading(ui, "Add your own server", 16.0);
            ui.label(
                RichText::new(
                    "Import a client profile generated by a server you control: WireGuard (.conf or .wg) or OpenVPN (.ovpn). Linux Defender never provides or sells VPN servers.",
                )
                .size(11.5)
                .color(ui::MUTED),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                Frame::none()
                    .fill(ui::INPUT)
                    .rounding(Rounding::same(4.0))
                    .stroke(Stroke::new(1.0_f32, ui::BORDER))
                    .inner_margin(Margin::symmetric(9.0, 4.0))
                    .show(ui, |ui| {
                        ui.add_sized(
                            [300.0, 20.0],
                            TextEdit::singleline(&mut self.vpn.import_path)
                                .hint_text("/home/you/wg-canada.conf")
                                .frame(false)
                                .text_color(ui::TEXT),
                        );
                    });
                if ui::secondary_button(ui, "Browse…").clicked() {
                    action = Some(VpnUiAction::Browse);
                }
                ui.add_space(4.0);
                egui::ComboBox::from_id_salt("vpn-import-location")
                    .selected_text(
                        import_code
                            .as_deref()
                            .and_then(vpn::location)
                            .map(|l| format!("{} — {}", l.country, l.city))
                            .unwrap_or_else(|| "Select location".to_string()),
                    )
                    .width(185.0)
                    .show_ui(ui, |ui| {
                        for loc in vpn::locations() {
                            let selected = import_code.as_deref() == Some(loc.code);
                            if ui
                                .selectable_label(
                                    selected,
                                    format!("{} — {}", loc.country, loc.city),
                                )
                                .clicked()
                            {
                                import_code = Some(loc.code.to_string());
                            }
                        }
                    });
                if ui::accent_button(ui, "Import profile").clicked() {
                    action = Some(VpnUiAction::Import);
                }
            });
            if !openvpn_ready {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "OpenVPN support requires the NetworkManager plugin: sudo apt install network-manager-openvpn, then reconnect. WireGuard works without extra packages.",
                    )
                    .size(10.5)
                    .color(ui::YELLOW),
                );
            }
        });
        self.vpn.import_code = import_code;

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Base locations", 16.0);
            ui.label(
                RichText::new(
                    "A location only works once your own server profile is assigned to it. Use “Connect” to bring the tunnel up and “Disconnect” to stop it.",
                )
                .size(11.5)
                .color(ui::MUTED),
            );
            ui.add_space(6.0);
            for (i, loc) in vpn::locations().iter().enumerate() {
                if i > 0 {
                    ui.add_space(4.0);
                    ui.separator();
                    ui.add_space(4.0);
                }
                let assigned = self.vpn.store.connection_for(loc.code).map(str::to_string);
                let conn = assigned
                    .as_ref()
                    .and_then(|name| connections.iter().find(|c| &c.name == name));
                let is_active = conn.map(|c| c.active).unwrap_or(false)
                    || (assigned.is_some()
                        && status.connection.as_deref() == assigned.as_deref());
                let mut chosen: Option<Option<String>> = None;
                ui.horizontal(|ui| {
                    ui::pill(ui, loc.code, ui::BLUE_PILL, ui::ACCENT);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(loc.country).font(ui::bold(14.0)).color(ui::TEXT),
                        );
                        let line = match &assigned {
                            Some(name) => format!("{} • {name}", loc.city),
                            None => format!("{} • no profile assigned", loc.city),
                        };
                        ui.label(RichText::new(line).size(11.0).color(ui::MUTED));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if is_active {
                            ui::pill(ui, "Connected", ui::GREEN_DARK, ui::GREEN);
                            if let Some(name) = &assigned {
                                if ui::danger_button(ui, "Disconnect").clicked() {
                                    action = Some(VpnUiAction::Disconnect(name.clone()));
                                }
                            }
                        } else if let Some(name) = &assigned {
                            ui::pill(ui, "Ready", ui::BLUE_PILL, ui::ACCENT);
                            if conn.is_none() {
                                ui::pill(ui, "Missing profile", ui::RED_DARK, ui::RED);
                            } else if ui::accent_button(ui, "Connect").clicked() {
                                action = Some(VpnUiAction::Connect(name.clone()));
                            }
                        } else {
                            ui::pill(
                                ui,
                                "Not configured",
                                Color32::from_rgb(0x32, 0x32, 0x32),
                                ui::FAINT,
                            );
                        }
                        egui::ComboBox::from_id_salt(("vpn-loc", loc.code))
                            .selected_text(
                                assigned.clone().unwrap_or_else(|| "No profile".to_string()),
                            )
                            .width(190.0)
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_label(assigned.is_none(), "No profile")
                                    .clicked()
                                {
                                    chosen = Some(None);
                                }
                                for c in &connections {
                                    let selected = assigned.as_deref() == Some(c.name.as_str());
                                    if ui.selectable_label(selected, &c.name).clicked() {
                                        chosen = Some(Some(c.name.clone()));
                                    }
                                }
                            });
                    });
                });
                if let Some(sel) = chosen {
                    action = Some(match sel {
                        Some(name) => VpnUiAction::Assign(loc.code.to_string(), name),
                        None => VpnUiAction::Unassign(loc.code.to_string()),
                    });
                }
            }
        });

        ui.add_space(14.0);
        let pending_delete = self.vpn.pending_delete.clone();
        let mut pending_change: Option<Option<String>> = None;
        ui::card(ui, |ui| {
            ui::heading(ui, "Imported profiles", 16.0);
            ui.label(
                RichText::new("Connections currently managed by NetworkManager.")
                    .size(11.5)
                    .color(ui::MUTED),
            );
            ui.add_space(6.0);
            if connections.is_empty() {
                ui.label(
                    RichText::new("No WireGuard or OpenVPN profile imported yet.")
                        .size(11.5)
                        .color(ui::FAINT),
                );
            } else {
                for (i, conn) in connections.iter().enumerate() {
                    if i > 0 {
                        ui.add_space(4.0);
                        ui.separator();
                        ui.add_space(4.0);
                    }
                    let assigned_to = self
                        .vpn
                        .store
                        .assignments
                        .iter()
                        .find(|(_, name)| *name == &conn.name)
                        .and_then(|(code, _)| vpn::location(code))
                        .map(|l| l.country.to_string());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(&conn.name)
                                    .font(ui::bold(13.0))
                                    .color(ui::TEXT),
                            );
                            let state = if conn.active {
                                "connected"
                            } else {
                                "not connected"
                            };
                            let where_ = assigned_to
                                .as_ref()
                                .map(|l| format!(" • assigned to {l}"))
                                .unwrap_or_else(|| " • not assigned".to_string());
                            ui.label(
                                RichText::new(format!(
                                    "{} • {}{}",
                                    conn.display_kind(),
                                    state,
                                    where_
                                ))
                                .size(10.5)
                                .color(ui::MUTED),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if pending_delete.as_deref() == Some(conn.name.as_str()) {
                                if ui::danger_button(ui, "Confirm delete").clicked() {
                                    action = Some(VpnUiAction::Delete(conn.name.clone()));
                                }
                                if ui::link_button(ui, "Cancel").clicked() {
                                    pending_change = Some(None);
                                }
                            } else {
                                if ui::link_button(ui, "Remove").clicked() {
                                    pending_change = Some(Some(conn.name.clone()));
                                }
                                if conn.active {
                                    if ui::secondary_button(ui, "Disconnect").clicked() {
                                        action =
                                            Some(VpnUiAction::Disconnect(conn.name.clone()));
                                    }
                                } else if ui::secondary_button(ui, "Connect").clicked() {
                                    action = Some(VpnUiAction::Connect(conn.name.clone()));
                                }
                            }
                        });
                    });
                }
            }
        });
        if let Some(change) = pending_change {
            self.vpn.pending_delete = change;
        }

        if !self.vpn.log.is_empty() {
            ui.add_space(14.0);
            ui::card(ui, |ui| {
                ui::heading(ui, "VPN log", 16.0);
                ui.add_space(4.0);
                for line in self.vpn.log.iter().take(12) {
                    ui.label(
                        RichText::new(line)
                            .size(10.5)
                            .monospace()
                            .color(ui::MUTED),
                    );
                }
            });
        }

        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Bring your own server", 16.0);
            ui.label(
                RichText::new(
                    "Linux Defender does not sell, rent or bundle VPN servers. You keep full control of the endpoints. A small VPS, a home router or a Raspberry Pi is enough for one location; add one server per location for full coverage.",
                )
                .size(11.5)
                .color(ui::MUTED),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "WireGuard server (example on your own machine):\n\
                     sudo apt install wireguard\n\
                     wg genkey | tee server.key | wg pubkey > server.pub\n\
                     Then create /etc/wireguard/wg0.conf with [Interface] Address = 10.8.0.1/24, ListenPort = 51820, PrivateKey = <server.key>, and one [Peer] per client.\n\
                     Client profile: [Interface] PrivateKey = <client.key>, Address = 10.8.0.2/32, DNS = 1.1.1.1; [Peer] PublicKey = <server.pub>, Endpoint = <server-ip>:51820, AllowedIPs = 0.0.0.0/0, PersistentKeepalive = 25.",
                )
                .size(10.5)
                .monospace()
                .color(ui::FAINT),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "OpenVPN: generate a .ovpn profile on your server with easy-rsa, then install network-manager-openvpn on this computer before importing it.",
                )
                .size(10.5)
                .color(ui::FAINT),
            );
        });

        if let Some(action) = action {
            match action {
                VpnUiAction::Connect(name) => {
                    let label = format!("Connecting to {name}…");
                    let target = name.clone();
                    self.vpn_op(label, move || {
                        vpn::connect(&target)
                            .map(|msg| first_line(&msg).to_string())
                            .map_err(|e| e.to_string())
                    });
                }
                VpnUiAction::Disconnect(name) => {
                    let label = format!("Disconnecting from {name}…");
                    let target = name.clone();
                    self.vpn_op(label, move || {
                        vpn::disconnect(&target).map_err(|e| e.to_string())
                    });
                }
                VpnUiAction::Assign(code, name) => {
                    let country = vpn::location(&code)
                        .map(|l| l.country.to_string())
                        .unwrap_or_else(|| code.clone());
                    self.vpn.store.assign(&code, &name);
                    match self.vpn.store.save() {
                        Ok(()) => self.toast(
                            format!("Assigned {name} to {country}."),
                            false,
                        ),
                        Err(e) => self.toast(format!("Cannot save VPN assignment: {e}"), true),
                    }
                }
                VpnUiAction::Unassign(code) => {
                    let country = vpn::location(&code)
                        .map(|l| l.country.to_string())
                        .unwrap_or_else(|| code.clone());
                    self.vpn.store.unassign(&code);
                    match self.vpn.store.save() {
                        Ok(()) => {
                            self.toast(format!("{country} has no profile assigned."), false)
                        }
                        Err(e) => self.toast(format!("Cannot save VPN assignment: {e}"), true),
                    }
                }
                VpnUiAction::Delete(name) => {
                    let label = format!("Deleting {name}…");
                    let target = name.clone();
                    self.vpn_op(label, move || {
                        vpn::delete(&target).map_err(|e| e.to_string())?;
                        let mut store = VpnStore::load();
                        let codes: Vec<String> = store
                            .assignments
                            .iter()
                            .filter(|(_, c)| *c == &target)
                            .map(|(code, _)| code.clone())
                            .collect();
                        for code in codes {
                            store.unassign(&code);
                        }
                        store.save().map_err(|e| e.to_string())?;
                        Ok(format!("Deleted {target}."))
                    });
                }
                VpnUiAction::Import => {
                    let path = self.vpn.import_path.trim().to_string();
                    if path.is_empty() {
                        self.toast("Choose a VPN profile file first.", true);
                    } else {
                        let code = self.vpn.import_code.clone();
                        let preferred = code
                            .as_deref()
                            .and_then(vpn::location)
                            .map(vpn::suggested_name);
                        let file_name = Path::new(&path)
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| path.clone());
                        let label = format!("Importing {file_name}…");
                        self.vpn_op(label, move || {
                            let name = vpn::import_config(Path::new(&path), preferred.as_deref())
                                .map_err(|e| e.to_string())?;
                            if let Some(code) = code {
                                let mut store = VpnStore::load();
                                store.assign(&code, &name);
                                store.save().map_err(|e| e.to_string())?;
                            }
                            Ok(format!("Imported {name}."))
                        });
                    }
                }
                VpnUiAction::Browse => {
                    if crate::engine::util::command_exists("zenity") {
                        let out = std::process::Command::new("zenity")
                            .args([
                                "--file-selection",
                                "--title=Select a VPN profile",
                                "--file-filter=VPN profiles | *.conf *.wg *.ovpn",
                                "--file-filter=All files | *",
                            ])
                            .output();
                        match out {
                            Ok(out) if out.status.success() => {
                                let path =
                                    String::from_utf8_lossy(&out.stdout).trim().to_string();
                                if !path.is_empty() {
                                    self.vpn.import_path = path;
                                }
                            }
                            Ok(_) => {}
                            Err(e) => self
                                .toast(format!("Cannot open the file chooser: {e}"), true),
                        }
                    } else {
                        self.toast(
                            "Install zenity (sudo apt install zenity) or type the profile path.",
                            true,
                        );
                    }
                }
                VpnUiAction::Refresh => {
                    self.refresh_vpn();
                    self.toast("VPN status refreshed.", false);
                }
                VpnUiAction::ProtonConnect(country) => {
                    let label = match &country {
                        Some(c) => format!("Connecting Proton VPN ({c})…"),
                        None => "Connecting Proton VPN (fastest free server)…".to_string(),
                    };
                    self.vpn_op(label, move || {
                        vpn::protonvpn_connect(country.as_deref())
                            .map(|msg| first_line(&msg).to_string())
                            .map_err(|e| e.to_string())
                    });
                }
                VpnUiAction::ProtonDisconnect => {
                    self.vpn_op("Disconnecting Proton VPN…".to_string(), || {
                        vpn::protonvpn_disconnect()
                            .map(|msg| first_line(&msg).to_string())
                            .map_err(|e| e.to_string())
                    });
                }
                VpnUiAction::ProtonRefresh => {
                    self.refresh_proton();
                    self.toast("Proton VPN status refreshed.", false);
                }
                VpnUiAction::ProtonSignIn => {
                    let cmd = "protonvpn signin";
                    let terms = [
                        "x-terminal-emulator",
                        "gnome-terminal",
                        "konsole",
                        "xfce4-terminal",
                        "xterm",
                    ];
                    let mut launched = false;
                    for term in terms {
                        if crate::engine::util::command_exists(term) {
                            let res = if term == "gnome-terminal" {
                                std::process::Command::new(term)
                                    .args(["--", "bash", "-lc", cmd])
                                    .spawn()
                            } else if term == "konsole" {
                                std::process::Command::new(term)
                                    .args(["-e", "bash", "-lc", cmd])
                                    .spawn()
                            } else {
                                std::process::Command::new(term)
                                    .args(["-e", "bash", "-lc", cmd])
                                    .spawn()
                            };
                            if res.is_ok() {
                                launched = true;
                                break;
                            }
                        }
                    }
                    if launched {
                        self.toast("Terminal opened for Proton VPN sign-in.", false);
                    } else {
                        self.toast("Run in a terminal: protonvpn signin", true);
                    }
                }
            }
        }
    }

    fn page_app_control(&mut self, ui: &mut egui::Ui) {
        self.page_header(
            ui,
            "App & browser control",
            "Application confinement, browser extensions and isolated execution.",
        );
        let active = self.system.apparmor.contains("active") || self.system.apparmor.contains("SELinux");
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let color = if active { ui::GREEN } else { ui::YELLOW };
                let (r, _) = ui.allocate_exact_size(Vec2::splat(52.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 24.0, color.gamma_multiply(0.12));
                ui::icon(ui.painter(), r.shrink(11.0), Icon::Lock, color);
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(&self.system.apparmor).font(ui::bold(20.0)).color(ui::TEXT));
                    ui.label(RichText::new(if self.system.apparmor_detail.is_empty() { "Application confinement and system policies." } else { self.system.apparmor_detail.as_str() }).size(12.0).color(ui::MUTED));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui::pill(ui, if active { "Confinement active" } else { "Not configured" }, if active { ui::GREEN_DARK } else { Color32::from_rgb(0x4a, 0x42, 0x22) }, if active { ui::GREEN } else { ui::YELLOW });
                });
            });
        });
        ui.add_space(14.0);
        let mut browser_paths = Vec::new();
        let home = std::env::var("HOME").unwrap_or_default();
        for p in [
            format!("{home}/.config/google-chrome/Default/Extensions"),
            format!("{home}/.config/chromium/Default/Extensions"),
            format!("{home}/.mozilla/firefox"),
            format!("{home}/.config/microsoft-edge/Default/Extensions"),
            format!("{home}/.config/BraveSoftware/Brave-Browser/Default/Extensions"),
        ] {
            if Path::new(&p).exists() {
                let count = std::fs::read_dir(&p).map(|d| d.count()).unwrap_or(0);
                browser_paths.push((p, count));
            }
        }
        ui::card(ui, |ui| {
            ui::heading(ui, "Browser extensions", 16.0);
            ui.add_space(4.0);
            if browser_paths.is_empty() {
                ui.label(RichText::new("No browser extensions detected in standard locations.").size(11.5).color(ui::MUTED));
            } else {
                for (path, count) in &browser_paths {
                    ui.horizontal(|ui| {
                        ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(18.0)), Icon::Globe, ui::ACCENT);
                        ui.add_space(26.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(shorten_home(path)).size(12.0).color(ui::TEXT));
                            ui.label(RichText::new(format!("{count} top-level item(s)")).size(10.5).color(ui::MUTED));
                        });
                    });
                }
            }
            ui.add_space(8.0);
            ui.label(RichText::new("Extensions are analyzed during a full scan or when you drag and drop the matching folder.").size(10.5).color(ui::FAINT));
        });
        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
                ui::icon(ui.painter(), r, Icon::Flask, ui::ACCENT);
                ui.add_space(32.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("The sandbox as execution control").font(ui::bold(14.0)).color(ui::TEXT));
                    ui.label(RichText::new("Each suspicious file can be detonated in bubblewrap: network cut, /home hidden, read-only, CPU/RAM limits, artifacts deleted. No unknown executable is run directly on the host.").size(11.5).color(ui::MUTED));
                });
            });
            ui.add_space(6.0);
            if ui::link_button(ui, "Open Scan & sandbox").clicked() {
                self.page = Page::Analyze;
            }
        });
    }

    fn page_device(&mut self, ui: &mut egui::Ui) {
        self.page_header(
            ui,
            "Device security",
            "Boot, encryption, TPM and kernel: the foundations of protection.",
        );
        let cards = [
            (Icon::Lock, "Secure Boot", self.system.secure_boot.clone(), if self.system.secure_boot == "Enabled" { ui::GREEN } else { ui::YELLOW }),
            (Icon::Key, "Disk encryption", self.system.luks.clone(), if self.system.luks.contains("LUKS") { ui::GREEN } else { ui::YELLOW }),
            (Icon::Cpu, "TPM / hardware", self.system.tpm.clone(), if self.system.tpm.contains("present") { ui::GREEN } else { ui::YELLOW }),
            (Icon::Monitor, "Linux kernel", self.system.kernel.clone(), ui::GREEN),
        ];
        let two = ui.available_width() > 700.0;
        if two {
            ui.columns(2, |cols| {
                for (i, (icon_kind, title, value, color)) in cards.iter().enumerate() {
                    ui::card(&mut cols[i % 2], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.set_min_height(46.0);
                        ui.horizontal(|ui| {
                            ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(26.0)), *icon_kind, *color);
                            ui.add_space(30.0);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(*title).size(12.0).color(ui::MUTED));
                                ui.label(RichText::new(value).font(ui::bold(15.0)).color(ui::TEXT));
                            });
                        });
                    });
                }
            });
        } else {
            for (icon_kind, title, value, color) in &cards {
                ui::card(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.set_min_height(46.0);
                    ui.horizontal(|ui| {
                        ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(26.0)), *icon_kind, *color);
                        ui.add_space(30.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(*title).size(12.0).color(ui::MUTED));
                            ui.label(RichText::new(value).font(ui::bold(15.0)).color(ui::TEXT));
                        });
                    });
                });
            }
        }
        ui.add_space(16.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Protection status", 17.0);
            ui.add_space(6.0);
            for (label, value, good) in [
                ("Device name", self.system.hostname.clone(), true),
                (
                    "Signature engine",
                    format!(
                        "{} signatures",
                        self.db_status().hash_signatures
                            + self.db_status().pattern_signatures
                            + self.db_status().logical_signatures
                    ),
                    !self.db_loading(),
                ),
                ("Last scan", self.last_report.as_ref().map(|r| format!("{} ({} threats)", r.started, r.stats.threats)).unwrap_or_else(|| "Never".into()), self.last_report.is_some()),
                ("Quarantine", format!("{} item(s)", self.quarantine.as_ref().map(|q| q.entries().len()).unwrap_or(0)), true),
            ] {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                    ui.painter().circle_filled(r.center(), 3.0, if good { ui::GREEN } else { ui::YELLOW });
                    ui.add_space(9.0);
                    ui.label(RichText::new(label).size(12.0).color(ui::MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(value).size(12.0).color(ui::TEXT));
                    });
                });
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui::accent_button(ui, "Full scan").clicked() {
                    self.confirm_full = true;
                }
                if ui::secondary_button(ui, "Refresh information").clicked() {
                    self.system_loaded = false;
                    self.ensure_system_info();
                }
            });
        });
    }

    fn page_settings(&mut self, ui: &mut egui::Ui) {
        self.page_header(ui, "Settings", "Control the engine, sandbox and scanned locations.");
        let mut save = false;
        let mut reset = false;
        ui::card(ui, |ui| {
            ui::heading(ui, "Scan", 17.0);
            ui.add_space(8.0);
            setting_row(ui, "AI triage", "ThreatNet-Lite chooses analysis depth. Disable to analyze everything in depth.", &mut self.settings.ai_triage);
            setting_row(ui, "Binary signatures", "ClamAV .ndb / .ldb patterns in addition to hashes.", &mut self.settings.scan_patterns);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Maximum file size").size(12.5).color(ui::MUTED));
                ui.add(egui::Slider::new(&mut self.settings.max_file_size_mb, 8..=4096).suffix(" MB"));
            });
            ui.label(RichText::new("Larger files are skipped (disk images and huge archives remain out of scope).").size(10.5).color(ui::FAINT));
            ui.add_space(8.0);
            ui.label(RichText::new("Quick scan locations (one per line)").size(12.5).color(ui::MUTED));
            let mut roots = self.quick_roots_text.clone();
            if ui.add(TextEdit::multiline(&mut roots).desired_rows(5).desired_width(f32::INFINITY).text_color(ui::TEXT).font(egui::TextStyle::Monospace)).changed() {
                self.quick_roots_text = roots;
            }
        });
        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Sandbox", 17.0);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Maximum time").size(12.5).color(ui::MUTED));
                ui.add(egui::Slider::new(&mut self.settings.sandbox_timeout_secs, 3..=120).suffix(" s"));
                ui.add_space(16.0);
                ui.label(RichText::new("Maximum memory").size(12.5).color(ui::MUTED));
                ui.add(egui::Slider::new(&mut self.settings.sandbox_memory_mb, 256..=4096).suffix(" MB"));
            });
            setting_row(ui, "Automatic detonation of suspects", "Automatically runs suspicious executables (medium risk or higher) in the disposable sandbox.", &mut self.settings.auto_sandbox);
            setting_row(ui, "Allow network in the sandbox", "Disabled by default. Enable only to observe network behavior, keeping in mind that isolation remains local.", &mut self.settings.sandbox_network);
            ui.label(RichText::new("The sandbox requires bubblewrap. No access to /home, the keyring or host sockets is exposed.").size(10.5).color(ui::FAINT));
        });
        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Web protection", 17.0);
            ui.add_space(8.0);
            setting_row(
                ui,
                "Scan downloaded files",
                "Analyses new files in the download folders as soon as they are complete.",
                &mut self.settings.web_protection,
            );
            setting_row(
                ui,
                "Warn about malicious websites",
                "Compares visited domains from the local browser history with the malicious-site blocklist.",
                &mut self.settings.site_protection,
            );
            ui.label(
                RichText::new(format!(
                    "Blocklist: {} domains — {}",
                    self.web.blocklist_count,
                    self.web.blocklist_updated
                ))
                .size(10.5)
                .color(ui::FAINT),
            );
            if ui::link_button(ui, "Open web protection").clicked() {
                self.page = Page::Web;
            }
        });
        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Quarantine", 17.0);
            ui.add_space(8.0);
            setting_row(ui, "Automatic quarantine", "Quarantines high and critical threats in encrypted quarantine at the end of the scan.", &mut self.settings.auto_quarantine);
            ui.label(RichText::new(format!("Encrypted folder: {}", crate::engine::settings::data_dir().join("quarantine").display())).size(10.5).color(ui::FAINT));
        });
        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Exclusions", 17.0);
            ui.add_space(6.0);
            ui.label(RichText::new("Ignored path prefixes (one per line). Virtual folders and caches are already excluded by default.").size(11.5).color(ui::MUTED));
            let mut exclusions = self.exclusions_text.clone();
            if ui.add(TextEdit::multiline(&mut exclusions).desired_rows(5).desired_width(f32::INFINITY).text_color(ui::TEXT).font(egui::TextStyle::Monospace)).changed() {
                self.exclusions_text = exclusions;
            }
        });
        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "Signature feeds", 17.0);
            ui.add_space(6.0);
            ui.label(RichText::new("CSV/TXT/JSON/HDB URLs downloaded with curl during updates (one per line). Example: MalwareBazaar export.").size(11.5).color(ui::MUTED));
            let mut urls = self.db_urls_text.clone();
            if ui.add(TextEdit::multiline(&mut urls).desired_rows(4).desired_width(f32::INFINITY).text_color(ui::TEXT).font(egui::TextStyle::Monospace)).changed() {
                self.db_urls_text = urls;
            }
        });
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            if ui::accent_button(ui, "Save").clicked() {
                save = true;
            }
            if ui::secondary_button(ui, "Reset").clicked() {
                reset = true;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("Config : {}", Settings::path().display())).size(10.0).color(ui::FAINT));
            });
        });
        if save {
            self.persist_settings();
        }
        if reset {
            self.settings = Settings::default();
            self.exclusions_text = self.settings.exclusions.join("\n");
            self.quick_roots_text = self.settings.quick_roots.join("\n");
            self.db_urls_text = self.settings.db_urls.join("\n");
            self.download_dirs_text = self.settings.download_dirs.join("\n");
            self.persist_settings();
            self.toast("Settings reset.", false);
        }
        ui.add_space(14.0);
        ui::card(ui, |ui| {
            ui::heading(ui, "About", 16.0);
            ui.add_space(4.0);
            ui.label(RichText::new("Linux Defender 1.0 • Rust • Windows Security-inspired interface").size(12.0).color(ui::MUTED));
            ui.label(RichText::new("On-demand scanning, importable signatures, local AI and bubblewrap sandbox. Open engine: everything lives in ~/.local/share/linux-defender.").size(11.0).color(ui::FAINT));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui::link_button(ui, "Open data folder").clicked() {
                    open_in_file_manager(&data_dir());
                }
                if ui::link_button(ui, "Open configuration").clicked() {
                    open_in_file_manager(&crate::engine::settings::config_dir());
                }
            });
        });
    }

    fn toast_ui(&mut self, ctx: &egui::Context) {
        let Some(toast) = &self.toast else { return };
        let elapsed = toast.at.elapsed().as_secs_f32();
        let alpha = if elapsed > 4.2 { ((5.0 - elapsed) / 0.8).clamp(0.0, 1.0) } else { 1.0 };
        egui::Area::new("toast".into())
            .anchor(Align2::CENTER_BOTTOM, [0.0, -26.0])
            .show(ctx, |ui| {
                Frame::none()
                    .fill(Color32::from_rgba_unmultiplied(0x2f, 0x2f, 0x2f, (255.0 * alpha) as u8))
                    .rounding(Rounding::same(8.0))
                    .stroke(Stroke::new(1.0_f32, if toast.danger { ui::RED.gamma_multiply(alpha) } else { ui::BORDER.gamma_multiply(alpha) }))
                    .shadow(egui::epaint::Shadow {
                        offset: Vec2::new(0.0, 4.0),
                        blur: 18.0,
                        spread: 0.0,
                        color: Color32::from_black_alpha((90.0 * alpha) as u8),
                    })
                    .inner_margin(Margin::symmetric(18.0, 11.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                            ui::icon(ui.painter(), r, if toast.danger { Icon::Warning } else { Icon::Check }, if toast.danger { ui::RED } else { ui::GREEN });
                            ui.add_space(26.0);
                            ui.label(RichText::new(&toast.text).size(12.5).color(ui::TEXT));
                        });
                    });
            });
    }

    fn full_scan_dialog(&mut self, ctx: &egui::Context) {
        let mut launch = false;
        let mut cancel = false;
        egui::Window::new("Full scan")
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .collapsible(false)
            .resizable(false)
            .title_bar(true)
            .show(ctx, |ui| {
                ui.set_max_width(430.0);
                ui.add_space(6.0);
                ui.label(RichText::new("Scan the entire file system?").font(ui::bold(16.0)).color(ui::TEXT));
                ui.add_space(4.0);
                ui.label(RichText::new("The full scan reads every accessible file (excluding virtual folders and excluded caches). On a large disk this can take several minutes and use the CPU. The cache makes subsequent scans much faster.").size(12.0).color(ui::MUTED));
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui::accent_button(ui, "Start scan").clicked() {
                        launch = true;
                    }
                    if ui::secondary_button(ui, "Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if launch {
            self.start_full();
        }
        if cancel {
            self.confirm_full = false;
        }
    }
}

fn home_tile(ui: &mut egui::Ui, card: &(Icon, &str, &str, Color32, String, Page)) -> (bool, ()) {
    let (icon_kind, title, status, color, detail, _page) = card;
    let (resp, _) = ui::clickable_card(ui, title, |ui| {
        ui.set_min_height(116.0);
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(38.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 18.0, color.gamma_multiply(0.14));
            ui::icon(ui.painter(), r.shrink(8.0), *icon_kind, *color);
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(*title).font(ui::bold(14.0)).color(ui::TEXT));
                ui.label(RichText::new(*status).size(11.5).color(*color));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui::icon(ui.painter(), egui::Rect::from_min_size(ui.cursor().min, Vec2::splat(14.0)), Icon::Chevron, ui::FAINT);
            });
        });
        ui.add_space(6.0);
        ui.label(RichText::new(truncate_text(detail, 110)).size(11.0).color(ui::MUTED));
    });
    (resp.clicked(), ())
}

fn truncate_text(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

fn setting_row(ui: &mut egui::Ui, title: &str, description: &str, value: &mut bool) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(title).size(13.0).color(ui::TEXT));
            ui.label(RichText::new(description).size(10.5).color(ui::MUTED));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui::toggle(ui, value).changed() {
                changed = true;
            }
        });
    });
    ui.add_space(4.0);
    changed
}

fn detail_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.label(RichText::new(label).size(11.5).color(ui::MUTED));
    ui.add(egui::Label::new(RichText::new(value).size(11.5).monospace().color(ui::TEXT)).selectable(true).wrap());
    ui.end_row();
}

fn db_stat(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.allocate_ui_with_layout(
        Vec2::new(200.0, 42.0),
        Layout::top_down(Align::Min),
        |ui| {
            ui.label(RichText::new(value).font(ui::bold(18.0)).color(ui::TEXT));
            ui.label(RichText::new(label).size(10.5).color(ui::MUTED));
        },
    );
}

fn shorten_home(path: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    if !home.is_empty() && path.starts_with(&home) {
        format!("~{}", &path[home.len()..])
    } else {
        path.to_string()
    }
}

fn dashed_rect(painter: &egui::Painter, rect: egui::Rect, color: Color32) {
    let stroke = Stroke::new(1.2_f32, color);
    let dash = 7.0;
    let gap = 6.0;
    let mut x = rect.left();
    while x < rect.right() {
        let end = (x + dash).min(rect.right());
        painter.line_segment([egui::Pos2::new(x, rect.top()), egui::Pos2::new(end, rect.top())], stroke);
        painter.line_segment([egui::Pos2::new(x, rect.bottom()), egui::Pos2::new(end, rect.bottom())], stroke);
        x += dash + gap;
    }
    let mut y = rect.top();
    while y < rect.bottom() {
        let end = (y + dash).min(rect.bottom());
        painter.line_segment([egui::Pos2::new(rect.left(), y), egui::Pos2::new(rect.left(), end)], stroke);
        painter.line_segment([egui::Pos2::new(rect.right(), y), egui::Pos2::new(rect.right(), end)], stroke);
        y += dash + gap;
    }
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1440.0, 900.0])
            .with_maximized(true)
            .with_min_inner_size([1000.0, 680.0])
            .with_title("Linux Defender")
            .with_icon(Arc::new(ui::icon_data())),
        ..Default::default()
    };
    options.renderer = eframe::Renderer::Glow;
    eframe::run_native(
        "Linux Defender",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )?;
    Ok(())
}
