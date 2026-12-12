//! Lightweight web protection:
//!
//! * watches download folders and analyses new files as they appear;
//! * watches the local browser history databases and raises a notification
//!   when a visited domain is present in a malicious-domain blocklist.
//!
//! Everything runs locally. Browser history is only parsed to extract visited
//! hostnames, which are compared with the blocklist; nothing is uploaded.

use crate::engine::settings::{data_dir, Settings};
use crate::engine::types::FileAnalysis;
use crate::engine::Engine;
use crossbeam_channel::Sender;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

pub const DEFAULT_BLOCKLIST_URL: &str =
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt";

/// Small built-in list so the feature can be demonstrated without network.
/// `.test` is a reserved TLD (RFC 2606); it is never a real website.
pub const DEMO_DOMAINS: &[&str] = &[
    "malware.test",
    "phishing.test",
    "dangerous-download.test",
    "secure.eicar.org",
];

static UPDATING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug)]
pub struct SiteAlert {
    pub domain: String,
    pub url: String,
    pub at: String,
}

pub enum WebEvent {
    Download(Box<FileAnalysis>),
    Site(SiteAlert),
    Blocklist {
        count: usize,
        updated: String,
        error: Option<String>,
    },
    Log(String),
}

pub fn blocklist_path() -> PathBuf {
    data_dir().join("web").join("blocklist.txt")
}

fn blocklist_meta_path() -> PathBuf {
    data_dir().join("web").join("blocklist.updated")
}

fn now_string() -> String {
    chrono::Local::now().format("%d/%m/%Y %H:%M").to_string()
}

fn normalize_domain(raw: &str) -> Option<String> {
    let mut d = raw.trim().trim_matches('.').to_ascii_lowercase();
    if d.starts_with("http://") || d.starts_with("https://") {
        d = d.split("://").nth(1).unwrap_or(&d).to_string();
    }
    d = d
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(&d)
        .split('@')
        .last()
        .unwrap_or(&d)
        .to_string();
    if let Some((host, _)) = d.rsplit_once(':') {
        if host.contains('.') || host.contains(':') {
            d = host.to_string();
        }
    }
    d = d.trim_matches(|c: char| c == '[' || c == ']').to_string();
    if d.len() < 4
        || d.len() > 253
        || !d.contains('.')
        || d.starts_with('.')
        || d.ends_with('.')
        || d.chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
    {
        return None;
    }
    Some(d)
}

/// Parse hosts files (`0.0.0.0 domain`), plain domain lists and simple
/// Adblock-style `||domain^` rules.
fn parse_blocklist(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let line = line.split('#').next().unwrap_or(line).trim();
        let mut tokens = line.split_whitespace();
        let first = tokens.next().unwrap_or("");
        let candidate = if first.starts_with("||") {
            first.trim_start_matches("||").trim_end_matches('^')
        } else if first
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == ':')
            && tokens.clone().next().is_some()
        {
            tokens.next().unwrap_or("")
        } else if first.contains('.') {
            first
        } else {
            ""
        };
        if let Some(d) = normalize_domain(candidate) {
            out.insert(d);
        }
    }
    out
}

fn load_blocklist() -> (HashSet<String>, u64) {
    let path = blocklist_path();
    let mtime = fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let text = fs::read_to_string(&path).unwrap_or_default();
    let mut set = parse_blocklist(&text);
    if set.is_empty() {
        for d in DEMO_DOMAINS {
            set.insert((*d).to_string());
        }
    }
    (set, mtime)
}

pub fn ensure_blocklist(tx: &Sender<WebEvent>) {
    let dir = data_dir().join("web");
    let _ = fs::create_dir_all(&dir);
    let path = blocklist_path();
    if !path.exists() {
        let body = DEMO_DOMAINS
            .iter()
            .map(|d| format!("0.0.0.0 {d}\n"))
            .collect::<String>();
        let _ = fs::write(&path, body);
        let _ = fs::write(blocklist_meta_path(), now_string());
    }
    let (set, _) = load_blocklist();
    let updated = fs::read_to_string(blocklist_meta_path()).unwrap_or_default();
    let _ = tx.send(WebEvent::Blocklist {
        count: set.len(),
        updated,
        error: None,
    });
}

fn download_blocklist(url: &str) -> Result<String, String> {
    if url.trim().is_empty() {
        return Err("no blocklist URL configured".into());
    }
    let tmp = blocklist_path().with_extension("txt.part");
    let _ = fs::remove_file(&tmp);
    let mut command = if crate::engine::util::command_exists("curl") {
        let mut c = std::process::Command::new("curl");
        c.args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--max-time",
            "90",
            "--user-agent",
            "LinuxDefender/1.0",
            "-o",
        ])
        .arg(&tmp)
        .arg(url);
        c
    } else if crate::engine::util::command_exists("wget") {
        let mut c = std::process::Command::new("wget");
        c.args(["-q", "-T", "90", "-O"]).arg(&tmp).arg(url);
        c
    } else {
        return Err("curl or wget is required to download the blocklist".into());
    };
    let output = command
        .output()
        .map_err(|e| format!("cannot start download: {e}"))?;
    if !output.status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    let text = fs::read_to_string(&tmp).map_err(|e| format!("cannot read blocklist: {e}"))?;
    let parsed = parse_blocklist(&text);
    if parsed.len() < 10 {
        let _ = fs::remove_file(&tmp);
        return Err("downloaded blocklist looks empty or invalid".into());
    }
    fs::rename(&tmp, blocklist_path()).map_err(|e| format!("cannot save blocklist: {e}"))?;
    let _ = fs::write(blocklist_meta_path(), now_string());
    Ok(format!("{} domains", parsed.len()))
}

pub fn update_blocklist_now(url: &str) -> Result<usize, String> {
    download_blocklist(url)?;
    let (set, _) = load_blocklist();
    Ok(set.len())
}

pub fn update_blocklist_async(url: String, tx: Sender<WebEvent>) {
    if UPDATING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let result = download_blocklist(&url);
        match result {
            Ok(summary) => {
                let (set, _) = load_blocklist();
                let _ = tx.send(WebEvent::Blocklist {
                    count: set.len(),
                    updated: now_string(),
                    error: None,
                });
                let _ = tx.send(WebEvent::Log(format!("Blocklist updated: {summary}")));
            }
            Err(e) => {
                let (set, _) = load_blocklist();
                let _ = tx.send(WebEvent::Blocklist {
                    count: set.len(),
                    updated: fs::read_to_string(blocklist_meta_path()).unwrap_or_default(),
                    error: Some(e),
                });
            }
        }
        UPDATING.store(false, Ordering::SeqCst);
    });
}

fn domain_matches(blocklist: &HashSet<String>, host: &str) -> bool {
    let mut candidate = host.to_string();
    loop {
        if blocklist.contains(&candidate) {
            return true;
        }
        match candidate.split_once('.') {
            Some((_, rest)) if rest.contains('.') => candidate = rest.to_string(),
            _ => return false,
        }
    }
}

fn url_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"(?i)https?://(?:[^/@\s"'<>]+@)?(\[[0-9a-fA-F:]+\]|[A-Za-z0-9._%\-]+)"#)
            .unwrap()
    })
}

fn extract_hosts(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for cap in url_re().captures_iter(&text) {
        if let Some(host) = cap.get(1) {
            if let Some(domain) = normalize_domain(host.as_str()) {
                if seen.insert(domain.clone()) {
                    out.push(domain);
                    if out.len() > 20_000 {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn firefox_dir() -> Option<PathBuf> {
    let p = dirs::home_dir()?.join(".mozilla/firefox");
    p.is_dir().then_some(p)
}

fn browser_bases() -> Vec<PathBuf> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    [
        config.join("google-chrome"),
        config.join("chromium"),
        config.join("BraveSoftware/Brave-Browser"),
        config.join("microsoft-edge"),
        config.join("vivaldi"),
    ]
    .into_iter()
    .filter(|p| p.is_dir())
    .collect()
}

fn find_history_files() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(custom) = std::env::var("LDEF_HISTORY") {
        for part in custom.split(':').filter(|p| !p.is_empty()) {
            let p = PathBuf::from(part);
            if p.is_file() {
                out.push(p);
            }
        }
        return out;
    }
    if let Some(ff) = firefox_dir() {
        if let Ok(entries) = fs::read_dir(ff) {
            for e in entries.flatten() {
                let db = e.path().join("places.sqlite");
                if db.is_file() {
                    out.push(db);
                }
            }
        }
    }
    for base in browser_bases() {
        if let Ok(entries) = fs::read_dir(&base) {
            for e in entries.flatten() {
                if !e.path().is_dir() {
                    continue;
                }
                for name in ["History", "History-wal"] {
                    let db = e.path().join(name);
                    if db.is_file() {
                        out.push(db);
                    }
                }
            }
        }
    }
    out
}

fn is_partial_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".part")
        || lower.ends_with(".crdownload")
        || lower.ends_with(".tmp")
        || lower.ends_with(".download")
        || lower.ends_with(".partial")
        || lower.starts_with(".~")
}

fn expand_path(raw: &str) -> Option<PathBuf> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return dirs::home_dir().map(|h| h.join(rest));
    }
    let p = PathBuf::from(raw);
    p.is_dir().then_some(p)
}

struct Watcher {
    known_downloads: HashMap<PathBuf, (u64, u64)>,
    pending_downloads: HashMap<PathBuf, (u64, Instant)>,
    history_meta: HashMap<PathBuf, (u64, u64)>,
    blocklist: HashSet<String>,
    blocklist_mtime: u64,
    alerted: HashMap<String, Instant>,
    initialized: bool,
    download_roots: Vec<PathBuf>,
    history_initialized: bool,
    last_blocklist_check: Instant,
    downloads_seen: usize,
}

impl Watcher {
    fn new() -> Self {
        let (blocklist, mtime) = load_blocklist();
        Self {
            known_downloads: HashMap::new(),
            pending_downloads: HashMap::new(),
            history_meta: HashMap::new(),
            blocklist,
            blocklist_mtime: mtime,
            alerted: HashMap::new(),
            initialized: false,
            download_roots: Vec::new(),
            history_initialized: false,
            last_blocklist_check: Instant::now(),
            downloads_seen: 0,
        }
    }

    fn reload_blocklist_if_changed(&mut self, tx: &Sender<WebEvent>) {
        let (set, mtime) = load_blocklist();
        if mtime != self.blocklist_mtime {
            self.blocklist_mtime = mtime;
            self.blocklist = set;
            let _ = tx.send(WebEvent::Blocklist {
                count: self.blocklist.len(),
                updated: fs::read_to_string(blocklist_meta_path()).unwrap_or_default(),
                error: None,
            });
        }
    }

    fn scan_download(&mut self, path: &Path, engine: &Engine, tx: &Sender<WebEvent>) {
        let Ok(meta) = fs::metadata(path) else { return };
        if !meta.is_file() || meta.len() == 0 {
            return;
        }
        let settings = engine.settings_snapshot();
        if meta.len() > settings.max_file_size() {
            return;
        }
        if engine.db_status.read().loading {
            return;
        }
        let db = engine.db.read();
        match crate::engine::heuristics::analyze_file(path, &meta, &settings, &db, true) {
            Ok(analysis) => {
                self.downloads_seen += 1;
                let _ = tx.send(WebEvent::Download(Box::new(analysis)));
            }
            Err(e) => {
                let _ = tx.send(WebEvent::Log(format!(
                    "Download scan failed for {}: {e}",
                    path.display()
                )));
            }
        }
    }

    fn poll_downloads(&mut self, engine: &Engine, tx: &Sender<WebEvent>, settings: &Settings) {
        if !settings.web_protection {
            return;
        }
        let mut current = HashMap::new();
        let roots: Vec<PathBuf> = settings
            .download_dirs
            .iter()
            .filter_map(|p| expand_path(p))
            .collect();
        for root in &roots {
            for entry in walkdir::WalkDir::new(root)
                .max_depth(3)
                .follow_links(false)
                .into_iter()
                .filter_map(Result::ok)
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path().to_path_buf();
                let name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                if is_partial_name(&name) {
                    continue;
                }
                let Ok(md) = entry.metadata() else { continue };
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                current.insert(path.clone(), (mtime, md.len()));
            }
        }
        if !self.initialized || roots != self.download_roots {
            // First run, or the watched folders changed: treat everything
            // already on disk as known so only genuinely new downloads are
            // analysed.
            self.known_downloads.extend(current.clone());
            self.download_roots = roots;
            self.initialized = true;
            return;
        }
        let mut to_scan = Vec::new();
        for (path, (mtime, size)) in &current {
            let changed = self
                .known_downloads
                .get(path)
                .map_or(true, |(m, s)| *m != *mtime || *s != *size);
            if !changed {
                continue;
            }
            if *size > 0 {
                match self.pending_downloads.get(path) {
                    Some((pending_size, at)) if *pending_size == *size && at.elapsed() >= Duration::from_millis(900) => {
                        to_scan.push(path.clone());
                    }
                    Some((pending_size, _)) if *pending_size == *size => {}
                    _ => {
                        self.pending_downloads
                            .insert(path.clone(), (*size, Instant::now()));
                    }
                }
            }
        }
        for path in to_scan {
            if let Some((_, size)) = current.get(&path) {
                self.known_downloads.insert(path.clone(), (0, *size));
            }
            self.pending_downloads.remove(&path);
            self.scan_download(&path, engine, tx);
            if let Some(v) = current.get(&path) {
                self.known_downloads.insert(path, *v);
            }
        }
        // Forget deleted paths so a re-created file is scanned again.
        self.known_downloads.retain(|p, _| current.contains_key(p));
        self.pending_downloads.retain(|p, _| current.contains_key(p));
    }

    fn poll_history(&mut self, tx: &Sender<WebEvent>, settings: &Settings) {
        if !settings.site_protection {
            return;
        }
        let files = find_history_files();
        let first = !self.history_initialized && !files.is_empty();
        let mut changed = Vec::new();
        for path in &files {
            let Ok(md) = fs::metadata(path) else { continue };
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let sig = (mtime, md.len());
            if self.history_meta.get(path) != Some(&sig) {
                changed.push(path.clone());
                self.history_meta.insert(path.clone(), sig);
            }
        }
        for path in changed {
            let Ok(data) = fs::read(&path) else { continue };
            let data = if data.len() > 64 * 1024 * 1024 {
                &data[..64 * 1024 * 1024]
            } else {
                &data
            };
            let hosts = extract_hosts(data);
            if first {
                continue;
            }
            for host in hosts {
                if !domain_matches(&self.blocklist, &host) {
                    continue;
                }
                if let Some(t) = self.alerted.get(&host) {
                    if t.elapsed() < Duration::from_secs(30 * 60) {
                        continue;
                    }
                }
                self.alerted.insert(host.clone(), Instant::now());
                let _ = tx.send(WebEvent::Site(SiteAlert {
                    domain: host,
                    url: format!("browser history: {}", path.display()),
                    at: now_string(),
                }));
            }
        }
        if !files.is_empty() {
            self.history_initialized = true;
        }
        if self.alerted.len() > 512 {
            self.alerted.retain(|_, at| at.elapsed() < Duration::from_secs(3600));
        }
    }
}

pub fn spawn(engine: Arc<Engine>, tx: Sender<WebEvent>) -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    std::thread::Builder::new()
        .name("web-protection".into())
        .spawn(move || {
            ensure_blocklist(&tx);
            let mut watcher = Watcher::new();
            // Let the initial history snapshot settle before doing work.
            std::thread::sleep(Duration::from_millis(600));
            while !stop_thread.load(Ordering::Relaxed) {
                let settings = engine.settings_snapshot();
                watcher.poll_history(&tx, &settings);
                watcher.poll_downloads(&engine, &tx, &settings);
                watcher.reload_blocklist_if_changed(&tx);
                if settings.site_protection
                    && watcher.last_blocklist_check.elapsed() > Duration::from_secs(6 * 3600)
                {
                    watcher.last_blocklist_check = Instant::now();
                    let age_ok = fs::metadata(blocklist_path())
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .map(|age| age < Duration::from_secs(24 * 3600))
                        .unwrap_or(false);
                    if !age_ok {
                        update_blocklist_async(
                            if settings.blocklist_url.trim().is_empty() {
                                DEFAULT_BLOCKLIST_URL.to_string()
                            } else {
                                settings.blocklist_url.clone()
                            },
                            tx.clone(),
                        );
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        })
        .ok();
    stop
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_formats() {
        let set = parse_blocklist(
            "0.0.0.0 bad.example\n127.0.0.1 tracker.test # comment\n||ads.example^\nplain.example\n# skip\n",
        );
        assert!(set.contains("bad.example"));
        assert!(set.contains("tracker.test"));
        assert!(set.contains("ads.example"));
        assert!(set.contains("plain.example"));
    }

    #[test]
    fn parent_domain_matching() {
        let mut set = HashSet::new();
        set.insert("example.com".to_string());
        assert!(domain_matches(&set, "sub.example.com"));
        assert!(domain_matches(&set, "example.com"));
        assert!(!domain_matches(&set, "notexample.com"));
    }

    #[test]
    fn hosts_from_url_bytes() {
        let hosts = extract_hosts(b"xx https://user:pw@Sub.Bad.Example:443/path yy http://good.test/");
        assert!(hosts.contains(&"sub.bad.example".to_string()));
        assert!(hosts.contains(&"good.test".to_string()));
    }
}
