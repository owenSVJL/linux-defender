use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Root used for runtime data. LDEF_HOME makes the app fully portable / testable.
pub fn data_dir() -> PathBuf {
    if let Some(root) = std::env::var_os("LDEF_HOME") {
        return PathBuf::from(root).join("data");
    }
    dirs::data_dir()
        .unwrap_or_else(|| home().join(".local/share"))
        .join("linux-defender")
}

pub fn config_dir() -> PathBuf {
    if let Some(root) = std::env::var_os("LDEF_HOME") {
        return PathBuf::from(root).join("config");
    }
    dirs::config_dir()
        .unwrap_or_else(|| home().join(".config"))
        .join("linux-defender")
}

pub fn db_dir() -> PathBuf {
    data_dir().join("db")
}

pub fn ensure_dirs() -> Result<()> {
    for d in [
        data_dir(),
        config_dir(),
        db_dir(),
        data_dir().join("quarantine"),
        data_dir().join("sandbox"),
    ] {
        fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub quick_roots: Vec<String>,
    pub exclusions: Vec<String>,
    pub excluded_names: Vec<String>,
    pub max_file_size_mb: u64,
    pub ai_triage: bool,
    pub auto_quarantine: bool,
    pub scan_patterns: bool,
    pub sandbox_timeout_secs: u64,
    pub sandbox_memory_mb: u64,
    pub sandbox_network: bool,
    pub auto_sandbox: bool,
    pub web_protection: bool,
    pub site_protection: bool,
    pub download_dirs: Vec<String>,
    pub blocklist_url: String,
    pub db_urls: Vec<String>,
    pub theme_accent: String,
}

impl Default for Settings {
    fn default() -> Self {
        let h = home();
        let h = h.to_string_lossy();
        Self {
            quick_roots: vec![
                format!("{h}/Downloads"),
                format!("{h}/Téléchargements"),
                format!("{h}/Desktop"),
                format!("{h}/Bureau"),
                format!("{h}/Documents"),
                format!("{h}/.config/autostart"),
                format!("{h}/.local/bin"),
                format!("{h}/.bashrc"),
                format!("{h}/.profile"),
                "/tmp".to_string(),
                "/var/tmp".to_string(),
                "/etc/cron.d".to_string(),
                "/etc/cron.daily".to_string(),
                "/etc/systemd/system".to_string(),
                "/usr/local/bin".to_string(),
            ],
            exclusions: vec![
                "/proc".into(),
                "/sys".into(),
                "/dev".into(),
                "/run".into(),
                "/snap".into(),
                "/var/lib/docker".into(),
                "/var/lib/lxc".into(),
                "/var/lib/libvirt/images".into(),
                "/var/lib/flatpak/repo".into(),
                "/var/cache".into(),
                "/usr/share/doc".into(),
                "/usr/share/man".into(),
                "/usr/share/locale".into(),
                "/usr/lib/locale".into(),
                "/usr/lib/firmware".into(),
                "/boot/efi".into(),
            ],
            excluded_names: vec![
                ".cache".into(),
                ".git".into(),
                "node_modules".into(),
                "__pycache__".into(),
                ".rustup".into(),
                "target".into(),
                "steamapps".into(),
                ".wine".into(),
                "Cache".into(),
                "Code Cache".into(),
                "GPUCache".into(),
            ],
            max_file_size_mb: 512,
            ai_triage: true,
            auto_quarantine: false,
            scan_patterns: true,
            sandbox_timeout_secs: 15,
            sandbox_memory_mb: 1536,
            sandbox_network: false,
            auto_sandbox: true,
            web_protection: true,
            site_protection: true,
            download_dirs: vec![
                format!("{h}/Downloads"),
                format!("{h}/Téléchargements"),
            ],
            blocklist_url: crate::engine::web::DEFAULT_BLOCKLIST_URL.to_string(),
            db_urls: vec![],
            theme_accent: "#4CC2FF".into(),
        }
    }
}

impl Settings {
    pub fn path() -> PathBuf {
        config_dir().join("settings.json")
    }

    pub fn load() -> Self {
        let path = Self::path();
        let mut settings: Settings = fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        // The original URLhaus hostfile endpoint was retired (HTTP 410).
        // Migrate silently so existing installations keep receiving updates.
        if settings.blocklist_url == "https://urlhaus.abuse.ch/downloads/hostfile/" {
            settings.blocklist_url = crate::engine::web::DEFAULT_BLOCKLIST_URL.to_string();
        }
        settings
    }

    pub fn save(&self) -> Result<()> {
        ensure_dirs()?;
        let path = Self::path();
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self)?)
            .with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        for p in &self.exclusions {
            if !p.is_empty() && s.starts_with(p.as_str()) {
                return true;
            }
        }
        for c in path.components() {
            if let std::path::Component::Normal(n) = c {
                let component = n.to_string_lossy();
                if self
                    .excluded_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&component))
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn max_file_size(&self) -> u64 {
        self.max_file_size_mb.saturating_mul(1024 * 1024)
    }
}
