//! Self-hosted VPN integration.
//!
//! Linux Defender never ships VPN servers or credentials. This module manages
//! user-supplied WireGuard / OpenVPN profiles through NetworkManager (`nmcli`),
//! and lets the user map their own servers to a fixed set of base locations.
//!
//! Typical workflow:
//!   1. Self-host a WireGuard/OpenVPN server (VPS, home router, Raspberry Pi…).
//!   2. Import the generated client profile: `nmcli connection import`.
//!   3. Assign the imported connection to a location in the UI and connect.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::engine::settings::config_dir;

/// One base location exposed by the app. The city is a suggestion: the user's
/// own server can be anywhere in the country.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Location {
    pub code: &'static str,
    pub country: &'static str,
    pub city: &'static str,
}

/// The ten base locations requested for this deployment.
pub const LOCATIONS: &[Location] = &[
    Location { code: "CA", country: "Canada", city: "Montréal" },
    Location { code: "JP", country: "Japan", city: "Tokyo" },
    Location { code: "MX", country: "Mexico", city: "Mexico City" },
    Location { code: "NL", country: "Netherlands", city: "Amsterdam" },
    Location { code: "NO", country: "Norway", city: "Oslo" },
    Location { code: "PL", country: "Poland", city: "Warsaw" },
    Location { code: "RO", country: "Romania", city: "Bucharest" },
    Location { code: "SG", country: "Singapore", city: "Singapore" },
    Location { code: "CH", country: "Switzerland", city: "Zurich" },
    Location { code: "US", country: "United States", city: "New York" },
];

pub fn locations() -> &'static [Location] {
    LOCATIONS
}

pub fn location(code: &str) -> Option<&'static Location> {
    LOCATIONS
        .iter()
        .find(|l| l.code.eq_ignore_ascii_case(code))
}

/// Kind of client profile supported by NetworkManager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VpnKind {
    WireGuard,
    OpenVpn,
}

impl VpnKind {
    pub fn nmcli_type(self) -> &'static str {
        match self {
            VpnKind::WireGuard => "wireguard",
            VpnKind::OpenVpn => "openvpn",
        }
    }
}

/// Detect a profile kind from its extension, then from its contents.
pub fn detect_kind(path: &Path) -> Option<VpnKind> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "ovpn" => return Some(VpnKind::OpenVpn),
        "wg" => return Some(VpnKind::WireGuard),
        "conf" => {
            // `.conf` is ambiguous: inspect a small prefix.
            let head = read_prefix(path, 8192);
            let lower = head.to_ascii_lowercase();
            if lower.contains("[interface]") && lower.contains("privatekey") {
                return Some(VpnKind::WireGuard);
            }
            if lower.contains("remote ") && (lower.contains("client") || lower.contains("dev tun")) {
                return Some(VpnKind::OpenVpn);
            }
            return None;
        }
        _ => {}
    }
    let head = read_prefix(path, 8192);
    let lower = head.to_ascii_lowercase();
    if lower.contains("[interface]") && lower.contains("privatekey") {
        Some(VpnKind::WireGuard)
    } else if lower.contains("remote ") && lower.contains("dev tun") {
        Some(VpnKind::OpenVpn)
    } else {
        None
    }
}

fn read_prefix(path: &Path, max: usize) -> String {
    use std::io::Read;
    let Ok(mut file) = fs::File::open(path) else {
        return String::new();
    };
    let mut buf = vec![0u8; max];
    let n = file.read(&mut buf).unwrap_or(0);
    buf.truncate(n);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Persistent location → NetworkManager connection assignments.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnStore {
    /// Location code (CA, JP, …) → NetworkManager connection name.
    pub assignments: BTreeMap<String, String>,
}

impl VpnStore {
    pub fn path() -> PathBuf {
        config_dir().join("vpn.json")
    }

    pub fn load() -> Self {
        fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(self)?)
            .with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn assign(&mut self, code: &str, connection: &str) {
        self.assignments
            .insert(code.to_ascii_uppercase(), connection.to_string());
    }

    pub fn unassign(&mut self, code: &str) {
        self.assignments.remove(&code.to_ascii_uppercase());
    }

    pub fn connection_for(&self, code: &str) -> Option<&str> {
        self.assignments
            .get(&code.to_ascii_uppercase())
            .map(String::as_str)
    }

}

/// A VPN connection known to NetworkManager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnConnection {
    pub name: String,
    pub uuid: String,
    /// NetworkManager type: `wireguard` or `vpn`.
    pub kind: String,
    pub device: String,
    pub active: bool,
}

impl VpnConnection {
    pub fn display_kind(&self) -> &'static str {
        if self.kind == "wireguard" {
            "WireGuard"
        } else {
            "OpenVPN"
        }
    }
}

/// Live tunnel status.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpnStatus {
    pub connected: bool,
    pub connection: Option<String>,
    pub device: Option<String>,
    pub address: Option<String>,
    /// `Some(true)` when a WireGuard handshake happened in the last 3 minutes,
    /// `Some(false)` when a handshake is stale/missing, `None` when the `wg`
    /// tool is unavailable and the state cannot be verified.
    pub handshake_ok: Option<bool>,
}

pub fn nmcli_available() -> bool {
    crate::engine::util::command_exists("nmcli")
}

/// Check whether the NetworkManager OpenVPN plugin is installed without
/// creating anything. `nmcli` reports an explicit error when it is missing.
pub fn openvpn_plugin_available() -> bool {
    if !nmcli_available() {
        return false;
    }
    let out = Command::new("nmcli")
        .args([
            "connection",
            "import",
            "type",
            "openvpn",
            "file",
            "/nonexistent/linux-defender-probe.ovpn",
        ])
        .output();
    match out {
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
            !err.contains("unknown vpn plugin")
        }
        Err(_) => false,
    }
}

/// Split a `nmcli -t` line on unescaped colons and unescape `\:` / `\\`.
pub(crate) fn split_terse(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some(next) => current.push(next),
                None => current.push('\\'),
            },
            ':' => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}

/// Run `nmcli`, falling back to `sudo -n` when polkit refuses the operation.
fn run_nmcli(args: &[&str]) -> Result<String> {
    if !nmcli_available() {
        bail!("NetworkManager (nmcli) is not installed.");
    }
    let out = Command::new("nmcli")
        .args(args)
        .output()
        .context("running nmcli")?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let lower = err.to_ascii_lowercase();
    let retry_with_sudo = lower.contains("not authorized")
        || lower.contains("insufficient")
        || lower.contains("permission")
        || lower.contains("polkit")
        || lower.contains("access denied");
    if retry_with_sudo {
        let sudo = Command::new("sudo").arg("-n").arg("nmcli").args(args).output();
        if let Ok(sudo) = sudo {
            if sudo.status.success() {
                return Ok(String::from_utf8_lossy(&sudo.stdout).trim().to_string());
            }
            let sudo_err = String::from_utf8_lossy(&sudo.stderr).trim().to_string();
            if !sudo_err.is_empty() {
                bail!("{err} ({sudo_err})");
            }
        }
    }
    bail!("{err}")
}

/// List VPN connections managed by NetworkManager.
pub fn list_connections() -> Result<Vec<VpnConnection>> {
    let out = run_nmcli(&["-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"])?;
    let mut list = Vec::new();
    for line in out.lines() {
        let fields = split_terse(line);
        if fields.len() < 4 {
            continue;
        }
        let kind = fields[2].to_ascii_lowercase();
        if kind != "wireguard" && kind != "vpn" {
            continue;
        }
        let device = if fields[3] == "--" {
            String::new()
        } else {
            fields[3].clone()
        };
        list.push(VpnConnection {
            name: fields[0].clone(),
            uuid: fields[1].clone(),
            kind,
            active: !device.is_empty(),
            device,
        });
    }
    // Authoritative active list (a device may be reported late).
    if let Ok(active) = run_nmcli(&["-t", "-f", "NAME", "connection", "show", "--active"]) {
        let names: Vec<String> = active.lines().map(str::to_string).collect();
        for conn in &mut list {
            if names.iter().any(|n| n == &conn.name) {
                conn.active = true;
            }
        }
    }
    list.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(list)
}

/// Current active VPN tunnel, with the tunnel IPv4 address when available.
pub fn status() -> Result<VpnStatus> {
    let connections = list_connections()?;
    Ok(status_from_connections(&connections))
}

/// Derive the live status from an already-fetched connection list.
pub fn status_from_connections(connections: &[VpnConnection]) -> VpnStatus {
    let Some(conn) = connections.iter().find(|c| c.active) else {
        return VpnStatus::default();
    };
    let mut address = None;
    if !conn.device.is_empty() {
        if let Some(out) = crate::engine::util::run_capture("ip", &["-brief", "addr", "show", &conn.device]) {
            address = out
                .split_whitespace()
                .find(|tok| tok.contains('.') && tok.contains('/'))
                .map(str::to_string);
        }
    }
    let handshake_ok = if conn.kind == "wireguard" && !conn.device.is_empty() {
        verify_wireguard_handshake(&conn.device)
    } else {
        None
    };
    VpnStatus {
        connected: true,
        connection: Some(conn.name.clone()),
        device: if conn.device.is_empty() {
            None
        } else {
            Some(conn.device.clone())
        },
        address,
        handshake_ok,
    }
}

/// Inspect the latest WireGuard handshake using `wg` when available.
fn verify_wireguard_handshake(device: &str) -> Option<bool> {
    if !crate::engine::util::command_exists("wg") {
        return None;
    }
    let out = crate::engine::util::run_capture("wg", &["show", device, "latest-handshakes"])?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let recent = out
        .lines()
        .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
        .any(|ts| ts > 0 && now.saturating_sub(ts) < 180);
    Some(recent)
}

/// Import a WireGuard/OpenVPN client profile.
///
/// Returns the connection name chosen by NetworkManager (usually the file
/// stem). `preferred_name` renames it after import so a profile can be called
/// after its location (for example `vpn-canada`).
pub fn import_config(path: &Path, preferred_name: Option<&str>) -> Result<String> {
    if !path.is_file() {
        bail!("File not found: {}", path.display());
    }
    let kind = detect_kind(path)
        .with_context(|| format!("Unrecognized VPN profile: {}", path.display()))?;

    if kind == VpnKind::OpenVpn && !openvpn_plugin_available() {
        bail!(
            "OpenVPN support is missing. Install the NetworkManager plugin \
             (sudo apt install network-manager-openvpn) or use a WireGuard profile."
        );
    }

    let path_str = path.to_string_lossy();
    let out = run_nmcli(&[
        "connection",
        "import",
        "type",
        kind.nmcli_type(),
        "file",
        &path_str,
    ])?;

    // Output shape: "Connection 'name' (uuid) successfully added."
    let imported = out
        .split('\'')
        .nth(1)
        .map(str::to_string)
        .unwrap_or_else(|| {
            path.file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "vpn-profile".into())
        });

    let mut final_name = imported;
    if let Some(wanted) = preferred_name.map(str::trim).filter(|s| !s.is_empty()) {
        if wanted != final_name {
            // Connection IDs must be unique; rename only when free.
            let existing = list_connections().unwrap_or_default();
            if !existing.iter().any(|c| c.name == wanted) {
                run_nmcli(&["connection", "modify", &final_name, "connection.id", wanted])?;
                final_name = wanted.to_string();
            }
        }
    }

    // NetworkManager enables autoconnect on import. A VPN profile must not
    // silently take over the default route: Linux Defender connects it only
    // when the user asks. Import may already have brought it up, so bring it
    // back down if needed.
    let _ = run_nmcli(&[
        "connection",
        "modify",
        &final_name,
        "connection.autoconnect",
        "no",
    ]);
    let _ = run_nmcli(&["connection", "down", &final_name]);

    Ok(final_name)
}

pub fn connect(name: &str) -> Result<String> {
    let out = run_nmcli(&["connection", "up", name])?;
    Ok(if out.is_empty() {
        format!("Connected to {name}.")
    } else {
        out
    })
}

pub fn disconnect(name: &str) -> Result<String> {
    run_nmcli(&["connection", "down", name])?;
    Ok(format!("Disconnected from {name}."))
}

pub fn delete(name: &str) -> Result<()> {
    run_nmcli(&["connection", "delete", name])?;
    Ok(())
}

/// Suggested connection id for a location (e.g. `vpn-canada`).
pub fn suggested_name(loc: &Location) -> String {
    format!("vpn-{}", loc.country.to_lowercase().replace(' ', "-"))
}

// ---------------------------------------------------------------------------
// Proton VPN (official CLI) integration
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtonStatus {
    pub installed: bool,
    pub signed_in: bool,
    pub account: Option<String>,
    pub plan: Option<String>,
    pub connected: bool,
    pub server: Option<String>,
    pub country: Option<String>,
    pub ip: Option<String>,
    pub protocol: Option<String>,
    /// Human-readable remaining connection time. Proton Free has no time cap.
    pub remaining: String,
    pub raw: String,
}

pub fn protonvpn_available() -> bool {
    crate::engine::util::command_exists("protonvpn")
}

fn run_protonvpn(args: &[&str]) -> Result<String> {
    if !protonvpn_available() {
        bail!("Proton VPN CLI (protonvpn) is not installed.");
    }
    let out = Command::new("protonvpn")
        .args(args)
        .output()
        .context("running protonvpn")?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        if stdout.is_empty() {
            return Ok(stderr);
        }
        return Ok(stdout);
    }
    let msg = if stderr.is_empty() { stdout } else { stderr };
    bail!("{msg}")
}

fn parse_proton_kv(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let value = v.trim().to_string();
            if !key.is_empty() && !value.is_empty() {
                map.insert(key, value);
            }
        }
    }
    map
}

pub fn protonvpn_status() -> ProtonStatus {
    let mut st = ProtonStatus {
        installed: protonvpn_available(),
        remaining: "Unlimited (Free plan)".to_string(),
        ..Default::default()
    };
    if !st.installed {
        st.remaining = "—".to_string();
        return st;
    }

    let status_text = run_protonvpn(&["status"]).unwrap_or_default();
    st.raw = status_text.clone();
    let kv = parse_proton_kv(&status_text);
    let status_val = kv
        .get("status")
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    st.connected = status_val.contains("connected") && !status_val.contains("disconnected");
    st.server = kv.get("server").cloned();
    st.country = kv.get("country").cloned();
    st.ip = kv.get("ip").cloned().or_else(|| kv.get("ip address").cloned());
    st.protocol = kv.get("protocol").cloned();

    // Best-effort account/plan info (may fail when not signed in).
    if let Ok(info) = run_protonvpn(&["info"]) {
        let info_kv = parse_proton_kv(&info);
        st.account = info_kv
            .get("username")
            .cloned()
            .or_else(|| info_kv.get("vpn username").cloned())
            .or_else(|| info_kv.get("account").cloned());
        st.plan = info_kv
            .get("plan")
            .cloned()
            .or_else(|| info_kv.get("vpn plan").cloned())
            .or_else(|| info_kv.get("tier").cloned());
        let signed = info.to_ascii_lowercase();
        st.signed_in = !signed.contains("not logged")
            && !signed.contains("not signed")
            && !signed.contains("please sign in")
            && st.account.is_some();
    } else {
        let low = status_text.to_ascii_lowercase();
        st.signed_in = !low.contains("not logged")
            && !low.contains("not signed")
            && !low.contains("please sign in");
    }

    if st.plan.as_deref().map(|p| p.to_ascii_lowercase().contains("free")).unwrap_or(true) {
        st.remaining = "Unlimited (Free plan)".to_string();
    } else {
        st.remaining = "Unlimited (plan has no time cap)".to_string();
    }
    st
}

pub fn protonvpn_connect(country: Option<&str>) -> Result<String> {
    let mut args: Vec<&str> = vec!["connect"];
    let code;
    if let Some(c) = country.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--country");
        code = c.to_uppercase();
        args.push(&code);
    }
    run_protonvpn(&args)
}

pub fn protonvpn_disconnect() -> Result<String> {
    run_protonvpn(&["disconnect"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_the_ten_requested_locations() {
        assert_eq!(LOCATIONS.len(), 10);
        let countries: Vec<&str> = LOCATIONS.iter().map(|l| l.country).collect();
        for expected in [
            "Canada",
            "Japan",
            "Mexico",
            "Netherlands",
            "Norway",
            "Poland",
            "Romania",
            "Singapore",
            "Switzerland",
            "United States",
        ] {
            assert!(countries.contains(&expected), "missing {expected}");
        }
    }

    #[test]
    fn location_lookup_is_case_insensitive() {
        assert_eq!(location("ca").unwrap().country, "Canada");
        assert_eq!(location("us").unwrap().country, "United States");
        assert!(location("zz").is_none());
    }

    #[test]
    fn terse_parser_handles_escaped_colons_and_empty_fields() {
        assert_eq!(
            split_terse(r"Office\: Paris:uuid-1:vpn:wg0"),
            vec!["Office: Paris", "uuid-1", "vpn", "wg0"]
        );
        assert_eq!(
            split_terse("profile:uuid-2:wireguard:"),
            vec!["profile", "uuid-2", "wireguard", ""]
        );
    }

    #[test]
    fn detects_wireguard_and_openvpn_profiles() {
        let dir = std::env::temp_dir().join(format!("ld-vpn-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let wg = dir.join("client.conf");
        fs::write(&wg, "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n").unwrap();
        assert_eq!(detect_kind(&wg), Some(VpnKind::WireGuard));

        let ovpn = dir.join("client.ovpn");
        fs::write(&ovpn, "client\ndev tun\nremote vpn.example.com 1194\n").unwrap();
        assert_eq!(detect_kind(&ovpn), Some(VpnKind::OpenVpn));

        let other = dir.join("notes.txt");
        fs::write(&other, "hello").unwrap();
        assert_eq!(detect_kind(&other), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_assigns_and_unassigns() {
        let mut store = VpnStore::default();
        store.assign("ca", "vpn-canada");
        assert_eq!(store.connection_for("CA"), Some("vpn-canada"));
        store.unassign("ca");
        assert_eq!(store.connection_for("CA"), None);

        let json = serde_json::to_string(&store).unwrap();
        let back: VpnStore = serde_json::from_str(&json).unwrap();
        assert!(back.assignments.is_empty());
    }

    #[test]
    fn suggested_name_is_stable() {
        let us = location("US").unwrap();
        assert_eq!(suggested_name(us), "vpn-united-states");
    }
}
