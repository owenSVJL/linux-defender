use sha2::{Digest, Sha256};
use std::process::Command;

pub fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

pub fn format_duration(ms: u64) -> String {
    let secs = ms / 1000;
    if secs < 60 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else if secs < 3600 {
        format!("{} min {:02} s", secs / 60, secs % 60)
    } else {
        format!("{} h {:02} min", secs / 3600, (secs % 3600) / 60)
    }
}

pub fn now_string() -> String {
    chrono::Local::now().format("%d/%m/%Y %H:%M").to_string()
}

pub fn now_iso() -> String {
    chrono::Local::now().to_rfc3339()
}

pub fn short_hash(s: &str) -> String {
    if s.len() > 16 {
        format!("{}…{}", &s[..10], &s[s.len() - 6..])
    } else {
        s.to_string()
    }
}

pub fn hash_bytes_sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|p| {
                let candidate = p.join(name);
                candidate.is_file()
            })
        })
        .unwrap_or(false)
}

pub fn run_capture(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

pub fn open_in_file_manager(path: &std::path::Path) {
    let _ = Command::new("xdg-open").arg(path).spawn();
}

pub fn open_terminal_here(path: &std::path::Path) {
    for term in ["x-terminal-emulator", "gnome-terminal", "konsole", "xfce4-terminal"] {
        if command_exists(term) {
            let _ = Command::new(term).current_dir(path).spawn();
            return;
        }
    }
}

pub fn file_kind_from_magic(magic: &[u8]) -> &'static str {
    if magic.starts_with(b"\x7fELF") {
        "ELF"
    } else if magic.starts_with(b"MZ") {
        "PE / Windows"
    } else if magic.starts_with(b"#!") {
        "Script"
    } else if magic.starts_with(b"%PDF") {
        "PDF"
    } else if magic.starts_with(b"PK\x03\x04") {
        "Archive ZIP"
    } else if magic.starts_with(b"\x1f\x8b") {
        "Archive GZip"
    } else if magic.starts_with(b"BZh") {
        "Archive BZip2"
    } else if magic.starts_with(b"\xfd7zXZ") {
        "Archive XZ"
    } else if magic.starts_with(b"7z\xbc\xaf\x27\x1c") {
        "Archive 7z"
    } else if magic.starts_with(b"Rar!") {
        "Archive RAR"
    } else if magic.starts_with(b"\xd0\xcf\x11\xe0") {
        "Document Office"
    } else if magic.starts_with(b"<!DOCTYPE") || magic.starts_with(b"<html") {
        "HTML"
    } else if magic.starts_with(b"\xca\xfe\xba\xbe") {
        "Mach-O / Java"
    } else if magic.iter().all(|b| *b == 0) {
        "Empty"
    } else {
        "Data"
    }
}

pub fn printable_ratio(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 1.0;
    }
    let printable = data
        .iter()
        .filter(|b| **b == b'\n' || **b == b'\r' || **b == b'\t' || (0x20..=0x7e).contains(&**b))
        .count();
    printable as f32 / data.len() as f32
}

pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let len = data.len() as f32;
    let mut entropy = 0.0;
    for c in counts.iter().filter(|c| **c > 0) {
        let p = *c as f32 / len;
        entropy -= p * p.log2();
    }
    entropy / 8.0
}
