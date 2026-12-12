use crate::engine::ml::{self, FEATURE_COUNT, FEATURE_NAMES};
use crate::engine::settings::Settings;
use crate::engine::signature::{SigMeta, SignatureDb};
use crate::engine::types::*;
use crate::engine::util::{file_kind_from_magic, printable_ratio, shannon_entropy};
use md5::Md5;
use regex::Regex;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

const SUSPICIOUS_ELF_IMPORTS: &[&str] = &[
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "memfd_create",
    "unshare",
    "pivot_root",
    "mount",
    "keyctl",
    "setuid",
    "setgid",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "request_key",
    "socket",
    "connect",
    "execve",
    "mprotect",
    "prctl",
];

const SUSPICIOUS_PE_IMPORTS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "SetWindowsHookEx",
    "GetAsyncKeyState",
    "URLDownloadToFile",
    "InternetOpenUrl",
    "WinExec",
    "ShellExecute",
    "CreateProcess",
    "CryptEncrypt",
    "CryptGenKey",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtUnmapViewOfSection",
    "NtCreateThreadEx",
    "RegSetValue",
    "AdjustTokenPrivileges",
    "LoadLibrary",
    "GetProcAddress",
];

pub struct FileHashes {
    pub sha256: [u8; 32],
    pub sha1: [u8; 20],
    pub md5: [u8; 16],
    pub bytes: u64,
}

impl FileHashes {
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
    pub fn md5_hex(&self) -> String {
        hex::encode(self.md5)
    }
}

struct HashingReader {
    sha256: Sha256,
    sha1: Sha1,
    md5: Md5,
    bytes: u64,
}

impl HashingReader {
    fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha1: Sha1::new(),
            md5: Md5::new(),
            bytes: 0,
        }
    }
    fn update(&mut self, buf: &[u8]) {
        self.sha256.update(buf);
        self.sha1.update(buf);
        self.md5.update(buf);
        self.bytes += buf.len() as u64;
    }
    fn finish(self) -> FileHashes {
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&self.sha256.finalize());
        let mut sha1 = [0u8; 20];
        sha1.copy_from_slice(&self.sha1.finalize());
        let mut md5 = [0u8; 16];
        md5.copy_from_slice(&self.md5.finalize());
        FileHashes {
            sha256,
            sha1,
            md5,
            bytes: self.bytes,
        }
    }
}

pub fn hash_file(path: &Path) -> std::io::Result<FileHashes> {
    let mut file = File::open(path)?;
    let mut hasher = HashingReader::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish())
}

fn read_sample(path: &Path, size: u64, max_sample: u64) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let take = size.min(max_sample) as usize;
    let mut data = Vec::with_capacity(take + 16);
    (&mut file).take(take as u64).read_to_end(&mut data)?;
    if size > max_sample {
        let tail_len = 2 * 1024 * 1024u64.min(size - max_sample);
        if tail_len > 0 {
            file.seek(SeekFrom::Start(size - tail_len))?;
            let mut tail = Vec::new();
            (&mut file).take(tail_len).read_to_end(&mut tail)?;
            data.extend_from_slice(&tail);
        }
    }
    Ok(data)
}

fn hash_and_sample(
    path: &Path,
    size: u64,
    max_sample: u64,
) -> std::io::Result<(FileHashes, Vec<u8>)> {
    let mut file = File::open(path)?;
    let mut hasher = HashingReader::new();
    let mut sample = Vec::with_capacity(size.min(max_sample) as usize + 4);
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if sample.len() < max_sample as usize {
            let remaining = max_sample as usize - sample.len();
            sample.extend_from_slice(&buf[..n.min(remaining)]);
        }
    }
    if size > max_sample && sample.len() < 2 * 1024 * 1024 {
        file.seek(SeekFrom::Start(size.saturating_sub(2 * 1024 * 1024)))?;
        let mut tail = Vec::new();
        (&mut file).take(2 * 1024 * 1024).read_to_end(&mut tail)?;
        sample.extend_from_slice(&tail);
    }
    Ok((hasher.finish(), sample))
}

fn url_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(?i)\b(?:https?|ftp)://[^\s"'<>]{4,}"#).unwrap())
}
fn ip_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
}
fn wallet_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"\b(?:bc1[a-z0-9]{25,62}|0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
            .unwrap()
    })
}
fn download_exec_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)(?:curl|wget)[^\n]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b").unwrap()
    })
}
fn reverse_shell_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:/dev/tcp/|bash\s+-i\s+>&|nc\s+(?:-[a-z]*e|--exec)|socat\s+.*exec|python[23]?\s+-c\s+['"]import\s+socket|mkfifo\s+/tmp/|sh\s+-i\s+>&)"#,
        )
        .unwrap()
    })
}

struct Extracted {
    features: [f32; FEATURE_COUNT],
    strings: Vec<String>,
    elf: Option<ElfInfo>,
    pe: Option<PeInfo>,
    kind: String,
    target_type: u8,
    executable: bool,
    shebang: Option<String>,
    section_count: usize,
}

impl Default for Extracted {
    fn default() -> Self {
        Self {
            features: [0.0; FEATURE_COUNT],
            strings: Vec::new(),
            elf: None,
            pe: None,
            kind: String::new(),
            target_type: 0,
            executable: false,
            shebang: None,
            section_count: 0,
        }
    }
}

fn entropy_of_slice(data: &[u8], off: u64, len: u64) -> f32 {
    let off = off as usize;
    let end = off.saturating_add(len as usize).min(data.len());
    if off >= end {
        0.0
    } else {
        shannon_entropy(&data[off..end])
    }
}

fn analyze_elf(data: &[u8]) -> Option<ElfInfo> {
    let elf = goblin::elf::Elf::parse(data).ok()?;
    let mut imports = Vec::new();
    for sym in elf.dynsyms.iter() {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            if !name.is_empty() {
                imports.push(name.to_string());
            }
        }
        if imports.len() >= 2000 {
            break;
        }
    }
    for sym in elf.syms.iter() {
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            if !name.is_empty() {
                imports.push(name.to_string());
            }
        }
        if imports.len() >= 3000 {
            break;
        }
    }
    let mut max_entropy = 0.0f32;
    let mut packed = false;
    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        if name.to_ascii_lowercase().contains("upx") {
            packed = true;
        }
        let e = entropy_of_slice(data, sh.sh_offset, sh.sh_size);
        if e > max_entropy {
            max_entropy = e;
        }
    }
    let mut has_wx = false;
    for ph in &elf.program_headers {
        use goblin::elf::program_header::{PF_W, PF_X};
        if ph.p_flags & PF_X != 0 && ph.p_flags & PF_W != 0 {
            has_wx = true;
        }
    }
    if max_entropy > 0.94 && data.len() > 65536 {
        packed = true;
    }
    let machine = match elf.header.e_machine {
        62 => "x86-64",
        3 => "x86",
        183 => "ARM64",
        40 => "ARM",
        243 => "RISC-V",
        _ => "unknown",
    };
    Some(ElfInfo {
        class: if elf.is_64 { "ELF 64 bits" } else { "ELF 32 bits" }.to_string(),
        machine: machine.to_string(),
        static_linked: elf.interpreter.is_none(),
        stripped: elf.syms.is_empty(),
        has_wx,
        interpreter: elf.interpreter.map(|s| s.to_string()),
        sections: elf.section_headers.len(),
        imports,
        max_section_entropy: max_entropy,
        packed,
    })
}

fn analyze_pe(data: &[u8]) -> Option<PeInfo> {
    let pe = goblin::pe::PE::parse(data).ok()?;
    let mut imports: Vec<String> = pe.imports.iter().map(|i| i.name.to_string()).collect();
    imports.sort();
    imports.dedup();
    let mut max_entropy = 0.0f32;
    let mut packed = false;
    let mut max_end = 0usize;
    for section in &pe.sections {
        let name = section.name().unwrap_or("").to_ascii_lowercase();
        if name.contains("upx") {
            packed = true;
        }
        if let Ok(Some(sec_data)) = section.data(data) {
            let e = shannon_entropy(&sec_data);
            if e > max_entropy {
                max_entropy = e;
            }
        }
        max_end = max_end.max(
            section.pointer_to_raw_data as usize + section.size_of_raw_data as usize,
        );
    }
    if max_entropy > 0.93 {
        packed = true;
    }
    let overlay = data.len() > max_end + 0x400;
    let machine = match pe.header.coff_header.machine {
        0x8664 => "x86-64",
        0x14c => "x86",
        0xaa64 => "ARM64",
        _ => "unknown",
    };
    Some(PeInfo {
        machine: machine.to_string(),
        sections: pe.sections.len(),
        imports,
        max_section_entropy: max_entropy,
        overlay,
        packed,
    })
}

fn extract_strings(data: &[u8], limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = Vec::new();
    let interesting = |s: &str| {
        let l = s.to_ascii_lowercase();
        [
            "http://",
            "https://",
            "/bin/sh",
            "/bin/bash",
            "/dev/tcp",
            "bash -i",
            "nc -e",
            "chmod +x",
            "base64",
            "eval(",
            "exec(",
            "system(",
            "subprocess",
            "curl ",
            "wget ",
            "powershell",
            "cmd.exe",
            "bitcoin",
            "wallet",
            "ransom",
            "encrypt",
            "decrypt",
            "keylog",
            "ptrace",
            "ld_preload",
            "crontab",
            "systemctl",
            "nohup",
            "setsid",
            "history -c",
            ".onion",
            "discord",
            "webhook",
            "pastebin",
            "ngrok",
            "xmrig",
            "stratum",
            "rm -rf",
            "mkfifo",
            "socat",
            "openssl",
            "upx",
            "frombase64string",
            "virtualalloc",
            "writeprocessmemory",
            "createremotethread",
        ]
        .iter()
        .any(|needle| l.contains(needle))
    };
    for &b in data {
        if (0x20..=0x7e).contains(&b) || b == b'\t' {
            current.push(b);
            if current.len() > 300 {
                current.truncate(300);
            }
        } else {
            if current.len() >= 5 {
                if let Ok(s) = std::str::from_utf8(&current) {
                    if interesting(s) && out.len() < limit {
                        let trimmed: String = s.chars().take(180).collect();
                        if !out.contains(&trimmed) {
                            out.push(trimmed);
                        }
                    }
                }
            }
            current.clear();
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

fn extract(data: &[u8], path: &Path, metadata: &std::fs::Metadata) -> Extracted {
    let mut ex = Extracted::default();
    let size = metadata.len();
    let f = &mut ex.features;
    f[0] = ((size.max(1) as f64).log10() / 10.0).min(1.0) as f32;
    f[1] = shannon_entropy(data);
    f[2] = printable_ratio(data);
    let nulls = data.iter().filter(|b| **b == 0).count();
    f[3] = if data.is_empty() { 0.0 } else { nulls as f32 / data.len() as f32 };
    let high = data.iter().filter(|b| **b >= 0x80).count();
    f[4] = if data.is_empty() { 0.0 } else { high as f32 / data.len() as f32 };

    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let mode = metadata.permissions().mode();
    let executable_perm = mode & 0o111 != 0;
    let recent = metadata
        .modified()
        .ok()
        .and_then(|m| m.elapsed().ok())
        .map(|d| d.as_secs() < 7 * 24 * 3600)
        .unwrap_or(false);

    ex.kind = file_kind_from_magic(data).to_string();
    let text_lower = String::from_utf8_lossy(&data[..data.len().min(8 * 1024 * 1024)])
        .to_lowercase();
    ex.shebang = if data.starts_with(b"#!") {
        let line = data.split(|b| *b == b'\n').next().unwrap_or(b"");
        Some(String::from_utf8_lossy(line).trim().chars().take(120).collect())
    } else {
        None
    };
    let script_exts = [
        "sh", "bash", "zsh", "fish", "py", "pl", "rb", "js", "mjs", "cjs", "ps1", "bat",
        "cmd", "vbs", "lua", "php", "awk", "sed",
    ];
    let is_script = ex.shebang.is_some() || script_exts.contains(&ext.as_str());
    if is_script && ex.kind == "Data" {
        ex.kind = "Script".into();
    }

    let is_elf = data.starts_with(b"\x7fELF");
    let is_pe = data.starts_with(b"MZ");
    if is_elf {
        f[5] = 1.0;
        if let Some(info) = analyze_elf(data) {
            ex.section_count = info.sections;
            f[6] = if info.static_linked { 1.0 } else { 0.0 };
            f[7] = if info.stripped { 1.0 } else { 0.0 };
            f[8] = if info.has_wx { 1.0 } else { 0.0 };
            let susp = info
                .imports
                .iter()
                .filter(|i| {
                    SUSPICIOUS_ELF_IMPORTS
                        .iter()
                        .any(|s| i.eq_ignore_ascii_case(s))
                })
                .count();
            f[9] = (susp as f32 / 10.0).min(1.0);
            f[10] = info.max_section_entropy;
            f[32] = if info.packed { 1.0 } else { 0.0 };
            ex.elf = Some(info);
        }
    }
    if is_pe {
        f[11] = 1.0;
        if let Some(info) = analyze_pe(data) {
            ex.section_count = info.sections;
            let susp = info
                .imports
                .iter()
                .filter(|i| {
                    SUSPICIOUS_PE_IMPORTS
                        .iter()
                        .any(|s| i.eq_ignore_ascii_case(s))
                })
                .count();
            f[12] = (susp as f32 / 10.0).min(1.0);
            f[13] = info.max_section_entropy;
            f[32] = if info.packed { 1.0 } else { 0.0 };
            f[38] = if info.overlay { 1.0 } else { 0.0 };
            ex.pe = Some(info);
        }
    }

    f[14] = if is_script { 1.0 } else { 0.0 };
    f[15] = if ex.shebang.is_some() { 1.0 } else { 0.0 };
    ex.executable = executable_perm || is_elf || is_pe || ex.shebang.is_some();
    f[29] = if ex.executable { 1.0 } else { 0.0 };

    if is_script || f[2] > 0.85 {
        let exec_count = ["chmod", "exec", "eval(", "system(", "subprocess", "os.system", "./"]
            .iter()
            .map(|s| text_lower.matches(s).count())
            .sum::<usize>();
        f[16] = (exec_count as f32 / 10.0).min(1.0);
        let network = ["curl", "wget", "socket", "connect(", "nc ", "socat", "ssh ", "scp "]
            .iter()
            .filter(|s| text_lower.contains(*s))
            .count();
        f[17] = (network as f32 / 6.0).min(1.0);
        let obf = ["base64", "openssl enc", "xxd -r", "eval(", "frombase64string", "iex(", "\\x"]
            .iter()
            .filter(|s| text_lower.contains(*s))
            .count();
        f[18] = (obf as f32 / 5.0).min(1.0);
        let persistence = [
            "crontab",
            "systemctl",
            ".bashrc",
            "rc.local",
            "autostart",
            "launchagents",
            "schtasks",
            "reg add",
        ]
        .iter()
        .filter(|s| text_lower.contains(*s))
        .count();
        f[19] = (persistence as f32 / 5.0).min(1.0);
        f[20] = if download_exec_re().is_match(&text_lower) { 1.0 } else { 0.0 };
        let longest_b64 = text_lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='))
            .map(str::len)
            .max()
            .unwrap_or(0);
        f[21] = if longest_b64 > 180 { 1.0 } else { 0.0 };
        if reverse_shell_re().is_match(&text_lower) {
            f[36] = 1.0;
        }
    }

    let url_count = url_re().find_iter(&text_lower).count();
    f[22] = (url_count as f32 / 10.0).min(1.0);
    let ip_count = ip_re().find_iter(&text_lower).count();
    f[23] = (ip_count as f32 / 10.0).min(1.0);

    let risky_exts = [
        "exe", "dll", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "lnk",
        "sh", "py", "pl", "rb", "elf", "so", "ko", "appimage", "run", "jar", "apk", "docm",
        "xlsm", "pptm", "hta",
    ];
    let doc_exts = ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "gif", "txt", "zip", "rar"];
    let dots = name.matches('.').count();
    if dots >= 2 {
        let parts: Vec<&str> = name.split('.').collect();
        if parts.len() >= 3 {
            let prev = parts[parts.len() - 2];
            let last = parts[parts.len() - 1];
            if doc_exts.contains(&prev) && risky_exts.contains(&last) {
                f[24] = 1.0;
            }
        }
    }
    f[25] = if risky_exts.contains(&ext.as_str()) { 1.0 } else { 0.0 };
    let archive_exts = ["zip", "rar", "7z", "tar", "gz", "xz", "bz2", "zst", "jar", "deb", "rpm", "iso", "img"];
    let is_archive = archive_exts.contains(&ext.as_str())
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x1f\x8b")
        || data.starts_with(b"7z\xbc\xaf\x27\x1c")
        || data.starts_with(b"Rar!");
    f[26] = if is_archive { 1.0 } else { 0.0 };
    let embedded_elf = data
        .windows(4)
        .enumerate()
        .filter(|(i, w)| *i > 0 && *w == b"\x7fELF")
        .count();
    f[27] = (embedded_elf as f32 / 2.0).min(1.0);
    f[28] = if name.starts_with('.') { 1.0 } else { 0.0 };
    f[30] = if mode & 0o002 != 0 { 1.0 } else { 0.0 };
    let path_s = path.to_string_lossy();
    f[31] = if ["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/bin/", "/sbin/", "/lib/"]
        .iter()
        .any(|p| path_s.starts_with(p))
    {
        1.0
    } else {
        0.0
    };
    f[33] = if wallet_re().is_match(&text_lower) { 1.0 } else { 0.0 };
    let ransom_hits = [
        "your files have been encrypted",
        "your files have been encrypted",
        "your files are encrypted",
        "readme_decrypt",
        "decrypt_instructions",
        "pay the ransom",
        "bitcoin address",
        "your data is encrypted",
    ]
    .iter()
    .filter(|s| text_lower.contains(*s))
    .count();
    f[34] = (ransom_hits as f32 / 2.0).min(1.0);
    let keylog_hits = ["keylog", "getasynckeystate", "setwindowshookex", "pynput", "keyboard.hook"]
        .iter()
        .filter(|s| text_lower.contains(*s))
        .count();
    f[35] = (keylog_hits as f32 / 2.0).min(1.0);
    f[37] = 0.0;
    if ex.section_count > 30 {
        f[37] = 1.0;
    }
    if !is_elf && !is_pe && !ex.kind.eq_ignore_ascii_case("Data") && f[26] == 0.0 {
        // Type mismatch is handled through f[38] only when the extension claims
        // something completely different from the magic bytes.
        let ext_claims_exe = matches!(ext.as_str(), "exe" | "scr" | "dll") && !is_script;
        if ext_claims_exe {
            f[38] = 1.0;
        }
    }
    f[39] = if recent { 1.0 } else { 0.0 };

    ex.target_type = match ex.kind.as_str() {
        "ELF" => 6,
        "PE / Windows" => 1,
        "PDF" => 10,
        "HTML" => 3,
        "Mach-O / Java" => 9,
        "Script" => 7,
        "Archive ZIP" | "Archive GZip" | "Archive BZip2" | "Archive XZ" | "Archive 7z"
        | "Archive RAR" => 8,
        _ if f[2] > 0.9 => 7,
        _ => 0,
    };
    ex.strings = extract_strings(data, 60);
    ex
}

fn push_finding(
    findings: &mut Vec<Finding>,
    title: &str,
    detail: String,
    weight: f32,
    engine: &str,
    category: &str,
) {
    if findings.iter().any(|f| f.title == title) {
        return;
    }
    findings.push(Finding {
        title: title.to_string(),
        detail,
        weight: weight.clamp(0.0, 0.99),
        engine: engine.to_string(),
        category: category.to_string(),
    });
}

fn build_findings(ex: &Extracted, ml_score: f32) -> Vec<Finding> {
    let f = &ex.features;
    let mut findings = Vec::new();
    if f[24] > 0.5 {
        push_finding(
            &mut findings,
            "Misleading double extension",
            "The file name hides an executable behind a document extension.".into(),
            0.18,
            "Heuristic",
            "Usurpation",
        );
    }
    if f[26] > 0.5 && f[27] > 0.5 {
        push_finding(
            &mut findings,
            "Executable embedded in an archive",
            "An ELF signature was found inside a data container.".into(),
            0.3,
            "Heuristic",
            "Suspicious archive",
        );
    }
    if f[20] > 0.5 {
        push_finding(
            &mut findings,
            "Download and execute",
            "The script fetches remote content and executes it immediately.".into(),
            0.55,
            "Heuristic",
            "Downloader",
        );
    }
    if f[36] > 0.5 {
        push_finding(
            &mut findings,
            "Potential reverse shell",
            "The code contains an outbound shell connection pattern.".into(),
            0.6,
            "Heuristic",
            "Backdoor",
        );
    }
    if f[34] > 0.5 || (f[33] > 0.5 && f[34] > 0.0) {
        push_finding(
            &mut findings,
            "Ransomware indicators",
            "Encryption/extortion strings or a payment address were found.".into(),
            0.65,
            "Heuristic",
            "Ransomware",
        );
    }
    if f[35] > 0.5 {
        push_finding(
            &mut findings,
            "Keylogger behavior",
            "Keyboard capture API or logging library detected.".into(),
            0.5,
            "Heuristic",
            "Spyware",
        );
    }
    if f[18] > 0.4 {
        push_finding(
            &mut findings,
            "Heavily obfuscated code",
            "Base64 encoding, dynamic evaluation or encoded payload detected.".into(),
            0.28,
            "Heuristic",
            "Obfuscation",
        );
    }
    if f[8] > 0.5 {
        push_finding(
            &mut findings,
            "Writable and executable ELF segments",
            "A memory segment is both W and X, a common technique for code injection.".into(),
            0.45,
            "Heuristic",
            "Auto-modification",
        );
    }
    if let Some(elf) = &ex.elf {
        let susp = elf
            .imports
            .iter()
            .filter(|i| SUSPICIOUS_ELF_IMPORTS.iter().any(|s| i.eq_ignore_ascii_case(s)))
            .count();
        if susp >= 3 {
            push_finding(
                &mut findings,
                "Sensitive system imports",
                format!("{susp} calls to sensitive functions (ptrace, memfd, network, privileges…)."),
                0.32,
                "Heuristic",
                "Behavior",
            );
        }
        if elf.packed && elf.max_section_entropy > 0.9 {
            push_finding(
                &mut findings,
                "Packed high-entropy binary",
                "Nearly random sections / packer: the real code is hidden.".into(),
                0.3,
                "Heuristic",
                "Packing",
            );
        }
        if elf.static_linked && elf.stripped && elf.packed {
            push_finding(
                &mut findings,
                "Stripped, packed static ELF",
                "Common combination in standalone Linux implants.".into(),
                0.3,
                "Heuristic",
                "Backdoor",
            );
        }
        if let Some(p) = &elf.interpreter {
            if p.contains("/tmp/") || p.contains("/home/") {
                push_finding(
                    &mut findings,
                    "Abnormal ELF interpreter",
                    format!("The dynamic interpreter points to a user location: {p}"),
                    0.35,
                    "Heuristic",
                    "Hijacking",
                );
            }
        }
    }
    if let Some(pe) = &ex.pe {
        let susp = pe
            .imports
            .iter()
            .filter(|i| SUSPICIOUS_PE_IMPORTS.iter().any(|s| i.eq_ignore_ascii_case(s)))
            .count();
        if susp >= 4 {
            push_finding(
                &mut findings,
                "Suspicious PE imports",
                format!("{susp} typical Windows APIs for injection, data theft or persistence."),
                0.35,
                "Heuristic",
                "Trojan",
            );
        }
        if pe.packed && pe.max_section_entropy > 0.9 {
            push_finding(
                &mut findings,
                "Packed Windows executable",
                "High-entropy sections and reduced imports: likely a packer.".into(),
                0.32,
                "Heuristic",
                "Packing",
            );
        }
        if pe.overlay {
            push_finding(
                &mut findings,
                "Hidden data after PE sections",
                "A large overlay may contain a loader or encrypted payload.".into(),
                0.2,
                "Heuristic",
                "Stealth",
            );
        }
    }
    if f[19] > 0.3 {
        push_finding(
            &mut findings,
            "Persistence mechanism",
            "The file modifies an autostart entry, scheduled task or service.".into(),
            0.18,
            "Heuristic",
            "Persistence",
        );
    }
    if f[28] > 0.5 && f[29] > 0.5 {
        push_finding(
            &mut findings,
            "Hidden executable",
            "Executable file whose name starts with a dot.".into(),
            0.2,
            "Heuristic",
            "Stealth",
        );
    }
    if f[37] > 0.5 {
        push_finding(
            &mut findings,
            "Unusual binary structure",
            "Abnormal section count, often seen in generated binaries.".into(),
            0.1,
            "Heuristic",
            "Anomaly",
        );
    }
    if f[30] > 0.5 && f[29] > 0.5 {
        push_finding(
            &mut findings,
            "World-writable executable",
            "An unprivileged user can replace this executed file.".into(),
            0.15,
            "Heuristic",
            "Configuration",
        );
    }
    if f[38] > 0.5 {
        push_finding(
            &mut findings,
            "Inconsistent file type",
            "The extension claims an executable but the magic bytes do not match.".into(),
            0.12,
            "Heuristic",
            "Anomaly",
        );
    }
    if f[25] > 0.5 && f[29] > 0.5 && f[28] > 0.5 {
        push_finding(
            &mut findings,
            "Risky executable in a temporary folder",
            "Risky extension, executable bit and hidden name combined.".into(),
            0.2,
            "Heuristic",
            "Stealth",
        );
    }
    if ml_score >= 0.55 {
        push_finding(
            &mut findings,
            "ThreatNet-Lite model: high risk",
            format!(
                "The local neural network assigns a score of {:.0}% to this file (static analysis).",
                ml_score * 100.0
            ),
            ((ml_score - 0.5) * 0.7).min(0.32),
            "IA locale",
            "AI heuristics",
        );
    }
    findings
}

/// Deep static analysis used for dropped files and for files whose triage
/// score is high enough.
pub fn analyze_file(
    path: &Path,
    metadata: &std::fs::Metadata,
    settings: &Settings,
    db: &SignatureDb,
    thorough: bool,
) -> std::io::Result<FileAnalysis> {
    let size = metadata.len();
    let max_sample = if thorough { 32 * 1024 * 1024 } else { 16 * 1024 * 1024 };
    let (hashes, sample) = hash_and_sample(path, size, max_sample)?;
    let ex = extract(&sample, path, metadata);
    let ml_score = ml::score(&ex.features);
    let mut findings = build_findings(&ex, ml_score);
    // A hash listed in a trusted/false-positive feed (including the running
    // executable) must never inherit heuristic or ML findings.
    let trusted_hash = db.is_trusted(&hashes.sha256, &hashes.sha1, &hashes.md5);
    if trusted_hash {
        findings.clear();
    }

    let mut signature_engine = false;
    if !trusted_hash {
        if let Some(meta) = db.check_hashes(&hashes.sha256, &hashes.sha1, &hashes.md5, hashes.bytes) {
        signature_engine = true;
        push_finding(
            &mut findings,
            &format!("Signature: {}", meta.name),
            format!("Exact match in {}.", meta.source),
            0.99,
            meta.engine,
            "Known malware",
        );
        }
    }
    if !trusted_hash && settings.scan_patterns && (thorough || ml_score > 0.25 || ex.target_type != 0) {
        if let Some(meta) = db.check_patterns(&sample, ex.target_type) {
            signature_engine = true;
            push_finding(
                &mut findings,
                &format!("Signature: {}", meta.name),
                format!("Binary pattern detected in {}.", meta.source),
                0.96,
                meta.engine,
                "Known malware",
            );
        }
    }

    // Risk fusion: signatures dominate, weak signals accumulate.
    let mut risk = 0.01f32;
    for finding in &findings {
        risk = 1.0 - (1.0 - risk) * (1.0 - finding.weight);
    }
    if signature_engine {
        risk = risk.max(0.98);
    } else {
        if ex.features[31] > 0.5 && risk < 0.72 {
            // Files installed by the package manager are less likely to be hostile,
            // but never fully trusted: a rootkit can live there too.
            risk *= 0.72;
        }
        // Heuristic-only hits inside known game/app directories are common false
        // positives (anti-cheat, packed assets, mod loaders). Keep a visible note
        // but avoid flagging them as threats/suspects unless a real signature matched.
        if crate::engine::interpret::is_known_game_path(path) && risk < 0.98 {
            risk = (risk * 0.20).min(0.24);
            if !findings.is_empty() {
                findings.push(Finding {
                    title: "Game/app context".into(),
                    detail: "File is inside a known game/app or anti-cheat context; heuristic-only score reduced to avoid false positives. Real malware signatures still take priority.".into(),
                    weight: 0.0,
                    engine: "Context".into(),
                    category: "Context".into(),
                });
            }
        }
    }
    let severity = Severity::from_score(risk);

    let contributions = ml::contributions(&ex.features);
    let mut top_features: Vec<(String, f32)> = contributions
        .into_iter()
        .filter(|(i, v)| *v > 0.001 && ex.features[*i] > 0.01)
        .take(8)
        .map(|(i, v)| (FEATURE_NAMES[i].to_string(), v))
        .collect();
    top_features.sort_by(|a, b| b.1.total_cmp(&a.1));

    let sandboxable = ex.target_type == 6
        || ex.shebang.is_some()
        || ex.kind == "Script"
        || (ex.executable && matches!(ex.target_type, 6 | 9));
    let path_owned: PathBuf = path.to_path_buf();
    Ok(FileAnalysis {
        path: path_owned,
        size,
        sha256: hashes.sha256_hex(),
        md5: hashes.md5_hex(),
        magic: ex.kind.clone(),
        kind: ex.kind,
        score: risk,
        ml_score,
        severity,
        findings,
        top_features,
        strings: ex.strings,
        elf: ex.elf,
        pe: ex.pe,
        executable: ex.executable,
        sandboxable,
        shebang: ex.shebang,
        error: None,
    })
}

/// Lightweight check used in bulk scans: hash + signature lookup only.
pub fn quick_hash_check(
    path: &Path,
    settings: &Settings,
    db: &SignatureDb,
) -> std::io::Result<(FileHashes, Option<Arc<SigMeta>>)> {
    let _ = settings;
    let hashes = hash_file(path)?;
    let found = db.check_hashes(&hashes.sha256, &hashes.sha1, &hashes.md5, hashes.bytes);
    Ok((hashes, found))
}

pub fn recent_modified(metadata: &std::fs::Metadata) -> bool {
    metadata
        .modified()
        .ok()
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .map(|d| d.as_secs() < 7 * 24 * 3600)
        .unwrap_or(false)
}
