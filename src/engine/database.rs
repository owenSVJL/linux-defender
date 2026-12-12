use crate::engine::settings::{db_dir, Settings};
use crate::engine::signature::SignatureDb;
use crate::engine::types::DbProgress;
use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

const DEMO_EICAR_MD5: &str = "44d88612fea8a8f36de82e1278abb02f";
const DEMO_EICAR_SHA256: &str =
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const DEMO_EICAR_HEX: &str = "58354f2150254041505b345c505a58353428505e2937434329377d2445494341522d5354414e444152442d414e544956495255532d544553542d46494c452124482b482a";

pub fn ensure_demo_database(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let readme = dir.join("README.txt");
    if !readme.exists() {
        fs::write(
            &readme,
            "Linux Defender signature databases\n\
             =================================\n\n\
             Drop ClamAV databases here (.hdb, .hsb, .msb, .mdb, .ndb, .ldb, .fp),\n\
             MalwareBazaar / abuse.ch CSV exports, .cvd/.cld files, or hash lists\n\
             (one SHA-256 / SHA-1 / MD5 per line).\n\n\
             Demo signatures (EICAR) are included to test the engine.\n\
             To import the official ClamAV databases:\n\
                 sudo apt install clamav && freshclam --datadir=$HOME/.local/share/linux-defender/db\n\
             then click “Reload” in the application.\n",
        )?;
    }
    let hdb = dir.join("demo.hdb");
    if !hdb.exists() {
        let mut f = File::create(&hdb)?;
        // hash:size:name
        writeln!(
            f,
            "{DEMO_EICAR_MD5}:68:EICAR-Test-File (Linux Defender demo)"
        )?;
    }
    let msb = dir.join("demo.msb");
    if !msb.exists() {
        let mut f = File::create(&msb)?;
        writeln!(
            f,
            "{DEMO_EICAR_SHA256}:68:EICAR-Test-File (SHA-256 demo)"
        )?;
    }
    let ndb = dir.join("demo.ndb");
    if !ndb.exists() {
        let mut f = File::create(&ndb)?;
        writeln!(f, "EICAR-Test-File-Pattern:0:*:{DEMO_EICAR_HEX}")?;
    }
    // Translate demo signatures created by older versions.
    for file in [&hdb, &msb, &ndb] {
        if let Ok(text) = fs::read_to_string(file) {
            let updated = text
                .replace("(démo Linux Defender)", "(Linux Defender demo)")
                .replace("(démo SHA-256)", "(SHA-256 demo)")
                .replace("EICAR-Test-File-Motif", "EICAR-Test-File-Pattern");
            if updated != text {
                let _ = fs::write(file, updated);
            }
        }
    }
    Ok(())
}

fn is_hex_hash(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn extract_hashes(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut run = String::new();
    for ch in line.chars() {
        if ch.is_ascii_hexdigit() {
            run.push(ch);
        } else {
            if is_hex_hash(&run) {
                out.push(std::mem::take(&mut run));
            } else {
                run.clear();
            }
        }
    }
    if is_hex_hash(&run) {
        out.push(run);
    }
    out
}

fn import_generic_line(db: &mut SignatureDb, line: &str, source: &str, stem: &str) -> usize {
    let mut added = 0;
    let hashes = extract_hashes(line);
    if hashes.is_empty() {
        return 0;
    }
    let name = if line.contains(',') {
        let fields: Vec<&str> = line.split(',').collect();
        let candidate = fields
            .iter()
            .find(|f| {
                let f = f.trim().trim_matches('"');
                f.len() > 3 && !is_hex_hash(f) && !f.chars().all(|c| c.is_ascii_digit())
            })
            .map(|f| f.trim().trim_matches('"'))
            .unwrap_or(stem);
        candidate.chars().take(120).collect::<String>()
    } else {
        stem.to_string()
    };
    for hash in hashes {
        if db.add_hash_hex(&hash, &name, source) {
            added += 1;
        }
    }
    added
}

fn import_csv(db: &mut SignatureDb, path: &Path, source: &str, progress: &mut dyn FnMut(DbProgress)) -> Result<usize> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_path(path)
        .with_context(|| format!("lecture CSV {}", path.display()))?;
    let mut records = rdr.records();
    let mut header_map: Option<Vec<String>> = None;
    if let Some(Ok(first)) = records.next() {
        let lower: Vec<String> = first.iter().map(|s| s.to_lowercase()).collect();
        if lower.iter().any(|s| s.contains("sha256") || s.contains("md5") || s.contains("signature") || s.contains("first_seen")) {
            header_map = Some(lower);
        } else {
            // No header, process the first row as data.
            let line = first.iter().collect::<Vec<_>>().join(",");
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "Import".into());
            import_generic_line(db, &line, source, &stem);
        }
    }
    let mut added = 0usize;
    let mut count = 0usize;
    for record in records.flatten() {
        count += 1;
        if count > 3_000_000 {
            break;
        }
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "Import".into());
        if let Some(map) = &header_map {
            let mut name = String::new();
            let mut found_hashes = Vec::new();
            for (i, field) in record.iter().enumerate() {
                let key = map.get(i).map(String::as_str).unwrap_or("");
                let value = field.trim();
                if key.contains("sha256") || key.contains("sha1") || key.contains("md5") {
                    if is_hex_hash(value) {
                        found_hashes.push(value.to_string());
                    }
                }
                if (key.contains("signature") || key.contains("file_name") || key.contains("tags"))
                    && name.is_empty()
                    && !value.is_empty()
                {
                    name = value.chars().take(120).collect();
                }
            }
            if name.is_empty() {
                name = stem.clone();
            }
            for hash in found_hashes {
                if db.add_hash_hex(&hash, &name, source) {
                    added += 1;
                }
            }
        } else {
            let line = record.iter().collect::<Vec<_>>().join(",");
            added += import_generic_line(db, &line, source, &stem);
        }
        if count % 20_000 == 0 {
            progress(DbProgress {
                current_file: format!("{} ({count} lines)", path.display()),
                files_done: 0,
                signals: db.signature_count(),
                progress: 0.0,
            });
        }
    }
    Ok(added)
}

fn extract_cvd(path: &Path, dir: &Path) -> Result<PathBuf> {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "cvd".into());
    let out = dir.join("_cvd").join(stem);
    if out.exists() {
        return Ok(out);
    }
    fs::create_dir_all(&out)?;
    let mut file = File::open(path)?;
    let mut header = [0u8; 512];
    file.read_exact(&mut header)?;
    let is_clam = header.starts_with(b"ClamAV-VDB:");
    if is_clam {
        // CVD = 512-byte signed header + gzipped tar.
        let mut decoder = flate2::read::GzDecoder::new(file);
        let mut tar = tar::Archive::new(&mut decoder);
        for entry in tar.entries()? {
            let mut entry = entry?;
            let entry_path = entry.path()?.to_path_buf();
            let Some(name) = entry_path.file_name() else {
                continue;
            };
            let name = name.to_string_lossy().to_string();
            if name.contains('/') || name.contains("..") {
                continue;
            }
            let target = out.join(&name);
            entry.unpack(&target)?;
        }
    } else {
        // Maybe a plain tar, or extracted archive.
        file.seek(std::io::SeekFrom::Start(0))?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        if data.starts_with(&[0x1f, 0x8b]) {
            let decoder = flate2::read::GzDecoder::new(&data[..]);
            let mut tar = tar::Archive::new(decoder);
            for entry in tar.entries()? {
                let mut entry = entry?;
                let Some(name) = entry.path()?.file_name().map(|s| s.to_owned()) else {
                    continue;
                };
                let name = name.to_string_lossy().to_string();
                if name.contains('/') || name.contains("..") {
                    continue;
                }
                entry.unpack(out.join(name))?;
            }
        } else {
            return Err(anyhow::anyhow!("unknown CVD format"));
        }
    }
    Ok(out)
}

fn parse_file(db: &mut SignatureDb, path: &Path) -> Result<usize> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let source = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "database".into());
    let before = db.signature_count();
    match ext.as_str() {
        "hdb" | "hsb" | "msb" | "mdb" | "fp" => {
            let file = File::open(path)?;
            let reader = BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if ext == "fp" {
                    if let Some(hash) = line.split(':').next() {
                        db.add_trusted_hex(hash);
                    }
                } else {
                    db.add_hash_file_line(line, &source, &ext);
                }
            }
        }
        "ndb" => {
            let file = File::open(path)?;
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                db.add_ndb_line(&line, &source, 0);
            }
        }
        "ldb" => {
            let file = File::open(path)?;
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                db.add_ldb_line(&line, &source, 0);
            }
        }
        "csv" => {
            let mut noop = |_p: DbProgress| {};
            import_csv(db, path, &source, &mut noop)?;
        }
        "txt" | "json" | "list" | "hashes" | "sha256" | "md5" => {
            let file = File::open(path)?;
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "Import".into());
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                import_generic_line(db, &line, &source, &stem);
            }
        }
        _ => {}
    }
    Ok(db.signature_count().saturating_sub(before))
}

fn collect_sources(dir: &Path) -> Vec<PathBuf> {
    let supported = [
        "hdb", "hsb", "msb", "mdb", "ndb", "ldb", "fp", "csv", "txt", "json", "cvd", "cld",
        "list", "hashes", "sha256", "md5",
    ];
    WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| {
            e.path()
                .extension()
                .map(|x| supported.contains(&x.to_string_lossy().to_ascii_lowercase().as_str()))
                .unwrap_or(false)
        })
        .map(|e| e.path().to_path_buf())
        .collect()
}

/// Load every supported database file under `dir`, extracting ClamAV CVD
/// containers on the fly. The callback is invoked regularly for the UI.
pub fn load_database(
    dir: &Path,
    mut progress: impl FnMut(DbProgress),
) -> (SignatureDb, usize, u64, usize) {
    let mut db = SignatureDb::new();
    let _ = ensure_demo_database(dir);
    let mut sources = collect_sources(dir);
    // Extract CVD/CLD first, then rescan.
    let mut extracted = 0usize;
    let mut errors = 0usize;
    for path in sources.clone() {
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(ext.as_str(), "cvd" | "cld") {
            progress(DbProgress {
                current_file: format!("Extracting {}", path.display()),
                files_done: 0,
                signals: db.signature_count(),
                progress: 0.0,
            });
            if extract_cvd(&path, dir).is_err() {
                errors += 1;
            } else {
                extracted += 1;
            }
        }
    }
    if extracted > 0 {
        sources = collect_sources(dir);
    }
    let total = sources.len().max(1);
    let mut bytes = 0u64;
    let mut files = 0usize;
    for (idx, path) in sources.iter().enumerate() {
        let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        bytes += size;
        progress(DbProgress {
            current_file: path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default(),
            files_done: idx,
            signals: db.signature_count(),
            progress: idx as f32 / total as f32,
        });
        match parse_file(&mut db, path) {
            Ok(_) => files += 1,
            Err(_) => errors += 1,
        }
    }
    db.seal();
    db.sources = files;
    db.errors = errors;
    db.bytes = bytes;
    progress(DbProgress {
        current_file: String::new(),
        files_done: sources.len(),
        signals: db.signature_count(),
        progress: 1.0,
    });
    (db, files, bytes, errors)
}

/// Download/refresh signatures. Uses `freshclam` when available and any
/// user-provided CSV/hash feed URLs otherwise.
pub fn update_database(settings: &Settings, mut log: impl FnMut(String)) -> bool {
    let dir = db_dir();
    let _ = fs::create_dir_all(&dir);
    let mut ok = true;
    if crate::engine::util::command_exists("freshclam") {
        log("Running freshclam (official ClamAV databases)…".into());
        let target = dir.join("clamav");
        let _ = fs::create_dir_all(&target);
        let out = Command::new("freshclam")
            .arg(format!("--datadir={}", target.display()))
            .arg("--foreground")
            .output();
        match out {
            Ok(o) => {
                let stdout = String::from_utf8_lossy(&o.stdout);
                let stderr = String::from_utf8_lossy(&o.stderr);
                for line in stdout.lines().chain(stderr.lines()).rev().take(12).collect::<Vec<_>>().into_iter().rev() {
                    if !line.trim().is_empty() {
                        log(line.trim().to_string());
                    }
                }
                if !o.status.success() {
                    ok = false;
                    log("freshclam reported an error (mirror unavailable or permissions).".into());
                }
            }
            Err(e) => {
                ok = false;
                log(format!("Cannot start freshclam: {e}"));
            }
        }
    } else {
        log("freshclam is missing: downloading official ClamAV databases directly…".into());
        for name in ["main.cvd", "daily.cvd"] {
            let target = dir.join(name);
            let fresh = fs::metadata(&target)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|age| age.as_secs() < 6 * 3600)
                .unwrap_or(false);
            if fresh {
                log(format!("{name} is already up to date."));
                continue;
            }
            let url = format!("https://db.local.clamav.net/{name}");
            let part = target.with_extension("cvd.part");
            log(format!("Downloading {name}…"));
            let status = Command::new("curl")
                .args([
                    "-L",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--retry",
                    "2",
                    "--max-time",
                    "600",
                    "-A",
                    "ClamAV/1.0",
                    "-o",
                ])
                .arg(&part)
                .arg(&url)
                .status();
            match status {
                Ok(s) if s.success() => {
                    if fs::rename(&part, &target).is_ok() {
                        log(format!("{name} downloaded ({}).", crate::engine::util::format_bytes(fs::metadata(&target).map(|m| m.len()).unwrap_or(0))));
                    } else {
                        ok = false;
                        let _ = fs::remove_file(&part);
                        log(format!("Cannot install {name}."));
                    }
                }
                _ => {
                    ok = false;
                    let _ = fs::remove_file(&part);
                    log(format!("Failed to download {name}."));
                }
            }
        }
        log("Databases will be extracted and loaded automatically.".into());
    }
    for (i, url) in settings.db_urls.iter().enumerate() {
        if url.trim().is_empty() {
            continue;
        }
        let feeds = dir.join("feeds");
        let _ = fs::create_dir_all(&feeds);
        let filename = url
            .split('/')
            .last()
            .filter(|s| !s.is_empty())
            .map(|s| s.split('?').next().unwrap_or(s).to_string())
            .unwrap_or_else(|| format!("feed_{i}.csv"));
        let ext = Path::new(&filename)
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let filename = if ["csv", "txt", "json", "hdb", "msb", "hsb", "ndb", "ldb"].contains(&ext.as_str()) {
            filename
        } else {
            format!("{filename}.csv")
        };
        let target = feeds.join(filename);
        log(format!("Downloading {url}…"));
        let status = Command::new("curl")
            .args(["-L", "--fail", "--silent", "--show-error", "--max-time", "180", "-o"])
            .arg(&target)
            .arg(url)
            .status();
        match status {
            Ok(s) if s.success() => log(format!("Feed imported: {}", target.display())),
            _ => {
                ok = false;
                log(format!("Failed to download {url}"));
            }
        }
    }
    let has_official = fs::read_dir(&dir)
        .map(|it| {
            it.flatten().any(|e| {
                matches!(
                    e.path()
                        .extension()
                        .and_then(|x| x.to_str())
                        .map(|x| x.to_ascii_lowercase())
                        .as_deref(),
                    Some("cvd") | Some("cld")
                )
            })
        })
        .unwrap_or(false);
    if !crate::engine::util::command_exists("freshclam")
        && settings.db_urls.is_empty()
        && !has_official
    {
        log("No source configured. Add a feed URL or install ClamAV.".into());
        log(format!("You can also copy your databases to: {}", dir.display()));
    }
    ok
}
