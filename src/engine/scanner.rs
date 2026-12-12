use crate::engine::cache::{mtime_of, CachedEntry};
use crate::engine::heuristics;
use crate::engine::ml;
use crate::engine::types::*;
use crate::engine::Engine;
use crossbeam_channel::{unbounded, Receiver, Sender};
use parking_lot::Mutex;
use rayon::prelude::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

pub struct ScanSession {
    pub rx: Receiver<ScanEvent>,
    pub cancel: Arc<AtomicBool>,
    pub paused: Arc<AtomicBool>,
}

struct Worker {
    engine: Arc<Engine>,
    settings: crate::engine::settings::Settings,
    tx: Sender<ScanEvent>,
    progress: Arc<Mutex<ScanProgress>>,
    detections: Arc<Mutex<Vec<Detection>>>,
    cancel: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    kind: ScanKind,
    force_deep: bool,
    epoch: u64,
    started: Instant,
    events: AtomicU64,
    errors: AtomicU64,
}

impl Worker {
    fn send_progress(&self, force: bool) {
        let n = self.events.fetch_add(1, Ordering::Relaxed);
        if force || n % 24 == 0 {
            let mut p = self.progress.lock().clone();
            p.elapsed = self.started.elapsed();
            p.paused = self.paused.load(Ordering::Relaxed);
            let _ = self.tx.send(ScanEvent::Progress(Box::new(p)));
        }
    }

    fn log(&self, message: String) {
        if self.errors.fetch_add(1, Ordering::Relaxed) < 30 {
            let _ = self.tx.send(ScanEvent::Log(message));
        }
    }

    fn process_file(&self, path: PathBuf) {
        if self.cancel.load(Ordering::Relaxed) {
            return;
        }
        while self.paused.load(Ordering::Relaxed) {
            if self.cancel.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_millis(80));
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => return,
        };
        if !metadata.file_type().is_file() {
            return;
        }
        let size = metadata.len();
        {
            let mut p = self.progress.lock();
            p.files_seen += 1;
            p.current = path.display().to_string();
        }
        if size > self.settings.max_file_size() {
            let mut p = self.progress.lock();
            p.files_skipped += 1;
            return;
        }
        if self.settings.is_excluded(&path) {
            let mut p = self.progress.lock();
            p.files_skipped += 1;
            return;
        }
        // Cache lookup: unchanged file + unchanged signature DB.
        {
            let cache = self.engine.cache.lock();
            if let Some(entry) = cache.get_fresh(&path, &metadata, self.epoch) {
                let cached = entry.clone();
                drop(cache);
                let mut p = self.progress.lock();
                p.files_cached += 1;
                p.files_hashed += 1;
                p.bytes_hashed += size;
                if cached.severity.is_threat() {
                    p.threats += 1;
                } else if cached.severity == Severity::Medium {
                    p.suspects += 1;
                }
                drop(p);
                if cached.severity >= Severity::Medium {
                    let mut detection = cached_to_detection(&cached, &path);
                    annotate_detection(&mut detection);
                    self.detections.lock().push(detection.clone());
                    let _ = self.tx.send(ScanEvent::Detection(Box::new(detection)));
                }
                self.send_progress(false);
                return;
            }
        }

        let recent = heuristics::recent_modified(&metadata);
        let head = read_head(&path, 4096).unwrap_or_default();
        let triage = if self.force_deep {
            1.0
        } else {
            ml::triage_score(&path, size, metadata.permissions().mode() & 0o111 != 0, &head, recent)
        };
        let deep = self.force_deep
            || !self.settings.ai_triage
            || (self.settings.ai_triage && triage >= 0.36);

        if deep {
            match heuristics::analyze_file(
                &path,
                &metadata,
                &self.settings,
                &self.engine.db.read(),
                true,
            ) {
                Ok(analysis) => {
                    {
                        let mut p = self.progress.lock();
                        p.files_hashed += 1;
                        p.files_deep += 1;
                        p.bytes_hashed += size;
                        if analysis.severity.is_threat() {
                            p.threats += 1;
                        } else if analysis.severity == Severity::Medium {
                            p.suspects += 1;
                        }
                    }
                    let detection = if analysis.severity >= Severity::Medium {
                        Some(analysis.detection())
                    } else {
                        None
                    };
                    self.engine.cache.lock().insert(
                        path.clone(),
                        CachedEntry {
                            mtime: mtime_of(&metadata),
                            size,
                            epoch: self.epoch,
                            sha256: hex_to_32(&analysis.sha256),
                            sha1: [0u8; 20],
                            md5: hex_to_16(&analysis.md5),
                            severity: analysis.severity,
                            score: analysis.score,
                            name: if analysis.findings.is_empty() {
                                "No threats".into()
                            } else {
                                analysis
                                    .findings
                                    .first()
                                    .map(|f| f.title.clone())
                                    .unwrap_or_else(|| "No threats".into())
                            },
                            engine: analysis
                                .findings
                                .first()
                                .map(|f| f.engine.clone())
                                .unwrap_or_else(|| "Heuristic".into()),
                            category: analysis
                                .findings
                                .first()
                                .map(|f| f.category.clone())
                                .unwrap_or_else(|| "Clean".into()),
                            details: analysis
                                .findings
                                .iter()
                                .take(6)
                                .map(|f| f.detail.clone())
                                .collect(),
                        },
                    );
                    if let Some(mut detection) = detection {
                        annotate_detection(&mut detection);
                        self.detections.lock().push(detection.clone());
                        let _ = self.tx.send(ScanEvent::Detection(Box::new(detection)));
                    }
                }
                Err(e) => {
                    self.log(format!("Scan failed: {} ({e})", path.display()));
                    let mut p = self.progress.lock();
                    p.files_skipped += 1;
                }
            }
        } else {
            match heuristics::quick_hash_check(&path, &self.settings, &self.engine.db.read()) {
                Ok((hashes, found)) => {
                    let mut detection = None;
                    let (severity, name, engine, category, score) = if let Some(meta) = &found {
                        let det = Detection {
                            path: path.clone(),
                            name: format!("Signature: {}", meta.name),
                            severity: Severity::Critical,
                            score: 0.99,
                            engine: meta.engine.to_string(),
                            category: "Known malware".into(),
                            details: vec![format!(
                                "SHA-256 hash {} found in {}.",
                                hashes.sha256_hex(),
                                meta.source
                            )],
                            sha256: hashes.sha256_hex(),
                            size,
                            ai_note: None,
                        };
                        detection = Some(det);
                        (
                            Severity::Critical,
                            format!("Signature: {}", meta.name),
                            meta.engine.to_string(),
                            "Known malware".to_string(),
                            0.99,
                        )
                    } else {
                        (
                            Severity::Info,
                            "No threats".into(),
                            "Signature".into(),
                            "Clean".into(),
                            0.0,
                        )
                    };
                    self.engine.cache.lock().insert(
                        path.clone(),
                        CachedEntry {
                            mtime: mtime_of(&metadata),
                            size,
                            epoch: self.epoch,
                            sha256: hashes.sha256,
                            sha1: hashes.sha1,
                            md5: hashes.md5,
                            severity,
                            score,
                            name,
                            engine,
                            category,
                            details: vec![],
                        },
                    );
                    {
                        let mut p = self.progress.lock();
                        p.files_hashed += 1;
                        p.bytes_hashed += size;
                        if severity.is_threat() {
                            p.threats += 1;
                        }
                    }
                    if let Some(mut det) = detection {
                        annotate_detection(&mut det);
                        self.detections.lock().push(det.clone());
                        let _ = self.tx.send(ScanEvent::Detection(Box::new(det)));
                    }
                }
                Err(e) => {
                    self.log(format!("Cannot read: {} ({e})", path.display()));
                    self.progress.lock().files_skipped += 1;
                }
            }
        }
        self.send_progress(false);
    }
}

fn read_head(path: &Path, n: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut buf = vec![0u8; n];
    let read = f.read(&mut buf)?;
    buf.truncate(read);
    Ok(buf)
}

fn hex_to_32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(v) = hex::decode(s) {
        if v.len() == 32 {
            out.copy_from_slice(&v);
        }
    }
    out
}

fn hex_to_16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    if let Ok(v) = hex::decode(s) {
        if v.len() == 16 {
            out.copy_from_slice(&v);
        }
    }
    out
}

fn annotate_detection(detection: &mut Detection) {
    if detection.severity >= Severity::Medium && detection.ai_note.is_none() {
        detection.ai_note = Some(crate::engine::interpret::note_for_detection(detection));
    }
}

fn cached_to_detection(entry: &CachedEntry, path: &Path) -> Detection {
    let mut details = entry.details.clone();
    if details.is_empty() {
        details.push("Result from the analysis cache (file unchanged).".into());
    }
    Detection {
        path: path.to_path_buf(),
        name: entry.name.clone(),
        severity: entry.severity,
        score: entry.score,
        engine: entry.engine.clone(),
        category: entry.category.clone(),
        details,
        sha256: hex::encode(entry.sha256),
        size: entry.size,
        ai_note: None,
    }
}

pub fn start_scan(
    engine: Arc<Engine>,
    roots: Vec<PathBuf>,
    kind: ScanKind,
    force_deep: bool,
) -> ScanSession {
    let (tx, rx) = unbounded();
    let cancel = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(AtomicBool::new(false));
    let progress = Arc::new(Mutex::new(ScanProgress {
        kind: Some(kind),
        ..Default::default()
    }));
    let detections = Arc::new(Mutex::new(Vec::new()));
    let started = Instant::now();
    let epoch = engine.epoch();
    let settings = engine.settings_snapshot();
    let worker = Arc::new(Worker {
        engine,
        settings,
        tx: tx.clone(),
        progress: progress.clone(),
        detections: detections.clone(),
        cancel: cancel.clone(),
        paused: paused.clone(),
        kind,
        force_deep,
        epoch,
        started,
        events: AtomicU64::new(0),
        errors: AtomicU64::new(0),
    });
    let cancel_thread = cancel.clone();
    thread::spawn(move || {
        let _ = tx.send(ScanEvent::Log(format!(
            "{} started on {} location(s).",
            kind.label(),
            roots.len()
        )));
        let mut files = Vec::new();
        let mut dirs = 0u64;
        for root in &roots {
            if cancel_thread.load(Ordering::Relaxed) {
                break;
            }
            let meta = match fs::symlink_metadata(root) {
                Ok(m) => m,
                Err(e) => {
                    let _ = tx.send(ScanEvent::Log(format!(
                        "Location inaccessible: {} ({e})",
                        root.display()
                    )));
                    continue;
                }
            };
            if meta.is_file() {
                {
                    let mut p = progress.lock();
                    p.files_seen += 1;
                }
                worker.process_file(root.clone());
                continue;
            }
            if !meta.is_dir() {
                continue;
            }
            let walker = WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if e.depth() == 0 {
                        return true;
                    }
                    !worker.settings.is_excluded(e.path())
                });
            for entry in walker.flatten() {
                if cancel_thread.load(Ordering::Relaxed) {
                    break;
                }
                if entry.file_type().is_dir() {
                    dirs += 1;
                    if dirs % 512 == 0 {
                        progress.lock().dirs_seen = dirs;
                    }
                    continue;
                }
                if !entry.file_type().is_file() {
                    continue;
                }
                files.push(entry.path().to_path_buf());
                if files.len() >= 64 {
                    let batch = std::mem::take(&mut files);
                    batch.par_iter().for_each(|p| {
                        let w = worker.clone();
                        let p = p.clone();
                        if catch_unwind(AssertUnwindSafe(|| w.process_file(p))).is_err() {
                            let _ = w.tx.send(ScanEvent::Log(
                                "An internal error interrupted a file scan.".into(),
                            ));
                        }
                    });
                }
            }
            if !files.is_empty() {
                let batch = std::mem::take(&mut files);
                batch.par_iter().for_each(|p| {
                    let w = worker.clone();
                    let p = p.clone();
                    let _ = catch_unwind(AssertUnwindSafe(|| w.process_file(p)));
                });
            }
        }
        // Drain any remaining files (file roots are handled above).
        if !files.is_empty() {
            files.par_iter().for_each(|p| {
                let _ = catch_unwind(AssertUnwindSafe(|| worker.process_file(p.clone())));
            });
        }
        worker.engine.save_cache();
        let elapsed = started.elapsed();
        let cancelled = cancel_thread.load(Ordering::Relaxed);
        let mut p = progress.lock().clone();
        p.dirs_seen = dirs.max(p.dirs_seen);
        p.elapsed = elapsed;
        let stats = ScanStats {
            files_seen: p.files_seen,
            files_hashed: p.files_hashed,
            files_deep: p.files_deep,
            files_skipped: p.files_skipped,
            files_cached: p.files_cached,
            bytes_hashed: p.bytes_hashed,
            dirs_seen: p.dirs_seen,
            threats: p.threats,
            suspects: p.suspects,
            elapsed,
        };
        let dets = detections.lock().clone();
        let report = ScanReport {
            kind,
            roots,
            started: crate::engine::util::now_string(),
            duration_ms: elapsed.as_millis() as u64,
            stats,
            detections: dets,
            cancelled,
        };
        let _ = worker
            .tx
            .send(ScanEvent::Progress(Box::new(p)));
        let _ = worker.tx.send(ScanEvent::Finished(Box::new(report)));
    });
    ScanSession {
        rx,
        cancel,
        paused,
    }
}
