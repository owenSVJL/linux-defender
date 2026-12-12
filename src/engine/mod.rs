pub mod cache;
pub mod database;
pub mod heuristics;
pub mod interpret;
pub mod ml;
pub mod quarantine;
pub mod web;
pub mod sandbox;
pub mod scanner;
pub mod settings;
pub mod signature;
pub mod types;
pub mod util;
pub mod vpn;

use crate::engine::cache::HashCache;
use crate::engine::settings::{db_dir, ensure_dirs, Settings};
use crate::engine::signature::SignatureDb;
use crate::engine::types::{DbProgress, DbStatus};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

pub struct Engine {
    pub settings: RwLock<Settings>,
    pub db: RwLock<SignatureDb>,
    pub db_status: RwLock<DbStatus>,
    pub cache: Mutex<HashCache>,
    pub db_epoch: AtomicU64,
    loading: AtomicBool,
    pub db_dir: PathBuf,
}

impl Engine {
    pub fn new() -> Arc<Self> {
        let _ = ensure_dirs();
        let settings = Settings::load();
        let cache = HashCache::load();
        Arc::new(Self {
            settings: RwLock::new(settings),
            db: RwLock::new(SignatureDb::new()),
            db_status: RwLock::new(DbStatus {
                loading: true,
                message: "Initializing engine…".into(),
                directory: db_dir().display().to_string(),
                ..Default::default()
            }),
            cache: Mutex::new(cache),
            db_epoch: AtomicU64::new(0),
            loading: AtomicBool::new(false),
            db_dir: db_dir(),
        })
    }

    pub fn load_databases(&self) {
        if self
            .loading
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        {
            let mut status = self.db_status.write();
            status.loading = true;
            status.progress = 0.0;
            status.message = "Loading signature databases…".into();
        }
        let (mut db, files, bytes, errors) = database::load_database(&self.db_dir, |p: DbProgress| {
            let mut status = self.db_status.write();
            status.progress = p.progress;
            status.files_loaded = p.files_done;
            status.hash_signatures = p.signals;
            if !p.current_file.is_empty() {
                status.message = format!("Loading: {}", p.current_file);
            }
        });
        // Never flag our own executable: its binary embeds the heuristic
        // dictionaries and would otherwise match itself as ransomware.
        if let Ok(exe) = std::env::current_exe() {
            if let Ok(data) = std::fs::read(&exe) {
                use sha2::Digest;
                db.add_trusted_hex(&hex::encode(sha2::Sha256::digest(&data)));
            }
        }
        let token = fingerprint(&db, bytes);
        let hashes = db.total_hashes();
        let patterns = db.patterns.len();
        let logical = db.logical.len();
        let trusted = db.trusted_count();
        *self.db.write() = db;
        self.db_epoch.store(token, Ordering::SeqCst);
        self.cache.lock().invalidate_epoch(token);
        let now = crate::engine::util::now_string();
        {
            let mut status = self.db_status.write();
            status.loading = false;
            status.files_loaded = files;
            status.hash_signatures = hashes;
            status.pattern_signatures = patterns;
            status.logical_signatures = logical;
            status.trusted_hashes = trusted;
            status.errors = errors;
            status.source_bytes = bytes;
            status.last_loaded = now;
            status.progress = 1.0;
            status.message = if hashes + patterns + logical > 0 {
                "Protection active — databases loaded".into()
            } else {
                "Heuristic protection active — no signatures".into()
            };
        }
        self.loading.store(false, Ordering::SeqCst);
    }

    pub fn reload_databases(&self) {
        self.load_databases();
    }

    pub fn save_cache(&self) {
        self.cache.lock().save();
    }

    pub fn epoch(&self) -> u64 {
        self.db_epoch.load(Ordering::SeqCst)
    }

    pub fn database_counts(&self) -> (usize, usize, usize) {
        let db = self.db.read();
        (db.total_hashes(), db.patterns.len(), db.logical.len())
    }

    pub fn set_settings(&self, settings: Settings) {
        *self.settings.write() = settings;
    }

    pub fn settings_snapshot(&self) -> Settings {
        self.settings.read().clone()
    }
}

/// Bump when the analysis/matching algorithm changes so that legacy cache
/// entries from an older engine can never resurface as stale detections.
const CACHE_ALGO_REVISION: u64 = 3;

fn fingerprint(db: &SignatureDb, bytes: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(CACHE_ALGO_REVISION.to_le_bytes());
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(db.total_hashes().to_le_bytes());
    h.update(db.patterns.len().to_le_bytes());
    h.update(db.logical.len().to_le_bytes());
    h.update(bytes.to_le_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(out)
}
