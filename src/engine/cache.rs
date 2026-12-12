use crate::engine::settings::data_dir;
use crate::engine::types::Severity;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedEntry {
    pub mtime: u64,
    pub size: u64,
    pub epoch: u64,
    pub sha256: [u8; 32],
    pub sha1: [u8; 20],
    pub md5: [u8; 16],
    pub severity: Severity,
    pub score: f32,
    pub name: String,
    pub engine: String,
    pub category: String,
    pub details: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct HashCache {
    pub entries: HashMap<PathBuf, CachedEntry>,
    #[serde(skip)]
    pub dirty: bool,
}

pub fn mtime_of(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

impl HashCache {
    pub fn load() -> Self {
        let path = data_dir().join("cache.bin");
        let Ok(bytes) = std::fs::read(&path) else {
            return Self::default();
        };
        bincode::deserialize(&bytes).unwrap_or_default()
    }

    pub fn save(&mut self) {
        if !self.dirty {
            return;
        }
        // Keep cache bounded. Drop the oldest half when it gets too large.
        if self.entries.len() > 600_000 {
            let keep: Vec<PathBuf> = self.entries.keys().take(300_000).cloned().collect();
            for k in keep {
                self.entries.remove(&k);
            }
        }
        let path = data_dir().join("cache.bin");
        let tmp = path.with_extension("bin.tmp");
        if let Ok(bytes) = bincode::serialize(self) {
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
        self.dirty = false;
    }

    pub fn get_fresh(&self, path: &Path, metadata: &std::fs::Metadata, epoch: u64) -> Option<&CachedEntry> {
        let entry = self.entries.get(path)?;
        if entry.size == metadata.len() && entry.mtime == mtime_of(metadata) && entry.epoch == epoch {
            Some(entry)
        } else {
            None
        }
    }

    pub fn insert(&mut self, path: PathBuf, entry: CachedEntry) {
        self.entries.insert(path, entry);
        self.dirty = true;
    }

    pub fn invalidate_epoch(&mut self, epoch: u64) {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.epoch == epoch);
        if self.entries.len() != before {
            self.dirty = true;
        }
    }
}
