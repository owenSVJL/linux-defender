use crate::engine::settings::{data_dir, ensure_dirs};
use crate::engine::types::{QuarantineEntry, QuarantineMeta, Severity};
use anyhow::{anyhow, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Default)]
struct Index {
    entries: Vec<QuarantineEntry>,
}

pub struct Quarantine {
    pub dir: PathBuf,
    entries: Vec<QuarantineEntry>,
}

impl Quarantine {
    pub fn open() -> Result<Self> {
        ensure_dirs()?;
        let dir = data_dir().join("quarantine");
        fs::create_dir_all(&dir)?;
        let mut q = Self {
            dir,
            entries: Vec::new(),
        };
        q.load_index();
        Ok(q)
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join(".key")
    }

    fn key(&self) -> Result<[u8; 32]> {
        let path = self.key_path();
        if path.exists() {
            let bytes = fs::read(&path)?;
            if bytes.len() != 32 {
                return Err(anyhow!("corrupted quarantine key"));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?;
        f.write_all(&key)?;
        let mut perms = f.metadata()?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&path, perms)?;
        Ok(key)
    }

    fn load_index(&mut self) {
        let path = self.dir.join("index.json");
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(index) = serde_json::from_str::<Index>(&text) {
                self.entries = index.entries;
            }
        }
    }

    fn save_index(&self) -> Result<()> {
        let path = self.dir.join("index.json");
        let tmp = path.with_extension("json.tmp");
        let text = serde_json::to_vec_pretty(&Index {
            entries: self.entries.clone(),
        })?;
        fs::write(&tmp, text)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn entries(&self) -> &[QuarantineEntry] {
        &self.entries
    }

    pub fn quarantine(&mut self, path: &Path, detection: &crate::engine::types::Detection) -> Result<QuarantineEntry> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(anyhow!("only files can be quarantined"));
        }
        let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let key = self.key()?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let encrypted = cipher
            .encrypt(nonce, data.as_ref())
            .map_err(|_| anyhow!("encryption failed"))?;
        let id = random_id();
        let stored = self.dir.join(format!("{id}.q"));
        let mut out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&stored)?;
        let mut perms = out.metadata()?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&stored, perms)?;
        out.write_all(&nonce_bytes)?;
        out.write_all(&encrypted)?;
        out.sync_all()?;
        let entry = QuarantineEntry {
            meta: QuarantineMeta {
                id: id.clone(),
                original_path: path.to_path_buf(),
                name: detection.name.clone(),
                severity: detection.severity,
                sha256: detection.sha256.clone(),
                size: data.len() as u64,
                quarantined_at: crate::engine::util::now_string(),
            },
            stored_file: stored.file_name().unwrap().to_string_lossy().to_string(),
        };
        // Remove the original only after the encrypted copy is safely on disk.
        if let Err(e) = fs::remove_file(path) {
            let _ = fs::remove_file(&stored);
            return Err(anyhow!("encryption succeeded but deletion failed: {e}"));
        }
        self.entries.insert(0, entry.clone());
        self.save_index()?;
        Ok(entry)
    }

    pub fn restore(&mut self, id: &str) -> Result<PathBuf> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.meta.id == id)
            .ok_or_else(|| anyhow!("item not found"))?;
        let entry = self.entries[idx].clone();
        let stored = self.dir.join(&entry.stored_file);
        let data = fs::read(&stored)?;
        if data.len() < 13 {
            return Err(anyhow!("corrupted quarantine file"));
        }
        let (nonce, ciphertext) = data.split_at(12);
        let key = self.key()?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let plain = cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map_err(|_| anyhow!("decryption failed (invalid key)"))?;
        let mut target = entry.meta.original_path.clone();
        if target.exists() {
            let name = target
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".into());
            target.set_file_name(format!("{name}.restored"));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, plain)?;
        fs::remove_file(&stored)?;
        self.entries.remove(idx);
        self.save_index()?;
        Ok(target)
    }

    pub fn delete(&mut self, id: &str) -> Result<()> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.meta.id == id)
            .ok_or_else(|| anyhow!("item not found"))?;
        let stored = self.dir.join(&self.entries[idx].stored_file);
        let _ = fs::remove_file(stored);
        self.entries.remove(idx);
        self.save_index()?;
        Ok(())
    }

    pub fn delete_all(&mut self) -> Result<()> {
        for entry in self.entries.drain(..) {
            let _ = fs::remove_file(self.dir.join(entry.stored_file));
        }
        self.save_index()
    }
}

fn random_id() -> String {
    let mut bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{}-{}", chrono::Local::now().format("%Y%m%d%H%M%S"), hex::encode(bytes))
}

pub fn severity_help(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical threat",
        Severity::High => "High threat",
        Severity::Medium => "Suspicious file",
        Severity::Low => "Low risk",
        Severity::Info => "Information",
    }
}
