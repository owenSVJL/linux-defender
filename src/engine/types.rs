use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Information",
            Severity::Low => "Low",
            Severity::Medium => "Suspect",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }

    pub fn from_score(score: f32) -> Self {
        if score >= 0.92 {
            Severity::Critical
        } else if score >= 0.78 {
            Severity::High
        } else if score >= 0.52 {
            Severity::Medium
        } else if score >= 0.25 {
            Severity::Low
        } else {
            Severity::Info
        }
    }

    pub fn is_threat(self) -> bool {
        self >= Severity::High
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Detection {
    pub path: PathBuf,
    pub name: String,
    pub severity: Severity,
    pub score: f32,
    pub engine: String,
    pub category: String,
    pub details: Vec<String>,
    pub sha256: String,
    pub size: u64,
    /// Quick local AI-style interpretation (filled asynchronously for suspects).
    #[serde(default)]
    pub ai_note: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub files_seen: u64,
    pub files_hashed: u64,
    pub files_deep: u64,
    pub files_skipped: u64,
    pub files_cached: u64,
    pub bytes_hashed: u64,
    pub dirs_seen: u64,
    pub threats: u64,
    pub suspects: u64,
    pub elapsed: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanKind {
    Quick,
    Full,
    Custom,
    File,
    Folder,
}

impl ScanKind {
    pub fn label(self) -> &'static str {
        match self {
            ScanKind::Quick => "Quick scan",
            ScanKind::Full => "Full scan",
            ScanKind::Custom => "Custom scan",
            ScanKind::File => "File scan",
            ScanKind::Folder => "Folder scan",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanReport {
    pub kind: ScanKind,
    pub roots: Vec<PathBuf>,
    pub started: String,
    pub duration_ms: u64,
    pub stats: ScanStats,
    pub detections: Vec<Detection>,
    pub cancelled: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ScanProgress {
    pub kind: Option<ScanKind>,
    pub current: String,
    pub files_seen: u64,
    pub files_hashed: u64,
    pub files_deep: u64,
    pub files_skipped: u64,
    pub files_cached: u64,
    pub bytes_hashed: u64,
    pub dirs_seen: u64,
    pub threats: u64,
    pub suspects: u64,
    pub elapsed: Duration,
    pub paused: bool,
}

#[derive(Clone, Debug)]
pub enum ScanEvent {
    Progress(Box<ScanProgress>),
    Detection(Box<Detection>),
    /// Asynchronous AI-style note for an already-reported suspicious detection.
    DetectionNote {
        path: PathBuf,
        sha256: String,
        note: String,
    },
    Log(String),
    Finished(Box<ScanReport>),
    Failed(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub title: String,
    pub detail: String,
    pub weight: f32,
    pub engine: String,
    pub category: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ElfInfo {
    pub class: String,
    pub machine: String,
    pub static_linked: bool,
    pub stripped: bool,
    pub has_wx: bool,
    pub interpreter: Option<String>,
    pub sections: usize,
    pub imports: Vec<String>,
    pub max_section_entropy: f32,
    pub packed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct PeInfo {
    pub machine: String,
    pub sections: usize,
    pub imports: Vec<String>,
    pub max_section_entropy: f32,
    pub overlay: bool,
    pub packed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileAnalysis {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub md5: String,
    pub magic: String,
    pub kind: String,
    pub score: f32,
    pub ml_score: f32,
    pub severity: Severity,
    pub findings: Vec<Finding>,
    pub top_features: Vec<(String, f32)>,
    pub strings: Vec<String>,
    pub elf: Option<ElfInfo>,
    pub pe: Option<PeInfo>,
    pub executable: bool,
    pub sandboxable: bool,
    pub shebang: Option<String>,
    pub error: Option<String>,
}

impl FileAnalysis {
    pub fn is_threat(&self) -> bool {
        self.severity.is_threat()
    }

    pub fn detection(&self) -> Detection {
        let best = self
            .findings
            .iter()
            .max_by(|a, b| a.weight.total_cmp(&b.weight));
        let name = best
            .map(|f| f.title.clone())
            .unwrap_or_else(|| "Suspicious file".to_string());
        let engine = best
            .map(|f| f.engine.clone())
            .unwrap_or_else(|| "Heuristic".to_string());
        let category = best
            .map(|f| f.category.clone())
            .unwrap_or_else(|| "Suspect".to_string());
        Detection {
            path: self.path.clone(),
            name,
            severity: self.severity,
            score: self.score,
            engine,
            category,
            details: self.findings.iter().map(|f| f.detail.clone()).collect(),
            sha256: self.sha256.clone(),
            size: self.size,
            ai_note: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantineMeta {
    pub id: String,
    pub original_path: PathBuf,
    pub name: String,
    pub severity: Severity,
    pub sha256: String,
    pub size: u64,
    pub quarantined_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub meta: QuarantineMeta,
    pub stored_file: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DbStatus {
    pub loading: bool,
    pub files_loaded: usize,
    pub hash_signatures: usize,
    pub pattern_signatures: usize,
    pub logical_signatures: usize,
    pub trusted_hashes: usize,
    pub errors: usize,
    pub source_bytes: u64,
    pub last_loaded: String,
    pub directory: String,
    pub message: String,
    pub progress: f32,
}

#[derive(Clone, Debug, Default)]
pub struct DbProgress {
    pub current_file: String,
    pub files_done: usize,
    pub signals: usize,
    pub progress: f32,
}
