use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct SigMeta {
    pub name: Arc<str>,
    pub source: Arc<str>,
    pub engine: &'static str,
}

impl SigMeta {
    pub fn new(name: &str, source: &str, engine: &'static str) -> Arc<Self> {
        Arc::new(SigMeta {
            name: Arc::from(name),
            source: Arc::from(source),
            engine,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    Any,
    Absolute(usize),
    FromEnd(usize),
    /// ClamAV entry-point relative offset. Requires a PE entry point and is
    /// not evaluated yet, so these signatures never produce a false match.
    Entry(usize),
    /// Section-relative or otherwise unsupported offset syntax.
    Unsupported,
}

#[derive(Clone, Debug)]
pub struct BytePattern {
    pub bytes: Vec<u8>,
    pub mask: Vec<u8>,
}

impl BytePattern {
    pub fn parse_hex(raw: &str) -> Option<Self> {
        let mut cleaned = String::with_capacity(raw.len());
        for ch in raw.chars() {
            if !ch.is_whitespace() {
                cleaned.push(ch);
            }
        }
        if cleaned.is_empty()
            || cleaned.contains('*')
            || cleaned.contains('{')
            || cleaned.contains('}')
            || cleaned.contains('(')
            || cleaned.contains(')')
            || cleaned.contains('|')
            || cleaned.contains('[')
            || cleaned.contains(']')
        {
            return None;
        }
        let chars: Vec<char> = cleaned.chars().collect();
        if chars.len() % 2 != 0 {
            return None;
        }
        let mut bytes = Vec::with_capacity(chars.len() / 2);
        let mut mask = Vec::with_capacity(chars.len() / 2);
        for pair in chars.chunks(2) {
            let hi = pair[0];
            let lo = pair[1];
            let (b, m) = match (hi == '?', lo == '?') {
                (true, true) => (0u8, 0u8),
                (true, false) => (lo.to_digit(16)? as u8, 0x0f),
                (false, true) => ((hi.to_digit(16)? as u8) << 4, 0xf0),
                (false, false) => ((hi.to_digit(16)? as u8) << 4 | lo.to_digit(16)? as u8, 0xff),
            };
            bytes.push(b);
            mask.push(m);
        }
        if bytes.is_empty() {
            None
        } else {
            Some(BytePattern { bytes, mask })
        }
    }

    #[inline]
    pub fn matches_at(&self, data: &[u8], pos: usize) -> bool {
        if pos + self.bytes.len() > data.len() {
            return false;
        }
        for i in 0..self.bytes.len() {
            if data[pos + i] & self.mask[i] != self.bytes[i] {
                return false;
            }
        }
        true
    }

    pub fn find_in(&self, data: &[u8], range: std::ops::Range<usize>) -> bool {
        let start = range.start.min(data.len());
        let end = range.end.min(data.len());
        if end < start || self.bytes.len() > end - start {
            return false;
        }
        let last = end - self.bytes.len();
        // Fast path: fully concrete first byte.
        if self.mask[0] == 0xff && self.bytes.len() >= 2 {
            for i in start..=last {
                if data[i] == self.bytes[0] && self.matches_at(data, i) {
                    return true;
                }
            }
        } else {
            for i in start..=last {
                if self.matches_at(data, i) {
                    return true;
                }
            }
        }
        false
    }

    pub fn find_anchored(&self, data: &[u8], anchor: Anchor) -> bool {
        match anchor {
            Anchor::Any => self.find_in(data, 0..data.len()),
            Anchor::Absolute(off) => self.matches_at(data, off),
            Anchor::FromEnd(n) => {
                if data.len() >= n {
                    self.matches_at(data, data.len() - n)
                } else {
                    false
                }
            }
            Anchor::Entry(_) | Anchor::Unsupported => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PatternSig {
    pub meta: Arc<SigMeta>,
    pub pattern: BytePattern,
    pub anchor: Anchor,
    pub target: u8,
}

#[derive(Clone, Debug)]
pub struct LogicalSig {
    pub meta: Arc<SigMeta>,
    pub target: u8,
    pub subsigs: Vec<(BytePattern, Anchor)>,
    pub expr: Option<String>,
}

/// One hash signature. ClamAV stores the exact file size in `.hdb`/`.hsb`
/// lines; honouring it prevents an empty-file hash (for instance) from
/// matching unrelated zero-length files.
pub struct HashSig {
    pub meta: Arc<SigMeta>,
    /// Expected file size, or 0 when the source format has no size column.
    pub size: u64,
}

#[derive(Default)]
pub struct SignatureDb {
    pub sha256: HashMap<[u8; 32], HashSig>,
    pub sha1: HashMap<[u8; 20], HashSig>,
    pub md5: HashMap<[u8; 16], HashSig>,
    trusted_sha256: HashSet<[u8; 32]>,
    trusted_sha1: HashSet<[u8; 20]>,
    trusted_md5: HashSet<[u8; 16]>,
    pub patterns: Vec<PatternSig>,
    pub logical: Vec<LogicalSig>,
    pub sources: usize,
    pub errors: usize,
    pub bytes: u64,
    /// 65536 buckets keyed by the first two concrete bytes.
    pattern_index: Vec<Vec<u32>>,
    loose_patterns: Vec<u32>,
    anchored_patterns: Vec<u32>,
}

impl std::fmt::Debug for SignatureDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureDb")
            .field("sha256", &self.sha256.len())
            .field("sha1", &self.sha1.len())
            .field("md5", &self.md5.len())
            .field("patterns", &self.patterns.len())
            .field("logical", &self.logical.len())
            .finish()
    }
}

impl SignatureDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn total_hashes(&self) -> usize {
        self.sha256.len() + self.sha1.len() + self.md5.len()
    }

    pub fn trusted_count(&self) -> usize {
        self.trusted_sha256.len() + self.trusted_sha1.len() + self.trusted_md5.len()
    }

    pub fn add_hash_hex(&mut self, hash: &str, display_name: &str, source: &str) -> bool {
        self.add_hash_hex_sized(hash, display_name, source, 0)
    }

    pub fn add_hash_hex_sized(
        &mut self,
        hash: &str,
        display_name: &str,
        source: &str,
        size: u64,
    ) -> bool {
        let h = hash.trim();
        if !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        let bytes = match hex::decode(h) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let meta = SigMeta::new(display_name, source, "Signature database");
        let entry = HashSig { meta, size };
        // A full hash collision between two different sizes is essentially
        // impossible; if a feed repeats a hash, keep the first definition.
        match bytes.len() {
            32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                self.sha256.entry(key).or_insert(entry).meta.name.len() > 0
            }
            20 => {
                let mut key = [0u8; 20];
                key.copy_from_slice(&bytes);
                self.sha1.entry(key).or_insert(entry).meta.name.len() > 0
            }
            16 => {
                let mut key = [0u8; 16];
                key.copy_from_slice(&bytes);
                self.md5.entry(key).or_insert(entry).meta.name.len() > 0
            }
            _ => false,
        }
    }

    pub fn add_trusted_hex(&mut self, hash: &str) -> bool {
        let Ok(bytes) = hex::decode(hash.trim()) else {
            return false;
        };
        match bytes.len() {
            32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                self.trusted_sha256.insert(key);
                true
            }
            20 => {
                let mut key = [0u8; 20];
                key.copy_from_slice(&bytes);
                self.trusted_sha1.insert(key);
                true
            }
            16 => {
                let mut key = [0u8; 16];
                key.copy_from_slice(&bytes);
                self.trusted_md5.insert(key);
                true
            }
            _ => false,
        }
    }

    pub fn add_hash_file_line(&mut self, line: &str, source: &str, ext: &str) -> bool {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        let parts: Vec<&str> = line.splitn(3, ':').collect();
        if parts.is_empty() {
            return false;
        }
        let hash = parts[0].trim();
        let size = parts
            .get(1)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let name = if parts.len() >= 3 && !parts[2].trim().is_empty() {
            parts[2].trim()
        } else if parts.len() >= 2 && !parts[1].trim().is_empty() && !parts[1].chars().all(|c| c.is_ascii_digit()) {
            parts[1].trim()
        } else {
            "Malware"
        };
        let name = match ext {
            "hdb" | "hsb" | "msb" | "mdb" | "fp" => name,
            _ => name,
        };
        self.add_hash_hex_sized(hash, name, source, size)
    }

    pub fn add_ndb_line(&mut self, line: &str, source: &str, target: u8) -> bool {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        let parts: Vec<&str> = line.splitn(5, ':').collect();
        if parts.len() < 4 {
            return false;
        }
        let name = parts[0].trim();
        let target_field = parts[1].trim();
        let offset_field = parts[2].trim();
        let hexsig = parts[3].trim();
        if name.is_empty() {
            return false;
        }
        let Some(pattern) = BytePattern::parse_hex(hexsig) else {
            return false;
        };
        let target = target_field
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(target);
        let anchor = parse_offset(offset_field);
        let meta = SigMeta::new(name, source, "Signature database");
        self.patterns.push(PatternSig {
            meta,
            pattern,
            anchor,
            target,
        });
        true
    }

    pub fn add_ldb_line(&mut self, line: &str, source: &str, target: u8) -> bool {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        let parts: Vec<&str> = line.split(';').collect();
        // ClamAV LDB: name;target;expression;subsig1[;subsig2…]
        if parts.len() < 4 {
            return false;
        }
        let name = parts[0].trim();
        if name.is_empty() {
            return false;
        }
        let target = parts[1]
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(target);
        let expr_raw = parts[2].trim();
        let subsig_parts = &parts[3..];
        let mut subsigs = Vec::new();
        for raw in subsig_parts {
            if raw.trim().is_empty() {
                continue;
            }
            let fields: Vec<&str> = raw.split(':').collect();
            if fields.len() < 2 {
                return false;
            }
            let offset_field = fields[0];
            let hexsig = fields[1];
            let Some(pattern) = BytePattern::parse_hex(hexsig) else {
                return false;
            };
            subsigs.push((pattern, parse_offset(offset_field)));
        }
        if subsigs.is_empty() {
            return false;
        }
        let expr = if expr_raw.is_empty() || expr_raw == "0" {
            None
        } else {
            Some(expr_raw.to_string())
        };
        let meta = SigMeta::new(name, source, "Signature database");
        self.logical.push(LogicalSig {
            meta,
            target,
            subsigs,
            expr,
        });
        true
    }

    pub fn add_pattern_object(&mut self, meta: Arc<SigMeta>, pattern: BytePattern, target: u8) {
        self.patterns.push(PatternSig {
            meta,
            pattern,
            anchor: Anchor::Any,
            target,
        });
    }

    pub fn seal(&mut self) {
        self.pattern_index = (0..65536).map(|_| Vec::new()).collect();
        self.loose_patterns.clear();
        self.anchored_patterns.clear();
        for (i, p) in self.patterns.iter().enumerate() {
            if p.anchor != Anchor::Any {
                self.anchored_patterns.push(i as u32);
            } else if p.pattern.bytes.len() >= 2
                && p.pattern.mask[0] == 0xff
                && p.pattern.mask[1] == 0xff
            {
                let key = ((p.pattern.bytes[0] as usize) << 8) | p.pattern.bytes[1] as usize;
                self.pattern_index[key].push(i as u32);
            } else {
                self.loose_patterns.push(i as u32);
            }
        }
        // A pathological database with millions of context-free patterns would
        // melt the CPU. Keep the most useful subset.
        if self.loose_patterns.len() > 8192 {
            self.loose_patterns.truncate(8192);
        }
    }

    pub fn is_trusted(&self, sha256: &[u8; 32], sha1: &[u8; 20], md5: &[u8; 16]) -> bool {
        self.trusted_sha256.contains(sha256)
            || self.trusted_sha1.contains(sha1)
            || self.trusted_md5.contains(md5)
    }

    pub fn check_hashes(
        &self,
        sha256: &[u8; 32],
        sha1: &[u8; 20],
        md5: &[u8; 16],
        size: u64,
    ) -> Option<Arc<SigMeta>> {
        if self.is_trusted(sha256, sha1, md5) {
            return None;
        }
        fn pick(
            map: &HashMap<[u8; 32], HashSig>,
            key: &[u8; 32],
            size: u64,
        ) -> Option<Arc<SigMeta>> {
            map.get(key)
                .filter(|e| e.size == 0 || e.size == size)
                .map(|e| e.meta.clone())
        }
        fn pick20(
            map: &HashMap<[u8; 20], HashSig>,
            key: &[u8; 20],
            size: u64,
        ) -> Option<Arc<SigMeta>> {
            map.get(key)
                .filter(|e| e.size == 0 || e.size == size)
                .map(|e| e.meta.clone())
        }
        fn pick16(
            map: &HashMap<[u8; 16], HashSig>,
            key: &[u8; 16],
            size: u64,
        ) -> Option<Arc<SigMeta>> {
            map.get(key)
                .filter(|e| e.size == 0 || e.size == size)
                .map(|e| e.meta.clone())
        }
        pick(&self.sha256, sha256, size)
            .or_else(|| pick20(&self.sha1, sha1, size))
            .or_else(|| pick16(&self.md5, md5, size))
    }

    pub fn check_patterns(&self, data: &[u8], target_type: u8) -> Option<Arc<SigMeta>> {
        if self.patterns.is_empty() || data.len() < 4 {
            return None;
        }
        let limit = data.len().min(8 * 1024 * 1024);
        let data = &data[..limit];
        // Fixed two-byte prefix index.
        if !self.pattern_index.is_empty() {
            for i in 0..data.len().saturating_sub(1) {
                let key = ((data[i] as usize) << 8) | data[i + 1] as usize;
                let bucket = &self.pattern_index[key];
                if bucket.is_empty() {
                    continue;
                }
                for idx in bucket {
                    let p = &self.patterns[*idx as usize];
                    if (p.target == 0 || p.target == target_type)
                        && p.pattern.matches_at(data, i)
                    {
                        return Some(p.meta.clone());
                    }
                }
            }
        }
        for idx in &self.anchored_patterns {
            let p = &self.patterns[*idx as usize];
            if (p.target == 0 || p.target == target_type)
                && p.pattern.find_anchored(data, p.anchor)
            {
                return Some(p.meta.clone());
            }
        }
        for idx in &self.loose_patterns {
            let p = &self.patterns[*idx as usize];
            if (p.target == 0 || p.target == target_type)
                && p.pattern.find_in(data, 0..data.len())
            {
                return Some(p.meta.clone());
            }
        }
        // Logical signatures (ClamAV .ldb), with a bounded subset.
        for sig in self.logical.iter().take(20_000) {
            if sig.target != 0 && sig.target != target_type {
                continue;
            }
            // Short context-free subsignatures are prone to false positives.
            if sig
                .subsigs
                .iter()
                .any(|(pat, anchor)| *anchor == Anchor::Any && pat.bytes.len() < 4)
            {
                continue;
            }
            let vals: Vec<bool> = sig
                .subsigs
                .iter()
                .map(|(pat, anchor)| pat.find_anchored(data, *anchor))
                .collect();
            let matched = match &sig.expr {
                Some(expr) => eval_expr(expr, &vals),
                None => vals.iter().all(|v| *v),
            };
            if matched {
                return Some(sig.meta.clone());
            }
        }
        None
    }

    pub fn signature_count(&self) -> usize {
        self.total_hashes() + self.patterns.len() + self.logical.len()
    }
}

fn parse_offset(s: &str) -> Anchor {
    let s = s.trim();
    if s.is_empty() || s == "*" {
        return Anchor::Any;
    }
    if let Some(rest) = s.strip_prefix("EOF-") {
        if let Ok(n) = rest.parse::<usize>() {
            return Anchor::FromEnd(n);
        }
    }
    if let Some(rest) = s.strip_prefix("EP+") {
        return rest
            .parse::<usize>()
            .map(Anchor::Entry)
            .unwrap_or(Anchor::Unsupported);
    }
    if let Ok(n) = s.parse::<usize>() {
        return Anchor::Absolute(n);
    }
    // Section-relative (S0+, SL+, SE…) and other advanced offsets need the
    // full ClamAV matcher; never fall back to "any offset".
    Anchor::Unsupported
}

/// Recursive descent evaluator for ClamAV logical signature expressions:
/// `0&1&2`, `(0|1)&!2`, etc.
pub fn eval_expr(expr: &str, values: &[bool]) -> bool {
    let chars: Vec<char> = expr.chars().filter(|c| !c.is_whitespace()).collect();
    let mut pos = 0;
    let result = parse_or(&chars, &mut pos, values);
    result.unwrap_or(false)
}

fn parse_or(chars: &[char], pos: &mut usize, values: &[bool]) -> Option<bool> {
    let mut left = parse_and(chars, pos, values)?;
    while *pos < chars.len() && chars[*pos] == '|' {
        *pos += 1;
        let right = parse_and(chars, pos, values)?;
        left = left || right;
    }
    Some(left)
}

fn parse_and(chars: &[char], pos: &mut usize, values: &[bool]) -> Option<bool> {
    let mut left = parse_unary(chars, pos, values)?;
    while *pos < chars.len() && chars[*pos] == '&' {
        *pos += 1;
        let right = parse_unary(chars, pos, values)?;
        left = left && right;
    }
    Some(left)
}

fn parse_unary(chars: &[char], pos: &mut usize, values: &[bool]) -> Option<bool> {
    if *pos >= chars.len() {
        return None;
    }
    match chars[*pos] {
        '!' => {
            *pos += 1;
            Some(!parse_unary(chars, pos, values)?)
        }
        '(' => {
            *pos += 1;
            let v = parse_or(chars, pos, values)?;
            if *pos < chars.len() && chars[*pos] == ')' {
                *pos += 1;
                Some(v)
            } else {
                None
            }
        }
        c if c.is_ascii_digit() => {
            let start = *pos;
            while *pos < chars.len() && chars[*pos].is_ascii_digit() {
                *pos += 1;
            }
            let s: String = chars[start..*pos].iter().collect();
            let idx = s.parse::<usize>().ok()?;
            Some(values.get(idx).copied().unwrap_or(false))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_and_wildcards() {
        let p = BytePattern::parse_hex("dead??beef").unwrap();
        assert!(p.find_in(&[0, 0xde, 0xad, 0x12, 0xbe, 0xef], 0..6));
        assert!(!p.find_in(&[0, 0xde, 0xad, 0x12, 0xbe, 0xee], 0..6));
    }

    #[test]
    fn expressions() {
        assert!(eval_expr("0&1", &[true, true]));
        assert!(!eval_expr("0&1", &[true, false]));
        assert!(eval_expr("(0|1)&!2", &[false, true, false]));
    }

    #[test]
    fn hash_size_is_enforced() {
        let mut db = SignatureDb::new();
        // MD5 of an empty file, published with a non-zero size by ClamAV.
        assert!(db.add_hash_file_line(
            "d41d8cd98f00b204e9800998ecf8427e:2257426:Empty.Test",
            "test",
            "hsb"
        ));
        let sha256 = [0u8; 32];
        let sha1 = [0u8; 20];
        let empty_md5 = hex::decode("d41d8cd98f00b204e9800998ecf8427e").unwrap();
        let mut md5 = [0u8; 16];
        md5.copy_from_slice(&empty_md5);
        assert!(db.check_hashes(&sha256, &sha1, &md5, 0).is_none());
        assert!(db.check_hashes(&sha256, &sha1, &md5, 2257426).is_some());
    }
}
