//! Versioned JSONL hash & carve fingerprint cache.
//! Format-compatible with Go's `.gamecrack-cache.jsonl` (`CURRENT_VERSION = 6`).

use crate::model::{FileResult, Finding};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::RwLock;

pub const CURRENT_VERSION: i32 = 6;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Entry {
    pub sha256: String,
    #[serde(rename = "v", default, skip_serializing_if = "is_zero_i32")]
    pub version: i32,
    pub score: i32,
    pub verdict: String,
    #[serde(rename = "type", default, skip_serializing_if = "String::is_empty")]
    pub file_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub imphash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub packer: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub signed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature_status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub online: String,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

struct CacheInner {
    entries: HashMap<String, Entry>,
    writer: Option<BufWriter<File>>,
    dirty: bool,
}

pub struct Cache {
    inner: RwLock<CacheInner>,
}

impl Cache {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let mut entries = HashMap::new();
        if let Ok(f) = File::open(path) {
            let reader = BufReader::with_capacity(256 * 1024, f);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(e) = serde_json::from_str::<Entry>(&line) {
                    if !e.sha256.is_empty() {
                        entries.insert(e.sha256.clone(), e);
                    }
                }
            }
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let w = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            inner: RwLock::new(CacheInner {
                entries,
                writer: Some(BufWriter::new(w)),
                dirty: false,
            }),
        })
    }

    pub fn get(&self, key: &str) -> Option<Entry> {
        self.inner.read().ok()?.entries.get(key).cloned()
    }

    pub fn put(&self, sha: &str, score: i32, verdict: &str) {
        self.put_online(sha, score, verdict, "");
    }

    pub fn put_online(&self, sha: &str, score: i32, verdict: &str, online_json: &str) {
        self.put_entry(Entry {
            sha256: sha.to_string(),
            version: CURRENT_VERSION,
            score,
            verdict: verdict.to_string(),
            online: online_json.to_string(),
            ..Default::default()
        });
    }

    pub fn put_full(&self, key: &str, res: &FileResult, online_json: &str) {
        self.put_entry(Entry {
            sha256: key.to_string(),
            version: CURRENT_VERSION,
            score: res.score,
            verdict: res.verdict.as_str().to_string(),
            file_type: res.file_type.clone(),
            imphash: res.imphash.clone(),
            packer: res.packer.clone(),
            signed: res.signed,
            signer: res.signer.clone(),
            signature_status: res.signature_status.clone(),
            findings: res.findings.clone(),
            online: online_json.to_string(),
        });
    }

    pub fn put_entry(&self, mut e: Entry) {
        if e.sha256.is_empty() {
            return;
        }
        if e.version == 0 {
            e.version = CURRENT_VERSION;
        }
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        if let Ok(json_line) = serde_json::to_string(&e) {
            if let Some(w) = guard.writer.as_mut() {
                let _ = w.write_all(json_line.as_bytes());
                let _ = w.write_all(b"\n");
                guard.dirty = true;
            }
        }
        guard.entries.insert(e.sha256.clone(), e);
    }

    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.entries.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn flush(&self) {
        if let Ok(mut guard) = self.inner.write() {
            if guard.dirty {
                if let Some(w) = guard.writer.as_mut() {
                    let _ = w.flush();
                }
                guard.dirty = false;
            }
        }
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cache.jsonl");
        {
            let c = Cache::open(&p).unwrap();
            c.put("abc123", 85, "MALICIOUS");
            assert_eq!(c.len(), 1);
        }
        let c2 = Cache::open(&p).unwrap();
        let e = c2.get("abc123").unwrap();
        assert_eq!(e.score, 85);
        assert_eq!(e.verdict, "MALICIOUS");
        assert_eq!(e.version, CURRENT_VERSION);
    }
}
