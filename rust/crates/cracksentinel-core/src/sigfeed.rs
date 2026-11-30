//! Lock-free atomic hot-reloadable live signature database (`ArcSwap`).
//!
//! Improvement over Go:
//! - Compiles all live regex patterns into a single `regex::RegexSet` so matching
//!   thousands of extracted strings runs in one DFA pass per string.

use crate::model::Finding;
use crate::rules::trunc_str;
use arc_swap::ArcSwap;
use chrono::Local;
use once_cell::sync::Lazy;
use regex::RegexSet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const DEFAULT_REMOTE_URL: &str =
    "https://raw.githubusercontent.com/iAm-182/cracksentinel/main/signatures/live-signatures.json";

const EMBEDDED_DEFAULT_JSON: &[u8] =
    include_bytes!("../../../../internal/sigfeed/default_signatures.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashIoc {
    pub sha256: String,
    pub family: String,
    #[serde(default)]
    pub severity: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternIoc {
    pub id: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub severity: i32,
    pub pattern: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseFile {
    pub version: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub hashes: Vec<HashIoc>,
    #[serde(default)]
    pub patterns: Vec<PatternIoc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SigStatus {
    pub version: String,
    pub updated_at: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub synced_at: String,
    pub hash_count: usize,
    pub pattern_count: usize,
}

struct Snapshot {
    version: String,
    updated_at: String,
    source: String,
    synced_at: String,
    hashes: HashMap<String, HashIoc>,
    patterns: Vec<PatternIoc>,
    regex_set: Option<RegexSet>,
}

pub struct Store {
    cur: ArcSwap<Snapshot>,
    local_path: Mutex<Option<PathBuf>>,
}

static GLOBAL_STORE: Lazy<Store> = Lazy::new(|| Store::new(None));

pub fn global() -> &'static Store {
    &GLOBAL_STORE
}

impl Store {
    pub fn new(local_path: Option<PathBuf>) -> Self {
        let initial = compile_snapshot(EMBEDDED_DEFAULT_JSON, "embedded", "").unwrap_or_else(|_| {
            Snapshot {
                version: "0".into(),
                updated_at: String::new(),
                source: "none".into(),
                synced_at: String::new(),
                hashes: HashMap::new(),
                patterns: Vec::new(),
                regex_set: None,
            }
        });
        let store = Self {
            cur: ArcSwap::from_pointee(initial),
            local_path: Mutex::new(local_path.clone()),
        };
        if let Some(p) = local_path {
            let _ = store.load_local(&p);
        }
        store
    }

    pub fn load_local(&self, path: &Path) -> Result<(), String> {
        let mut lp = self.local_path.lock().map_err(|e| e.to_string())?;
        if !path.as_os_str().is_empty() {
            *lp = Some(path.to_path_buf());
        }
        let target = match lp.as_ref() {
            Some(p) => p.clone(),
            None => return Ok(()),
        };
        let raw = std::fs::read(&target).map_err(|e| e.to_string())?;
        let snap = compile_snapshot(&raw, "local", "")?;
        let cur = self.cur.load();
        if snap.version >= cur.version {
            self.cur.store(Arc::new(snap));
        }
        Ok(())
    }

    pub fn status(&self) -> SigStatus {
        let snap = self.cur.load();
        SigStatus {
            version: snap.version.clone(),
            updated_at: snap.updated_at.clone(),
            source: snap.source.clone(),
            synced_at: snap.synced_at.clone(),
            hash_count: snap.hashes.len(),
            pattern_count: snap.patterns.len(),
        }
    }

    pub fn sync(&self, remote_url: &str) -> Result<(SigStatus, bool), String> {
        let url = if remote_url.trim().is_empty() {
            DEFAULT_REMOTE_URL
        } else {
            remote_url.trim()
        };
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(12))
            .build();
        let resp = agent
            .get(url)
            .set("User-Agent", "CrackSentinel-SigSync/2.6")
            .set("Cache-Control", "no-cache")
            .call()
            .map_err(|e| format!("gagal menghubungi server database virus: {}", e))?;

        let mut raw = Vec::new();
        resp.into_reader()
            .take(8 << 20)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;

        let now_str = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let snap = compile_snapshot(&raw, "remote", &now_str)
            .map_err(|e| format!("format database tidak valid: {}", e))?;

        let prev = self.cur.load();
        let changed = prev.version != snap.version
            || prev.hashes.len() != snap.hashes.len()
            || prev.patterns.len() != snap.patterns.len();
        self.cur.store(Arc::new(snap));

        if let Ok(lp) = self.local_path.lock() {
            if let Some(path) = lp.as_ref() {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let tmp = path.with_extension("json.tmp");
                if std::fs::write(&tmp, &raw).is_ok() {
                    if std::fs::rename(&tmp, path).is_err() {
                        let _ = std::fs::copy(&tmp, path);
                        let _ = std::fs::remove_file(&tmp);
                    }
                }
            }
        }
        Ok((self.status(), changed))
    }

    pub fn match_file(&self, sha256_hex: &str, strs: &[String]) -> Vec<Finding> {
        let snap = self.cur.load();
        let mut out = Vec::new();
        if !sha256_hex.is_empty() {
            let key = sha256_hex.to_ascii_lowercase();
            if let Some(h) = snap.hashes.get(&key) {
                let sev = if h.severity <= 0 { 90 } else { h.severity };
                out.push(Finding {
                    rule: "live_sha256_blacklist".into(),
                    category: "stealer".into(),
                    severity: sev,
                    detail: format!(
                        "live threat-intel SHA-256 blacklist match: {} (db {})",
                        h.family, snap.version
                    ),
                });
            }
        }
        let Some(ref rset) = snap.regex_set else {
            return out;
        };
        if strs.is_empty() || snap.patterns.is_empty() {
            return out;
        }

        let mut matched = vec![false; snap.patterns.len()];
        let mut rem = snap.patterns.len();
        for line in strs {
            if rem == 0 {
                break;
            }
            let hits = rset.matches(line);
            if !hits.matched_any() {
                continue;
            }
            for idx in hits.into_iter() {
                if !matched[idx] {
                    matched[idx] = true;
                    rem -= 1;
                    let meta = &snap.patterns[idx];
                    let sev = if meta.severity <= 0 { 45 } else { meta.severity };
                    let cat = if meta.category.is_empty() {
                        "stealer"
                    } else {
                        &meta.category
                    };
                    out.push(Finding {
                        rule: format!("live_{}", meta.id),
                        category: cat.to_string(),
                        severity: sev,
                        detail: format!("{}: {}", meta.description, trunc_str(line, 80)),
                    });
                }
            }
        }
        out
    }
}

fn compile_snapshot(raw: &[u8], source: &str, synced_at: &str) -> Result<Snapshot, String> {
    let db: DatabaseFile = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    if db.version.trim().is_empty() {
        return Err("missing database version".into());
    }
    if db.hashes.len() > 50_000 || db.patterns.len() > 2_000 {
        return Err("database exceeds safety limits".into());
    }
    let mut hashes = HashMap::with_capacity(db.hashes.len());
    for h in db.hashes {
        let k = h.sha256.trim().to_ascii_lowercase();
        if k.len() == 64 {
            hashes.insert(k, h);
        }
    }
    let mut patterns = Vec::new();
    let mut exprs = Vec::new();
    for mut p in db.patterns {
        let id = sanitize_rule_id(&p.id);
        if id.is_empty() || p.pattern.trim().is_empty() || p.pattern.len() > 2048 {
            continue;
        }
        // Validate each individual regex so errors identify the exact rule ID.
        if let Err(e) = regex::Regex::new(&p.pattern) {
            return Err(format!("invalid regex in {}: {}", id, e));
        }
        p.id = id;
        exprs.push(p.pattern.clone());
        patterns.push(p);
    }
    let regex_set = if exprs.is_empty() {
        None
    } else {
        Some(RegexSet::new(&exprs).map_err(|e| e.to_string())?)
    };
    Ok(Snapshot {
        version: db.version,
        updated_at: db.updated_at,
        source: source.to_string(),
        synced_at: synced_at.to_string(),
        hashes,
        patterns,
        regex_set,
    })
}

fn sanitize_rule_id(s: &str) -> String {
    s.trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_signatures_load_cleanly() {
        let st = global().status();
        assert_eq!(st.source, "embedded");
        assert!(st.hash_count > 0 || st.pattern_count > 0);
    }
}
