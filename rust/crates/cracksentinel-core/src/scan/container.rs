//! Recursive archive / container expansion with budget enforcement during
//! extraction, automatic dropper-password unlocking, immediate per-container
//! temp cleanup, and decoy archive heuristics.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use walkdir::WalkDir;
use zip::ZipArchive;

use crate::filetype;
use crate::model::{FileResult, Finding, Verdict};
use crate::motw;
use crate::procutil::hide_window;
use crate::unpack;
use crate::yara::run_with_timeout;

use super::{human_mb, Scanner};

const ARCHIVE_LIST_TIMEOUT: Duration = Duration::from_secs(180);
const ARCHIVE_EXTRACT_TIMEOUT: Duration = Duration::from_secs(900);
const HARD_CAP_FACTOR: i64 = 4;
const MAX_INNER_FILES: usize = 3000;
const MAX_INNER_FILE_BYTES: i64 = 512 * 1024 * 1024;

static CONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) const EXTRACTABLE_EXTS: &[&str] = &[
    "exe", "dll", "sys", "scr", "bat", "cmd", "ps1", "vbs", "js", "mjs", "cjs", "jse", "wsf",
    "hta", "lnk", "url", "pif", "ini", "nfo", "txt", "md5", "cfg", "com", "py", "pyw", "rpy",
    "rpyc", "lua", "msi", "jar", "ts4script", "cpl", "reg", "asar", "nsi", "nsh", "iss", "au3",
    "a3x", "asi", "vhd", "vhdx", "img",
];

const COMMON_DROPPER_PASSWORDS: &[&str] = &[
    "1234", "12345", "123456", "123", "1111", "0000", "2024", "2025", "2026", "2027", "password",
    "pass", "infected", "malware", "virus", "crack", "setup", "install", "installer", "game",
    "repack", "patch", "cheat", "trainer", "mod",
];

pub(crate) fn is_normal_data_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".pak"
            | ".rpa"
            | ".rpy"
            | ".rpyc"
            | ".png"
            | ".jpg"
            | ".jpeg"
            | ".ogg"
            | ".wav"
            | ".mp3"
            | ".mp4"
            | ".webm"
            | ".ttf"
            | ".otf"
            | ".json"
            | ".txt"
            | ".xml"
            | ".bin"
            | ".dat"
            | ".zip"
    )
}

pub(crate) fn want_ext(name: &str) -> bool {
    let Some(ext) = Path::new(name).extension().and_then(|s| s.to_str()) else {
        return false;
    };
    let low = ext.to_ascii_lowercase();
    EXTRACTABLE_EXTS.iter().any(|&x| x == low)
}

#[derive(Debug, Clone)]
pub(crate) struct ArchiveEntry {
    pub rel: String,
    pub size: i64,
    #[allow(dead_code)]
    pub encrypted: bool,
}

#[derive(Debug, Clone, Default)]
struct ArchivePlan {
    entries: Vec<ArchiveEntry>,
    all_entries: Vec<ArchiveEntry>,
    total: i64,
    encrypted: bool,
    password: String,
    ok: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ContainerOutcome {
    pub expanded: bool,
    pub method: String,
    pub file_count: usize,
    pub total_bytes: i64,
    pub max_score: i32,
    pub max_verdict: Verdict,
    pub top_path: String,
    pub truncated: bool,
    pub reason: String,
    pub multi_vol_skip: bool,
    pub extra: Vec<Finding>,
    pub nested: Vec<Finding>,
}

/// RAII temp subdirectory remover so extracted archives are immediately purged
/// after scanning instead of piling up gigabytes until Scanner::close().
struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn detect_decoy_archive_entries(entries: &[ArchiveEntry]) -> Vec<Finding> {
    if entries.is_empty() {
        return Vec::new();
    }
    let mut has_renpy_dir = false;
    let mut has_renpy_lib = false;
    let mut has_game_dir = false;
    let mut has_setup_py = false;
    let mut suspicious_blob = String::new();
    let mut blob_size = 0i64;
    let mut has_hidden_key = false;

    for e in entries {
        let low = e.rel.to_ascii_lowercase();
        let low = low.strip_prefix("./").unwrap_or(&low);
        let parts: Vec<&str> = low.split('/').collect();
        let rel = if parts.len() >= 2
            && matches!(parts[1], "renpy" | "game" | "data" | "lib" | "setup.py")
        {
            parts[1..].join("/")
        } else {
            low.to_string()
        };
        if rel.starts_with("renpy/") {
            has_renpy_dir = true;
        } else if rel.contains("librenpython.dll") {
            has_renpy_lib = true;
        } else if rel.starts_with("game/") {
            has_game_dir = true;
        } else if rel == "setup.py" {
            has_setup_py = true;
        } else if rel.starts_with("data/") {
            let base = rel.rsplit('/').next().unwrap_or("");
            if base.starts_with('.') && e.size > 0 && e.size <= 1024 {
                has_hidden_key = true;
            }
            let ext = Path::new(base)
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| format!(".{}", s.to_ascii_lowercase()))
                .unwrap_or_default();
            if e.size >= 500 * 1024 && !is_normal_data_ext(&ext) {
                suspicious_blob = e.rel.clone();
                blob_size = e.size;
            }
        }
    }

    if (has_renpy_dir || has_renpy_lib)
        && !has_game_dir
        && (!suspicious_blob.is_empty() || (has_setup_py && has_hidden_key))
    {
        let mut detail = format!(
            "decoy Ren'Py SDK game archive: no game/ directory, carries suspicious encrypted blob {:?} ({})",
            suspicious_blob,
            human_mb(blob_size)
        );
        if has_hidden_key {
            detail.push_str(" + hidden key file in data/");
        }
        return vec![Finding {
            rule: "decoy_renpy_dropper".to_string(),
            category: "dropper".to_string(),
            severity: 75,
            detail,
        }];
    }
    Vec::new()
}

impl Scanner {
    pub(crate) fn expand_container(&self, path: &Path, depth: usize, res: &mut FileResult) {
        let out = self.expand_container_inner(path, depth);

        if out.multi_vol_skip {
            res.findings.push(Finding {
                rule: "container_multivolume_part".to_string(),
                category: "container".to_string(),
                severity: 0,
                detail: out.reason,
            });
            return;
        }

        if out.expanded {
            let mut det = format!(
                "{} container: scanned {} inner file(s) ({})",
                out.method,
                out.file_count,
                human_mb(out.total_bytes)
            );
            if out.truncated {
                det.push_str(" — budget reached, scan truncated");
            }
            res.findings.push(Finding {
                rule: "container_expanded".to_string(),
                category: "container".to_string(),
                severity: 0,
                detail: det,
            });
        } else if !out.reason.is_empty() {
            res.findings.push(Finding {
                rule: "container_not_expanded".to_string(),
                category: "container".to_string(),
                severity: 2,
                detail: out.reason,
            });
        }

        if !out.extra.is_empty() {
            let extra_score: i32 = out.extra.iter().map(|f| f.severity).sum();
            res.findings.extend(out.extra);
            let new_score = (res.score + extra_score).min(100);
            if new_score > res.score {
                res.score = new_score;
                if res.score >= 70 {
                    res.verdict = Verdict::Malicious;
                } else if res.score >= 30 && res.verdict == Verdict::Clean {
                    res.verdict = Verdict::Suspicious;
                }
            }
        }

        res.findings.extend(out.nested);

        if out.max_score > 0 {
            let where_ = if out.top_path.is_empty() {
                "?"
            } else {
                &out.top_path
            };
            res.findings.push(Finding {
                rule: "nested_worst".to_string(),
                category: "container".to_string(),
                severity: 0,
                detail: format!(
                    "worst member of container: {} -> {} ({})",
                    where_, out.max_verdict, out.max_score
                ),
            });
            if out.max_verdict > res.verdict
                || (out.max_score > res.score && out.max_verdict == res.verdict)
            {
                res.score = out.max_score;
                res.verdict = out.max_verdict;
            }
        }
    }

    pub(crate) fn expand_container_inner(&self, path: &Path, depth: usize) -> ContainerOutcome {
        let mut out = ContainerOutcome::default();
        if filetype::is_secondary_multi_volume(path) {
            out.multi_vol_skip = true;
            out.reason =
                "secondary multi-volume archive part — scanned together with volume 1".to_string();
            return out;
        }
        let Some(tmp_root) = self.tmp_path() else {
            out.reason = "container expansion disabled (no temp dir)".to_string();
            return out;
        };
        let is_freearc = filetype::is_freearc(path);
        if is_freearc && find_freearc().is_none() {
            out.reason = "FreeArc container (repack installer data) — install FreeArc CLI (Arc.exe) to inspect inside, or scan the sibling setup.exe separately".to_string();
            return out;
        }
        if !filetype::is_expandable_container(path) && !filetype::has_valid_pe_header(path) {
            out.reason = "not a recognised container format".to_string();
            return out;
        }

        let plan = self.plan_archive_full(path);
        if plan.encrypted {
            if !plan.password.is_empty() {
                out.extra.push(Finding {
                    rule: "archive_password_unlocked".to_string(),
                    category: "evasion".to_string(),
                    severity: 30,
                    detail: format!(
                        "password-protected archive automatically unlocked (password {:?}) — inspecting hidden payload inside!",
                        plan.password
                    ),
                });
            } else {
                out.extra.push(Finding {
                    rule: "archive_encrypted".to_string(),
                    category: "evasion".to_string(),
                    severity: 25,
                    detail: "password-protected archive — web malware droppers commonly encrypt archives (e.g. pass '1234') to bypass antivirus inspection".to_string(),
                });
            }
        }
        if !plan.all_entries.is_empty() {
            out.extra
                .extend(detect_decoy_archive_entries(&plan.all_entries));
        }
        if !plan.ok {
            out.reason = if plan.encrypted {
                "container header is encrypted (password-protected)".to_string()
            } else {
                "container could not be listed (encrypted, split volume, or unsupported format)"
                    .to_string()
            };
            return out;
        }
        if plan.entries.is_empty() {
            out.reason =
                "container holds no extractable files (exe/dll/script/config set)".to_string();
            return out;
        }

        let limit = self.cfg.extract_max_mb.max(1) * 1024 * 1024;
        let hard_cap = limit.saturating_mul(HARD_CAP_FACTOR);
        if plan.total > hard_cap {
            out.reason = format!(
                "container projects to {} of inner files — above the {} budget, not expanded. Raise -extract-mb or point -tmp-dir at a volume with free space",
                human_mb(plan.total),
                human_mb(limit)
            );
            return out;
        }
        if plan.total > limit {
            out.truncated = true;
        }

        let dest = tmp_root.join(format!(
            "c{}_{}",
            depth,
            CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        if let Err(e) = fs::create_dir_all(&dest) {
            out.reason = format!("temp dir error: {e}");
            return out;
        }
        let _cleanup = TempDirGuard(dest.clone());

        let (method, extract_res) = self.extract_to_with_pass(path, &dest, &plan.password, limit);
        if let Err(e) = extract_res {
            out.reason = format!("{method} extraction failed: {e}");
            return out;
        }
        out.expanded = true;
        out.method = method;

        let mut budget = 0i64;
        let mut count = 0usize;
        let max_sz = if self.cfg.max_size_mb <= 0 {
            512 * 1024 * 1024
        } else {
            self.cfg.max_size_mb * 1024 * 1024
        };

        for entry in WalkDir::new(&dest).into_iter().filter_map(Result::ok) {
            if self.is_canceled() {
                out.truncated = true;
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let sz = meta.len() as i64;
            if sz > max_sz {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&dest)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| entry.file_name().to_string_lossy().into_owned());
            budget += sz;
            out.total_bytes += sz;
            out.file_count += 1;
            count += 1;
            if budget > limit || count > MAX_INNER_FILES {
                out.truncated = true;
                break;
            }
            let sub = self.scan_file(entry.path(), depth + 1, false);
            if sub.score > 0 || sub.verdict != Verdict::Clean {
                out.nested.push(Finding {
                    rule: "nested_result".to_string(),
                    category: "container".to_string(),
                    severity: sub.score,
                    detail: format!("{} -> {} ({})", rel, sub.verdict, sub.score),
                });
            }
            if sub.score > out.max_score {
                out.max_score = sub.score;
                out.max_verdict = sub.verdict;
                out.top_path = rel;
            }
        }
        out
    }

    fn plan_archive_full(&self, path: &Path) -> ArchivePlan {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        let fmt_magic = filetype::archive_format(path);
        if ext == ".asar" || fmt_magic == "asar" {
            let p = self.plan_asar(path);
            if p.ok {
                return p;
            }
        }
        if ext == ".zip" || fmt_magic == "zip" {
            let p = self.plan_zip(path);
            if p.ok && !p.encrypted {
                return p;
            }
            if p.encrypted && find_7z().is_some() {
                let mut p7 = self.plan_7z_with_auto_unlock(path);
                if p7.ok {
                    p7.encrypted = true;
                    return p7;
                }
            }
            if p.ok {
                return p;
            }
        }
        if fmt_magic == "freearc" || filetype::is_freearc(path) {
            return self.plan_freearc(path);
        }
        self.plan_7z_with_auto_unlock(path)
    }

    fn plan_zip(&self, path: &Path) -> ArchivePlan {
        let Ok(f) = File::open(path) else {
            return ArchivePlan::default();
        };
        let Ok(mut za) = ZipArchive::new(f) else {
            return ArchivePlan::default();
        };
        let mut p = ArchivePlan {
            ok: true,
            ..Default::default()
        };
        for i in 0..za.len() {
            let raw_info = match za.by_index_raw(i) {
                Ok(rf) => Some((
                    rf.name().replace('\\', "/"),
                    rf.is_dir(),
                    rf.size() as i64,
                    rf.encrypted(),
                )),
                Err(_) => None,
            };
            let (name, is_dir, sz, enc) = match raw_info {
                Some(info) => info,
                None => match za.by_index(i) {
                    Ok(zf) => (
                        zf.name().replace('\\', "/"),
                        zf.is_dir(),
                        zf.size() as i64,
                        false,
                    ),
                    Err(zip::result::ZipError::UnsupportedArchive(msg))
                        if msg.to_ascii_lowercase().contains("password") =>
                    {
                        p.encrypted = true;
                        continue;
                    }
                    Err(_) => continue,
                },
            };
            if is_dir {
                continue;
            }
            if enc {
                p.encrypted = true;
            }
            let ae = ArchiveEntry {
                rel: name.clone(),
                size: sz,
                encrypted: enc,
            };
            p.all_entries.push(ae.clone());
            if sz > MAX_INNER_FILE_BYTES || !want_ext(&name) {
                continue;
            }
            p.entries.push(ae);
            p.total = p.total.saturating_add(sz);
        }
        p.entries.sort_by(|a, b| a.rel.cmp(&b.rel));
        p
    }

    fn plan_asar(&self, path: &Path) -> ArchivePlan {
        let Ok((all, ext, total)) = unpack::list_asar(path) else {
            return ArchivePlan::default();
        };
        let mut p = ArchivePlan {
            ok: true,
            total: total as i64,
            ..Default::default()
        };
        for a in all {
            p.all_entries.push(ArchiveEntry {
                rel: a.rel_path,
                size: a.size as i64,
                encrypted: false,
            });
        }
        for e in ext {
            p.entries.push(ArchiveEntry {
                rel: e.rel_path,
                size: e.size as i64,
                encrypted: false,
            });
        }
        p.entries.sort_by(|a, b| a.rel.cmp(&b.rel));
        p
    }

    fn candidate_archive_passwords(&self, path: &Path) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut push = |pw: &str| {
            let t = pw.trim();
            if !t.is_empty() && t.len() <= 64 && seen.insert(t.to_string()) {
                out.push(t.to_string());
            }
        };
        for &pw in COMMON_DROPPER_PASSWORDS {
            push(pw);
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            push(stem);
            push(&stem.to_ascii_lowercase());
        }
        if let Some(src) = motw::read_motw(path) {
            if !src.host_domain.is_empty() {
                push(&src.host_domain);
                push(&format!("www.{}", src.host_domain));
            }
        }
        out
    }

    fn plan_7z_with_auto_unlock(&self, path: &Path) -> ArchivePlan {
        let mut p = self.plan_7z_pass(path, "");
        if !p.encrypted {
            return p;
        }
        let Some(bin) = find_7z() else {
            return p;
        };
        for pw in self.candidate_archive_passwords(path) {
            if !p.ok {
                let mut cand = self.plan_7z_pass(path, &pw);
                if cand.ok && !cand.all_entries.is_empty() {
                    cand.encrypted = true;
                    cand.password = pw;
                    return cand;
                }
            } else {
                let mut cmd = Command::new(&bin);
                cmd.args(["t", "-y", &format!("-p{pw}")])
                    .arg(path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                hide_window(&mut cmd);
                if let Ok(o) = run_with_timeout(cmd, Duration::from_secs(6)) {
                    if o.status.success() {
                        p.password = pw;
                        return p;
                    }
                }
            }
        }
        p
    }

    fn plan_7z_pass(&self, path: &Path, password: &str) -> ArchivePlan {
        let Some(bin) = find_7z() else {
            return ArchivePlan::default();
        };
        let mut cmd = Command::new(&bin);
        cmd.args(["l", "-slt", "-y", &format!("-p{password}")])
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        hide_window(&mut cmd);
        let Ok(out) = run_with_timeout(cmd, ARCHIVE_LIST_TIMEOUT) else {
            return ArchivePlan::default();
        };
        let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
        combined.push('\n');
        combined.push_str(&String::from_utf8_lossy(&out.stderr));
        let low_out = combined.to_ascii_lowercase();
        let mut p = ArchivePlan::default();
        if low_out.contains("wrong password")
            || low_out.contains("can not open encrypted archive")
            || low_out.contains("enter password")
        {
            p.encrypted = true;
        }
        if !out.status.success() && combined.trim().is_empty() {
            return p;
        }
        let abs = fs::canonicalize(path)
            .map(|x| {
                let s = x.to_string_lossy();
                s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
            })
            .unwrap_or_else(|_| path.to_string_lossy().into_owned());
        let path_str = path.to_string_lossy().into_owned();

        let mut cur_name = String::new();
        let mut cur_size = 0i64;
        let mut cur_is_dir = false;
        let mut cur_enc = false;

        let flush = |p: &mut ArchivePlan,
                     cur_name: &mut String,
                     cur_size: &mut i64,
                     cur_is_dir: &mut bool,
                     cur_enc: &mut bool| {
            if cur_name.is_empty() {
                return;
            }
            if !*cur_is_dir
                && !cur_name.eq_ignore_ascii_case(&abs)
                && !cur_name.eq_ignore_ascii_case(&path_str)
            {
                let rel = cur_name.replace('\\', "/");
                let ae = ArchiveEntry {
                    rel: rel.clone(),
                    size: *cur_size,
                    encrypted: *cur_enc,
                };
                p.all_entries.push(ae.clone());
                if *cur_enc {
                    p.encrypted = true;
                }
                if want_ext(&rel) && *cur_size <= MAX_INNER_FILE_BYTES {
                    p.entries.push(ae);
                    p.total = p.total.saturating_add(*cur_size);
                }
            }
            cur_name.clear();
            *cur_size = 0;
            *cur_is_dir = false;
            *cur_enc = false;
        };

        for raw in combined.lines() {
            let line = raw.trim_end_matches('\r');
            if let Some(rest) = line.strip_prefix("Path = ") {
                flush(&mut p, &mut cur_name, &mut cur_size, &mut cur_is_dir, &mut cur_enc);
                cur_name = rest.to_string();
            } else if let Some(rest) = line.strip_prefix("Size = ") {
                cur_size = rest.trim().parse::<i64>().unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Folder = ") {
                cur_is_dir = rest.contains('+');
            } else if let Some(rest) = line.strip_prefix("Encrypted = ") {
                if rest.contains('+') {
                    cur_enc = true;
                    p.encrypted = true;
                }
            } else if let Some(rest) = line.strip_prefix("Attributes = ") {
                if rest.contains(" D") {
                    cur_is_dir = true;
                }
            }
        }
        flush(&mut p, &mut cur_name, &mut cur_size, &mut cur_is_dir, &mut cur_enc);
        if !p.all_entries.is_empty() || out.status.success() {
            p.ok = true;
        }
        p.entries.sort_by(|a, b| a.rel.cmp(&b.rel));
        p
    }

    fn plan_freearc(&self, path: &Path) -> ArchivePlan {
        let Some(bin) = find_freearc() else {
            return ArchivePlan::default();
        };
        let mut cmd = Command::new(&bin);
        cmd.args(["lb"])
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        hide_window(&mut cmd);
        let Ok(out) = run_with_timeout(cmd, ARCHIVE_LIST_TIMEOUT) else {
            return ArchivePlan::default();
        };
        let txt = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() && txt.trim().is_empty() {
            return ArchivePlan::default();
        }
        let mut p = ArchivePlan {
            ok: true,
            ..Default::default()
        };
        for raw in txt.lines() {
            let name = raw.trim();
            if name.is_empty()
                || name.starts_with("FreeArc")
                || name.starts_with("Listing")
                || name.starts_with('-')
            {
                continue;
            }
            let ae = ArchiveEntry {
                rel: name.replace('\\', "/"),
                size: 0,
                encrypted: false,
            };
            p.all_entries.push(ae.clone());
            if want_ext(&ae.rel) {
                p.entries.push(ae);
            }
        }
        p
    }

    fn extract_to_with_pass(
        &self,
        path: &Path,
        dest: &Path,
        password: &str,
        budget_bytes: i64,
    ) -> (String, Result<(), String>) {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        let fmt_magic = filetype::archive_format(path);

        if ext == ".asar" || fmt_magic == "asar" {
            let res = unpack::extract_asar(path, dest, budget_bytes.max(0) as u64).map(|_| ());
            return ("asar".to_string(), res);
        }
        if password.is_empty() && (ext == ".zip" || fmt_magic == "zip") {
            if extract_zip_bounded(path, dest, budget_bytes.max(0) as u64, MAX_INNER_FILES).is_ok()
            {
                return ("zip".to_string(), Ok(()));
            }
        }
        if fmt_magic == "freearc" || filetype::is_freearc(path) {
            let Some(bin) = find_freearc() else {
                return ("freearc".to_string(), Err("FreeArc CLI not found".into()));
            };
            let mut cmd = Command::new(&bin);
            cmd.args(["x", "-y", "-o+", &format!("-dp{}", dest.display())])
                .arg(path)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            hide_window(&mut cmd);
            let res = run_with_timeout(cmd, ARCHIVE_EXTRACT_TIMEOUT).and_then(|o| {
                if o.status.success() {
                    Ok(())
                } else {
                    Err(format!("freearc exit {:?}", o.status.code()))
                }
            });
            return ("freearc".to_string(), res);
        }
        if let Some(bin) = find_7z() {
            let mut cmd = Command::new(&bin);
            cmd.args([
                "x",
                "-y",
                "-aoa",
                &format!("-p{password}"),
                &format!("-o{}", dest.display()),
            ]);
            for e in EXTRACTABLE_EXTS {
                cmd.arg(format!("-ir!*.{e}"));
            }
            cmd.arg(path).stdout(Stdio::null()).stderr(Stdio::null());
            hide_window(&mut cmd);
            if let Ok(o) = run_with_timeout(cmd, ARCHIVE_EXTRACT_TIMEOUT) {
                if o.status.success() {
                    return ("7z".to_string(), Ok(()));
                }
            }
            if ext == ".rar" || fmt_magic == "rar" {
                if let Some(unrar) = find_unrar() {
                    let mut dest_arg = dest.to_string_lossy().into_owned();
                    dest_arg.push(std::path::MAIN_SEPARATOR);
                    let mut cmd2 = Command::new(&unrar);
                    cmd2.args(["x", "-y", "-o+", "-p-"])
                        .arg(path)
                        .arg(&dest_arg)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    hide_window(&mut cmd2);
                    if let Ok(o) = run_with_timeout(cmd2, ARCHIVE_EXTRACT_TIMEOUT) {
                        if o.status.success() {
                            return ("unrar".to_string(), Ok(()));
                        }
                    }
                }
            }
            return (
                "7z".to_string(),
                Err("7z extraction failed (encrypted or corrupted)".into()),
            );
        }
        if ext == ".rar" || fmt_magic == "rar" {
            if let Some(unrar) = find_unrar() {
                let mut dest_arg = dest.to_string_lossy().into_owned();
                dest_arg.push(std::path::MAIN_SEPARATOR);
                let mut cmd = Command::new(&unrar);
                cmd.args(["x", "-y", "-o+", "-p-"])
                    .arg(path)
                    .arg(&dest_arg)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                hide_window(&mut cmd);
                let res = run_with_timeout(cmd, ARCHIVE_EXTRACT_TIMEOUT).and_then(|o| {
                    if o.status.success() {
                        Ok(())
                    } else {
                        Err(format!("unrar exit {:?}", o.status.code()))
                    }
                });
                return ("unrar".to_string(), res);
            }
        }
        (
            "7z".to_string(),
            Err(format!("7-Zip binary not found (needed for {ext} containers)")),
        )
    }
}

/// Hardened stdlib/zip extractor: enforces BOTH per-file cap and cumulative
/// extraction byte/file budgets DURING extraction so zip bombs cannot exhaust disk.
pub(crate) fn extract_zip_bounded(
    path: &Path,
    dest: &Path,
    max_total_bytes: u64,
    max_files: usize,
) -> Result<(), String> {
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut za = ZipArchive::new(f).map_err(|e| e.to_string())?;
    let mut written_total = 0u64;
    let mut file_count = 0usize;

    for i in 0..za.len() {
        if file_count >= max_files || written_total >= max_total_bytes {
            break;
        }
        let mut zf = match za.by_index(i) {
            Ok(z) => z,
            Err(_) => continue,
        };
        if zf.is_dir() || zf.size() > MAX_INNER_FILE_BYTES as u64 {
            continue;
        }
        let name = zf.name().to_string();
        if !want_ext(&name) {
            continue;
        }
        let Some(safe_rel) = sanitize_zip_rel(&name) else {
            continue;
        };
        let out_path = dest.join(safe_rel);
        if let Some(parent) = out_path.parent() {
            if fs::create_dir_all(parent).is_err() {
                continue;
            }
        }
        let Ok(mut out_f) = File::create(&out_path) else {
            continue;
        };
        let rem = max_total_bytes.saturating_sub(written_total);
        let cap = (MAX_INNER_FILE_BYTES as u64).min(rem);
        let mut limited = io::Read::take(&mut zf, cap);
        match io::copy(&mut limited, &mut out_f) {
            Ok(n) => {
                written_total = written_total.saturating_add(n);
                file_count += 1;
            }
            Err(_) => {
                let _ = fs::remove_file(&out_path);
            }
        }
    }
    Ok(())
}

fn sanitize_zip_rel(raw: &str) -> Option<PathBuf> {
    let norm = raw.replace('\\', "/");
    let mut rel = PathBuf::new();
    for comp in Path::new(&norm).components() {
        match comp {
            Component::Normal(c) => {
                let s = c.to_string_lossy();
                if s.is_empty() || s.contains(':') {
                    return None;
                }
                rel.push(c);
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    if rel.as_os_str().is_empty() {
        None
    } else {
        Some(rel)
    }
}

pub fn find_7z() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for rel in ["tools/7z.exe", "tools/7za.exe", "7z.exe", "7za.exe"] {
                let p = dir.join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    if let Some(p) = find_in_path("7z") {
        return Some(p);
    }
    for p in [
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
        "/usr/bin/7z",
        "/usr/bin/7za",
        "/usr/local/bin/7z",
    ] {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

pub fn find_freearc() -> Option<PathBuf> {
    for name in ["Arc", "arc", "unarc", "freearc"] {
        if let Some(p) = find_in_path(name) {
            return Some(p);
        }
    }
    for p in [
        r"E:\tools\freearc\Arc.exe",
        r"E:\tools\freearc\unarc.exe",
        r"C:\Program Files (x86)\FreeArc\bin\Arc.exe",
        r"C:\Program Files\FreeArc\bin\Arc.exe",
    ] {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

pub fn find_unrar() -> Option<PathBuf> {
    if let Some(p) = find_in_path("unrar") {
        return Some(p);
    }
    for p in [
        r"C:\Program Files\WinRAR\UnRAR.exe",
        r"C:\Program Files (x86)\WinRAR\UnRAR.exe",
        "/usr/bin/unrar",
    ] {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

pub fn extractors_available() -> (bool, bool, bool) {
    (
        find_7z().is_some(),
        find_unrar().is_some(),
        find_freearc().is_some(),
    )
}

pub(crate) fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
        #[cfg(windows)]
        if !name.to_ascii_lowercase().ends_with(".exe") {
            let pe = dir.join(format!("{name}.exe"));
            if pe.is_file() {
                return Some(pe);
            }
        }
    }
    None
}
