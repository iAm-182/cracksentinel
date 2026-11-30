//! Download folder watcher, collision-free Quarantine Vault, webhook alerts,
//! and native Windows toast notifications.

use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

use crate::model::{DownloadSource, FileResult, Finding};
use crate::procutil::hide_window;
use crate::scan::{self, Scanner};
use crate::yara::run_with_timeout;

pub const STATE_FILE_NAME: &str = ".cracksentinel-watch.json";
pub const QUARANTINE_DIR: &str = ".quarantine";

static QUAR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileState {
    pub size: i64,
    #[serde(rename = "mtime")]
    pub mod_unix: i64,
    pub score: i32,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Event {
    pub time: String,
    pub path: String,
    pub score: i32,
    pub verdict: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub top_finding: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub files: HashMap<String, FileState>,
    #[serde(default)]
    pub events: Vec<Event>,
}

pub fn is_partial_download(path: &Path) -> bool {
    let low = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let ext = Path::new(&low)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{s}"))
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        ".crdownload"
            | ".part"
            | ".!qb"
            | ".aria2"
            | ".download"
            | ".tmp"
            | ".opdownload"
            | ".bc!"
            | ".filepart"
            | ".utpart"
    ) {
        return true;
    }
    low.ends_with(".!qb") || low.ends_with(".crdownload") || low.ends_with(".part")
}

pub fn load_state(dir: &Path) -> State {
    let p = dir.join(STATE_FILE_NAME);
    if let Ok(b) = fs::read(&p) {
        if let Ok(st) = serde_json::from_slice::<State>(&b) {
            return st;
        }
    }
    State::default()
}

impl State {
    pub fn save(&mut self, dir: &Path) -> Result<(), String> {
        if self.events.len() > 500 {
            let drain = self.events.len() - 500;
            self.events.drain(..drain);
        }
        let b = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        fs::write(dir.join(STATE_FILE_NAME), b).map_err(|e| e.to_string())
    }
}

pub type OnEventFn = Arc<dyn Fn(&Event, &FileResult) + Send + Sync>;
pub type OnPassFn = Arc<dyn Fn(usize, usize, usize) + Send + Sync>;

#[derive(Clone)]
pub struct Config {
    pub root: PathBuf,
    pub interval_sec: u64,
    pub once: bool,
    pub quarantine: bool,
    pub notify_url: String,
    pub toast: bool,
    pub threat_score: i32,
    pub notify_score: i32,
    pub settle_sec: u64,
    pub scan: scan::Config,
    pub quiet: bool,
    pub cancel: Option<Arc<AtomicBool>>,
    pub on_event: Option<OnEventFn>,
    pub on_pass: Option<OnPassFn>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            root: PathBuf::new(),
            interval_sec: 5,
            once: false,
            quarantine: false,
            notify_url: String::new(),
            toast: false,
            threat_score: 70,
            notify_score: 30,
            settle_sec: 2,
            scan: scan::Config::default(),
            quiet: false,
            cancel: None,
            on_event: None,
            on_pass: None,
        }
    }
}

pub fn run(mut cfg: Config) -> Result<(), String> {
    if cfg.root.as_os_str().is_empty() {
        return Err("watch root required".to_string());
    }
    let abs = if cfg.root.is_absolute() {
        cfg.root.clone()
    } else {
        std::env::current_dir()
            .map(|c| c.join(&cfg.root))
            .unwrap_or_else(|_| cfg.root.clone())
    };
    cfg.root = abs.clone();
    cfg.scan.root = abs.clone();
    if cfg.interval_sec == 0 {
        cfg.interval_sec = 5;
    }
    if cfg.settle_sec == 0 {
        cfg.settle_sec = 2;
    }

    let mut st = load_state(&abs);
    if !cfg.quiet {
        println!(
            "WATCH mode: {} (interval {}s, threat>={}, notify>={}, quarantine={}, toast={})",
            abs.display(),
            cfg.interval_sec,
            cfg.threat_score,
            cfg.notify_score,
            cfg.quarantine,
            cfg.toast
        );
    }

    let is_canceled = || {
        cfg.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    };

    let mut pass = 1usize;
    loop {
        if is_canceled() {
            return Ok(());
        }
        let changed = collect_changed(&abs, &mut st, Duration::from_secs(cfg.settle_sec));
        if !changed.is_empty() {
            let sc = Scanner::new(cfg.scan.clone())?;
            let sum = sc.scan_files(&changed)?;
            sc.close();
            for r in &sum.results {
                if r.skipped {
                    continue;
                }
                let p = Path::new(&r.path);
                st.files.insert(
                    r.path.clone(),
                    FileState {
                        size: r.size,
                        mod_unix: mod_unix(p),
                        score: r.score,
                        verdict: r.verdict.as_str().to_string(),
                        sha256: r.sha256.clone(),
                    },
                );
                let origin = r
                    .download_source
                    .as_ref()
                    .map(|ds| {
                        if !ds.host_url.is_empty() {
                            ds.host_url.clone()
                        } else {
                            ds.referrer_url.clone()
                        }
                    })
                    .unwrap_or_default();
                let top = top_finding_line(r);
                if r.score < cfg.notify_score {
                    if let Some(ref cb) = cfg.on_event {
                        let ev = Event {
                            time: Local::now().to_rfc3339(),
                            path: r.path.clone(),
                            score: r.score,
                            verdict: r.verdict.as_str().to_string(),
                            action: "clean".to_string(),
                            origin_url: origin,
                            top_finding: top,
                        };
                        cb(&ev, r);
                    }
                    continue;
                }
                let mut action = "flagged".to_string();
                if cfg.quarantine && r.score >= cfg.threat_score {
                    match quarantine_file(Some(&abs), r) {
                        Ok(q) => {
                            action = "quarantined".to_string();
                            st.files.remove(&r.path);
                            if !cfg.quiet {
                                println!("  QUARANTINED {} -> {}", r.path, q.display());
                            }
                        }
                        Err(e) => {
                            if !cfg.quiet {
                                println!("  quarantine failed: {e}");
                            }
                        }
                    }
                } else if !cfg.quiet {
                    println!("  [{}] {} {}", r.verdict, r.score, r.path);
                }
                let ev = Event {
                    time: Local::now().to_rfc3339(),
                    path: r.path.clone(),
                    score: r.score,
                    verdict: r.verdict.as_str().to_string(),
                    action,
                    origin_url: origin,
                    top_finding: top,
                };
                st.events.push(ev.clone());
                if let Some(ref cb) = cfg.on_event {
                    cb(&ev, r);
                }
                if !cfg.notify_url.is_empty() {
                    let url = cfg.notify_url.clone();
                    let r_clone = r.clone();
                    std::thread::spawn(move || notify_webhook(&url, &r_clone));
                }
                if cfg.toast {
                    let ev_clone = ev.clone();
                    std::thread::spawn(move || send_toast(&ev_clone));
                }
            }
            if let Some(ref cb) = cfg.on_pass {
                cb(pass, sum.files_scanned, sum.suspicious + sum.malicious);
            }
            if !cfg.quiet {
                println!(
                    "  pass {pass}: {} scanned, {} flagged",
                    sum.files_scanned,
                    sum.suspicious + sum.malicious
                );
            }
        } else {
            if let Some(ref cb) = cfg.on_pass {
                cb(pass, 0, 0);
            }
            if !cfg.quiet {
                println!("  pass {pass}: no changes");
            }
        }
        let _ = st.save(&abs);
        if cfg.once {
            return Ok(());
        }
        // Sleep in small ticks so cancellation responds within 200ms
        let end = std::time::Instant::now() + Duration::from_secs(cfg.interval_sec);
        while std::time::Instant::now() < end {
            if is_canceled() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        pass += 1;
    }
}

fn collect_changed(root: &Path, st: &mut State, settle: Duration) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let now = SystemTime::now();

    let mut it = WalkDir::new(root).into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy();
        if entry.file_type().is_dir() {
            if path != root
                && (name.starts_with('.')
                    || name.eq_ignore_ascii_case("$RECYCLE.BIN")
                    || name.eq_ignore_ascii_case("System Volume Information"))
            {
                it.skip_current_dir();
            }
            continue;
        }
        if !entry.file_type().is_file() || name.starts_with(".cracksentinel-") {
            continue;
        }
        if is_partial_download(path) {
            continue;
        }
        let path_str = path.to_string_lossy().into_owned();
        seen.insert(path_str.clone());
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !settle.is_zero() {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = now.duration_since(modified) {
                    if age < settle {
                        continue;
                    }
                }
            }
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let sz = meta.len() as i64;
        let changed = match st.files.get(&path_str) {
            Some(prev) => prev.size != sz || prev.mod_unix != mtime,
            None => true,
        };
        if changed {
            out.push(path.to_path_buf());
        }
    }

    let removed: Vec<String> = st
        .files
        .keys()
        .filter(|p| !seen.contains(*p))
        .cloned()
        .collect();
    for p in removed {
        st.files.remove(&p);
        st.events.push(Event {
            time: Local::now().to_rfc3339(),
            path: p,
            action: "removed".to_string(),
            ..Default::default()
        });
    }
    out
}

pub fn quarantine_file(root: Option<&Path>, r: &FileResult) -> Result<PathBuf, String> {
    let vault = match root.filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir.join(QUARANTINE_DIR),
        None => Path::new(&r.path)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(QUARANTINE_DIR),
    };
    quarantine_to_dir(&vault, r)
}

#[derive(Serialize)]
struct QuarantineMeta<'a> {
    original_path: &'a str,
    sha256: &'a str,
    score: i32,
    verdict: &'a str,
    findings: &'a [Finding],
    download_source: &'a Option<DownloadSource>,
    quarantined_at: String,
}

/// Move a flagged file into `<vault_dir>/<timestamp>-<seq>/<name>.quarantined`
/// + `.json` metadata sidecar. Fixes Go's 1-second timestamp collision bug when
/// two identically named files are quarantined within the same second.
pub fn quarantine_to_dir(vault_dir: &Path, r: &FileResult) -> Result<PathBuf, String> {
    let vault = if vault_dir.as_os_str().is_empty() {
        Path::new(&r.path)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(QUARANTINE_DIR)
    } else {
        vault_dir.to_path_buf()
    };
    let seq = QUAR_SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let mut dest_dir = vault.join(format!("{stamp}"));
    let base_name = Path::new(&r.path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sample".to_string());
    let mut dest = dest_dir.join(format!("{base_name}.quarantined"));
    if dest.exists() {
        dest_dir = vault.join(format!("{stamp}-{seq}"));
        dest = dest_dir.join(format!("{base_name}.quarantined"));
    }
    fs::create_dir_all(&dest_dir).map_err(|e| e.to_string())?;

    let src = Path::new(&r.path);
    if fs::rename(src, &dest).is_err() {
        fs::copy(src, &dest).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(src);
    }

    let meta = QuarantineMeta {
        original_path: &r.path,
        sha256: &r.sha256,
        score: r.score,
        verdict: r.verdict.as_str(),
        findings: &r.findings,
        download_source: &r.download_source,
        quarantined_at: Local::now().to_rfc3339(),
    };
    if let Ok(b) = serde_json::to_vec_pretty(&meta) {
        let mut sidecar = dest.as_os_str().to_os_string();
        sidecar.push(".json");
        let _ = fs::write(PathBuf::from(sidecar), b);
    }
    Ok(dest)
}

fn top_finding_line(r: &FileResult) -> String {
    let mut best = String::new();
    let mut sev = -1i32;
    for f in &r.findings {
        if f.severity > sev {
            sev = f.severity;
            best = format!("{}: {}", f.rule, f.detail);
        }
    }
    if best.chars().count() > 140 {
        let mut out: String = best.chars().take(140).collect();
        out.push_str("...");
        out
    } else {
        best
    }
}

fn notify_webhook(url: &str, r: &FileResult) {
    let base = Path::new(&r.path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| r.path.clone());
    let payload = serde_json::json!({
        "text": format!("CrackSentinel: {} scored {} ({})", base, r.score, r.verdict),
        "path": r.path,
        "sha256": r.sha256,
        "score": r.score,
        "verdict": r.verdict.as_str(),
        "top_finding": top_finding_line(r),
        "download_source": r.download_source,
    });
    if let Ok(bytes) = serde_json::to_vec(&payload) {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .build();
        let _ = agent
            .post(url)
            .set("Content-Type", "application/json")
            .send_bytes(&bytes);
    }
}

pub fn notify_toast(title: &str, msg: &str) {
    if !cfg!(windows) {
        return;
    }
    let ps = r#"Add-Type -AssemblyName System.Windows.Forms; $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[System.Drawing.SystemIcons]::Warning; $n.Visible=$true; $n.ShowBalloonTip(7000, $env:CS_TOAST_TITLE, $env:CS_TOAST_MSG, [System.Windows.Forms.ToolTipIcon]::Warning); Start-Sleep -Seconds 7; $n.Dispose()"#;
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps])
        .env("CS_TOAST_TITLE", title)
        .env("CS_TOAST_MSG", msg)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    hide_window(&mut cmd);
    let _ = run_with_timeout(cmd, Duration::from_secs(12));
}

fn send_toast(ev: &Event) {
    let title = format!("CrackSentinel [{} {}]", ev.verdict, ev.score);
    let mut msg = Path::new(&ev.path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| ev.path.clone());
    if ev.action == "quarantined" {
        msg.push_str(" (QUARANTINED)");
    }
    if !ev.top_finding.is_empty() {
        msg.push_str(" — ");
        msg.push_str(&ev.top_finding);
    }
    notify_toast(&title, &msg);
}

fn mod_unix(path: &Path) -> i64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Verdict;

    #[test]
    fn detects_partial_browser_and_torrent_downloads() {
        assert!(is_partial_download(Path::new("game.zip.crdownload")));
        assert!(is_partial_download(Path::new("setup.exe.!qb")));
        assert!(is_partial_download(Path::new("archive.part")));
        assert!(!is_partial_download(Path::new("setup.exe")));
    }

    #[test]
    fn quarantine_handles_same_second_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        let a = dir.path().join("a").join("drop.exe");
        let b = dir.path().join("b").join("drop.exe");
        fs::create_dir_all(a.parent().unwrap()).unwrap();
        fs::create_dir_all(b.parent().unwrap()).unwrap();
        fs::write(&a, b"first").unwrap();
        fs::write(&b, b"second").unwrap();

        let q1 = quarantine_to_dir(
            &vault,
            &FileResult {
                path: a.to_string_lossy().into_owned(),
                score: 90,
                verdict: Verdict::Malicious,
                ..Default::default()
            },
        )
        .unwrap();
        let q2 = quarantine_to_dir(
            &vault,
            &FileResult {
                path: b.to_string_lossy().into_owned(),
                score: 90,
                verdict: Verdict::Malicious,
                ..Default::default()
            },
        )
        .unwrap();
        assert_ne!(q1, q2);
        assert!(q1.exists() && q2.exists());
        assert!(!a.exists() && !b.exists());
    }
}
