//! 3-Layer Windows Active Protection (`Process Shield`, `Anti-Ransomware Canary Guard`,
//! `NetWatch + WFP Kernel Firewall` + `Defender CFA`) with offline CIDR C2 intel.
//!
//! Security & reliability improvements over Go:
//! - Eliminates `cmd.exe /c netsh ...` command injection: calls `netsh.exe` directly
//!   with argv slices when elevated, rejects `"`, `\r`, `\n`, `\0` in exe paths, and
//!   encodes UAC elevation wrappers via UTF-16LE `-EncodedCommand`.
//! - Fixes data race on `inspected_count`/`blocked_count` using `AtomicI64`.
//! - Retries `GetExtendedTcpTable` on `ERROR_INSUFFICIENT_BUFFER` (122) up to 3x.

use chrono::Local;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::model::{FileResult, Verdict};

pub type ScanFn = Arc<dyn Fn(&Path) -> Result<FileResult, String> + Send + Sync>;
pub type ToastFn = Arc<dyn Fn(&str, &str) + Send + Sync>;

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: String,
    pub time: String,
    pub layer: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub pid: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exe_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub score: i32,
    pub action: String,
    pub summary: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetConnection {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    pub state: String,
    pub pid: u32,
    pub process: String,
    pub exe_path: String,
    pub risk: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WfpRule {
    pub rule_name: String,
    pub exe_path: String,
    pub added_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Status {
    pub supported: bool,
    pub is_admin: bool,
    pub process_shield_on: bool,
    pub process_auto_kill: bool,
    pub watched_risky_dirs: Vec<String>,
    pub processes_inspected: i64,
    pub threats_blocked: i64,
    pub ransom_guard_on: bool,
    pub canary_paths: Vec<String>,
    pub canary_intact: bool,
    pub wfp_kernel_firewall: bool,
    pub defender_minifilter_on: bool,
    pub defender_cfa_enabled: bool,
    pub blocked_apps: Vec<WfpRule>,
    pub recent_events: Vec<AlertEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub process_shield_on: bool,
    #[serde(default = "default_true")]
    pub process_auto_kill: bool,
    #[serde(default)]
    pub ransom_guard_on: bool,
}

fn default_true() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            process_shield_on: false,
            process_auto_kill: true,
            ransom_guard_on: false,
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct PersistedShield {
    #[serde(default)]
    config: Config,
    #[serde(default)]
    blocked: Vec<WfpRule>,
    #[serde(default)]
    events: Vec<AlertEvent>,
}

struct ManagerState {
    cfg: Config,
    events: Vec<AlertEvent>,
    blocked: Vec<WfpRule>,
    proc_cancel: Option<Arc<AtomicBool>>,
    ransom_cancel: Option<Arc<AtomicBool>>,
    clean_cache: HashMap<String, i64>,
    canaries: HashMap<String, String>,
}

pub struct Manager {
    data_dir: PathBuf,
    scan_fn: Option<ScanFn>,
    toast_fn: Option<ToastFn>,
    state: Mutex<ManagerState>,
    inspected_count: AtomicI64,
    blocked_count: AtomicI64,
}

const CANARY_BANNER: &str = "=== DOKUMEN PROTEKSI ANTI-RANSOMWARE CRACKSENTINEL ===\r\n\
File umpan (Canary Honeypot) ini dijaga oleh CrackSentinel Active Shield.\r\n\
Jangan ubah atau hapus file ini selama Anti-Ransomware Guard aktif.\r\n";

impl Manager {
    pub fn new(data_dir: PathBuf, scan_fn: Option<ScanFn>, toast_fn: Option<ToastFn>) -> Arc<Self> {
        let m = Arc::new(Self {
            data_dir,
            scan_fn,
            toast_fn,
            state: Mutex::new(ManagerState {
                cfg: Config::default(),
                events: Vec::new(),
                blocked: Vec::new(),
                proc_cancel: None,
                ransom_cancel: None,
                clean_cache: HashMap::new(),
                canaries: HashMap::new(),
            }),
            inspected_count: AtomicI64::new(0),
            blocked_count: AtomicI64::new(0),
        });
        m.load_state();
        m
    }

    pub fn active(&self) -> bool {
        let g = self.state.lock().unwrap();
        g.proc_cancel.is_some() || g.ransom_cancel.is_some()
    }

    pub fn start_configured(self: &Arc<Self>) {
        let cfg = self.state.lock().unwrap().cfg.clone();
        let _ = self.apply_config(cfg);
    }

    pub fn stop_all(&self) {
        let mut g = self.state.lock().unwrap();
        if let Some(c) = g.proc_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
        if let Some(c) = g.ransom_cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
    }

    pub fn apply_config(self: &Arc<Self>, cfg: Config) -> Result<(), String> {
        let mut g = self.state.lock().unwrap();
        g.cfg = cfg.clone();

        if cfg.process_shield_on && g.proc_cancel.is_none() {
            let cancel = Arc::new(AtomicBool::new(false));
            g.proc_cancel = Some(cancel.clone());
            let me = Arc::clone(self);
            std::thread::spawn(move || me.run_process_shield_loop(cancel));
        } else if !cfg.process_shield_on {
            if let Some(c) = g.proc_cancel.take() {
                c.store(true, Ordering::Relaxed);
            }
        }

        if cfg.ransom_guard_on && g.ransom_cancel.is_none() {
            deploy_canaries_locked(&self.data_dir, &mut g.canaries);
            let cancel = Arc::new(AtomicBool::new(false));
            g.ransom_cancel = Some(cancel.clone());
            let me = Arc::clone(self);
            std::thread::spawn(move || me.run_ransom_guard_loop(cancel));
        } else if !cfg.ransom_guard_on {
            if let Some(c) = g.ransom_cancel.take() {
                c.store(true, Ordering::Relaxed);
            }
        }
        self.save_state_locked(&g);
        Ok(())
    }

    pub fn status(&self) -> Status {
        let mut st = {
            let g = self.state.lock().unwrap();
            let mut canary_paths = Vec::with_capacity(g.canaries.len());
            let mut intact = true;
            let ransom_on = g.ransom_cancel.is_some();
            for (p, want) in &g.canaries {
                canary_paths.push(p.clone());
                if ransom_on && !verify_file_sha256(Path::new(p), want) {
                    intact = false;
                }
            }
            Status {
                supported: platform_supported(),
                is_admin: is_process_elevated(),
                process_shield_on: g.proc_cancel.is_some(),
                process_auto_kill: g.cfg.process_auto_kill,
                watched_risky_dirs: risky_execution_dirs(),
                processes_inspected: self.inspected_count.load(Ordering::Relaxed),
                threats_blocked: self.blocked_count.load(Ordering::Relaxed),
                ransom_guard_on: ransom_on,
                canary_paths,
                canary_intact: intact,
                wfp_kernel_firewall: false,
                defender_minifilter_on: false,
                defender_cfa_enabled: false,
                blocked_apps: g.blocked.clone(),
                recent_events: g.events.clone(),
            }
        };
        let (wfp, wd_filter, cfa) = query_kernel_drivers_status();
        st.wfp_kernel_firewall = wfp;
        st.defender_minifilter_on = wd_filter;
        st.defender_cfa_enabled = cfa;
        st
    }

    pub fn record_event(&self, mut ev: AlertEvent) {
        if ev.time.is_empty() {
            ev.time = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }
        if ev.id.is_empty() {
            let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            ev.id = format!("sh_{ts}_{seq}");
        }
        let is_alert = ev.severity == "CRITICAL" || ev.severity == "HIGH";
        if is_alert {
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
        }
        {
            let mut g = self.state.lock().unwrap();
            g.events.insert(0, ev.clone());
            if g.events.len() > 120 {
                g.events.truncate(120);
            }
            self.save_state_locked(&g);
        }
        if is_alert {
            if let Some(ref toast) = self.toast_fn {
                let t = Arc::clone(toast);
                let title = format!("CrackSentinel Shield — {}", ev.layer);
                let body = ev.summary.clone();
                std::thread::spawn(move || t(&title, &body));
            }
        }
    }

    fn state_path(&self) -> Option<PathBuf> {
        if self.data_dir.as_os_str().is_empty() {
            None
        } else {
            Some(self.data_dir.join("shield.json"))
        }
    }

    fn load_state(&self) {
        let Some(p) = self.state_path() else {
            return;
        };
        let Ok(b) = fs::read(&p) else {
            return;
        };
        if let Ok(ps) = serde_json::from_slice::<PersistedShield>(&b) {
            let mut g = self.state.lock().unwrap();
            g.cfg = ps.config;
            g.blocked = ps.blocked;
            g.events = ps.events;
        }
    }

    fn save_state_locked(&self, g: &ManagerState) {
        let Some(p) = self.state_path() else {
            return;
        };
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let payload = PersistedShield {
            config: g.cfg.clone(),
            blocked: g.blocked.clone(),
            events: g.events.clone(),
        };
        if let Ok(b) = serde_json::to_vec_pretty(&payload) {
            let _ = fs::write(p, b);
        }
    }

    pub fn list_connections(&self) -> Result<Vec<NetConnection>, String> {
        platform::list_connections()
    }

    pub fn block_app_wfp(&self, exe_path: &str, pid: u32, kill_now: bool) -> Result<(), String> {
        let mut exe = exe_path.trim().to_string();
        if exe.is_empty() && pid > 4 {
            exe = platform::query_process_exe_path(pid);
        }
        if exe.is_empty() {
            return Err("lokasi file .exe proses tidak ditemukan".to_string());
        }
        if exe.contains('"') || exe.contains('\r') || exe.contains('\n') || exe.contains('\0') {
            return Err("jalur file mengandung karakter ilegal".to_string());
        }
        let clean_path = PathBuf::from(&exe);
        if !clean_path.is_file() {
            return Err(format!("file tidak ditemukan: {exe}"));
        }
        let clean_exe = clean_path.to_string_lossy().into_owned();
        let base = clean_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "app.exe".to_string());

        if kill_now && pid > 4 {
            let _ = suspend_process(pid);
            let _ = kill_process(pid);
        }

        let rule_name = format!("CrackSentinel_Block_{base}");
        platform::netsh_add_block_rule(&rule_name, &clean_exe)?;

        {
            let mut g = self.state.lock().unwrap();
            if !g.blocked.iter().any(|b| b.exe_path.eq_ignore_ascii_case(&clean_exe)) {
                g.blocked.insert(
                    0,
                    WfpRule {
                        rule_name,
                        exe_path: clean_exe.clone(),
                        added_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    },
                );
            }
            self.save_state_locked(&g);
        }

        self.record_event(AlertEvent {
            layer: "netwatch_wfp".into(),
            severity: "HIGH".into(),
            pid,
            process: base.clone(),
            exe_path: clean_exe,
            action: "wfp_blocked".into(),
            summary: format!(
                "Akses internet {base} diputus di level Kernel Windows (WFP Firewall)!"
            ),
            ..Default::default()
        });
        Ok(())
    }

    pub fn unblock_app_wfp(&self, exe_path: &str) -> Result<(), String> {
        let exe = exe_path.trim();
        if exe.is_empty() || exe.contains('"') || exe.contains('\r') || exe.contains('\n') {
            return Err("jalur file tidak valid".to_string());
        }
        let clean_path = PathBuf::from(exe);
        let base = clean_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "app.exe".to_string());
        let rule_name = format!("CrackSentinel_Block_{base}");
        platform::netsh_delete_block_rule(&rule_name, exe)?;
        {
            let mut g = self.state.lock().unwrap();
            g.blocked.retain(|b| !b.exe_path.eq_ignore_ascii_case(exe));
            self.save_state_locked(&g);
        }
        Ok(())
    }

    pub fn set_defender_cfa(&self, enable: bool) -> Result<(), String> {
        platform::set_defender_cfa(enable)
    }

    fn run_process_shield_loop(self: Arc<Self>, cancel: Arc<AtomicBool>) {
        let self_pid = std::process::id();
        let mut seen_pids: HashMap<u32, String> = HashMap::new();
        for p in platform::snapshot_running_processes() {
            seen_pids.insert(p.pid, p.exe_path);
        }

        while !cancel.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(850));
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let risky = risky_execution_dirs();
            let cur = platform::snapshot_running_processes();
            let mut alive = HashSet::with_capacity(cur.len());
            for p in cur {
                alive.insert(p.pid);
                if p.pid == self_pid {
                    continue;
                }
                if seen_pids.get(&p.pid).is_some_and(|prev| prev == &p.exe_path) {
                    continue;
                }
                seen_pids.insert(p.pid, p.exe_path.clone());
                if p.exe_path.is_empty() || !is_in_risky_dir(&p.exe_path, &risky) {
                    continue;
                }
                self.inspect_new_process(&p);
            }
            seen_pids.retain(|pid, _| alive.contains(pid));
        }
    }

    fn inspect_new_process(&self, p: &ProcSnapItem) {
        let path = Path::new(&p.exe_path);
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if meta.is_dir() {
            return;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cache_key = format!("{}|{}|{}", p.exe_path.to_ascii_lowercase(), meta.len(), mtime);

        let auto_kill = {
            let g = self.state.lock().unwrap();
            if g.clean_cache.contains_key(&cache_key) {
                return;
            }
            g.cfg.process_auto_kill
        };
        let Some(ref scan_fn) = self.scan_fn else {
            return;
        };

        let suspended = suspend_process(p.pid).is_ok();
        self.inspected_count.fetch_add(1, Ordering::Relaxed);

        let scan_res = scan_fn(path);
        match scan_res {
            Err(_) => {
                if suspended {
                    let _ = resume_process(p.pid);
                }
            }
            Ok(res) if res.verdict != Verdict::Malicious => {
                if suspended {
                    let _ = resume_process(p.pid);
                }
                if res.score < 30 {
                    let mut g = self.state.lock().unwrap();
                    if g.clean_cache.len() > 1024 {
                        g.clean_cache.clear();
                    }
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    g.clean_cache.insert(cache_key, now);
                }
                if res.verdict == Verdict::Suspicious {
                    self.record_event(AlertEvent {
                        layer: "process_shield".into(),
                        severity: "INFO".into(),
                        pid: p.pid,
                        process: p.name.clone(),
                        exe_path: p.exe_path.clone(),
                        score: res.score,
                        action: "allowed_suspicious".into(),
                        summary: format!(
                            "Proses {} (PID {}) memiliki indikator teknis (skor {}) namun bukan malware aktif — diizinkan lanjut.",
                            p.name, p.pid, res.score
                        ),
                        ..Default::default()
                    });
                }
            }
            Ok(res) => {
                let mut action = "suspended".to_string();
                let mut summary = format!(
                    "DICEGAT! Proses berbahaya {} (PID {}, skor {}) dibekukan (NtSuspendProcess) sebelum merusak PC!",
                    p.name, p.pid, res.score
                );
                if auto_kill && kill_process(p.pid).is_ok() {
                    action = "suspended_killed".to_string();
                    summary = format!(
                        "DIBLOKIR & DIMATIKAN! Malware {} (PID {}, skor {}) dihentikan paksa sebelum berjalan!",
                        p.name, p.pid, res.score
                    );
                }
                self.record_event(AlertEvent {
                    layer: "process_shield".into(),
                    severity: "CRITICAL".into(),
                    pid: p.pid,
                    process: p.name.clone(),
                    exe_path: p.exe_path.clone(),
                    score: res.score,
                    action,
                    summary,
                    ..Default::default()
                });
            }
        }
    }

    fn run_ransom_guard_loop(self: Arc<Self>, cancel: Arc<AtomicBool>) {
        let self_pid = std::process::id();
        while !cancel.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(1500));
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let canaries = self.state.lock().unwrap().canaries.clone();
            let tampered = canaries
                .iter()
                .find(|(cp, want)| !verify_file_sha256(Path::new(cp), want))
                .map(|(cp, _)| cp.clone());
            let Some(tampered_path) = tampered else {
                continue;
            };

            let risky = risky_execution_dirs();
            let mut stopped = Vec::new();
            for p in platform::snapshot_running_processes() {
                if p.pid == self_pid || !is_in_risky_dir(&p.exe_path, &risky) {
                    continue;
                }
                let _ = suspend_process(p.pid);
                if kill_process(p.pid).is_ok() {
                    stopped.push(format!("{} (PID {})", p.name, p.pid));
                }
            }

            {
                let mut g = self.state.lock().unwrap();
                deploy_canaries_locked(&self.data_dir, &mut g.canaries);
            }

            let suspect_note = if stopped.is_empty() {
                "tidak ada proses asing di folder rawan".to_string()
            } else {
                format!("proses mencurigakan dihentikan: {}", stopped.join(", "))
            };
            let base = Path::new(&tampered_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| tampered_path.clone());
            self.record_event(AlertEvent {
                layer: "ransom_guard".into(),
                severity: "CRITICAL".into(),
                exe_path: tampered_path,
                action: "ransom_frozen".into(),
                summary: format!(
                    "DARURAT ANTI-RANSOMWARE! File umpan {base} diubah/dienkripsi paksa ({suspect_note})!"
                ),
                ..Default::default()
            });
        }
    }
}

pub fn suspend_process(pid: u32) -> Result<(), String> {
    platform::suspend_process(pid)
}

pub fn resume_process(pid: u32) -> Result<(), String> {
    platform::resume_process(pid)
}

pub fn kill_process(pid: u32) -> Result<(), String> {
    platform::kill_process(pid)
}

pub fn platform_supported() -> bool {
    cfg!(windows)
}

pub fn is_process_elevated() -> bool {
    platform::is_process_elevated()
}

fn query_kernel_drivers_status() -> (bool, bool, bool) {
    platform::query_kernel_drivers_status()
}

#[derive(Debug, Clone)]
struct ProcSnapItem {
    pid: u32,
    name: String,
    exe_path: String,
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

pub fn risky_execution_dirs() -> Vec<String> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |p: PathBuf| {
        let s = p.to_string_lossy().trim().to_string();
        if s.is_empty() {
            return;
        }
        let low = s.to_ascii_lowercase();
        if seen.insert(low) {
            dirs.push(s);
        }
    };
    if let Some(home) = user_home_dir() {
        add(home.join("Downloads"));
        add(home.join("Desktop"));
    }
    add(std::env::temp_dir());
    if let Ok(app) = std::env::var("APPDATA") {
        add(PathBuf::from(app));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        add(PathBuf::from(local).join("Temp"));
    }
    for g in [r"C:\Games", r"D:\Games", r"E:\Games", r"F:\Games"] {
        let p = Path::new(g);
        if p.is_dir() {
            add(p.to_path_buf());
        }
    }
    dirs
}

fn norm_slash_path(p: &str) -> String {
    p.trim()
        .to_ascii_lowercase()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string()
}

pub fn is_in_risky_dir(exe_path: &str, risky: &[String]) -> bool {
    if exe_path.is_empty() {
        return false;
    }
    let low = norm_slash_path(exe_path);
    let base = low.rsplit('/').next().unwrap_or(&low);
    if matches!(
        base,
        "cracksentinel.exe"
            | "scanner.exe"
            | "scanner-batch.exe"
            | "scanner-label.exe"
            | "7z.exe"
            | "unrar.exe"
            | "yara64.exe"
            | "yara.exe"
            | "upx.exe"
            | "chrome.exe"
            | "msedge.exe"
            | "brave.exe"
            | "firefox.exe"
            | "code.exe"
            | "git.exe"
    ) {
        return false;
    }
    if low.starts_with("c:/windows/")
        || low.starts_with("c:/program files/")
        || low.starts_with("c:/program files (x86)/")
    {
        return false;
    }
    for rd in risky {
        let rd_low = norm_slash_path(rd);
        if !rd_low.is_empty() && (low == rd_low || low.starts_with(&format!("{rd_low}/"))) {
            return true;
        }
    }
    false
}

fn deploy_canaries_locked(data_dir: &Path, canaries: &mut HashMap<String, String>) {
    canaries.clear();
    let mut roots = Vec::new();
    if let Some(home) = user_home_dir() {
        for sub in ["Documents", "Pictures", "Desktop"] {
            let d = home.join(sub);
            if d.is_dir() {
                roots.push(d);
            }
        }
    }
    if roots.is_empty() && !data_dir.as_os_str().is_empty() {
        roots.push(data_dir.to_path_buf());
    }
    let hex_hash = hex::encode(Sha256::digest(CANARY_BANNER.as_bytes()));
    for r in roots {
        let cp = r.join("!000_CrackSentinel_Canary_Protected.docx.txt");
        if !verify_file_sha256(&cp, &hex_hash) {
            let _ = fs::write(&cp, CANARY_BANNER.as_bytes());
            platform::hide_canary_file(&cp);
        }
        canaries.insert(cp.to_string_lossy().into_owned(), hex_hash.clone());
    }
}

fn verify_file_sha256(path: &Path, want_hex: &str) -> bool {
    let Ok(b) = fs::read(path) else {
        return false;
    };
    hex::encode(Sha256::digest(&b)) == want_hex
}

// ---------------------------------------------------------------------------
// Offline CIDR C2 Intelligence + Outbound Connection Risk Scoring
// ---------------------------------------------------------------------------

struct CidrEntry {
    net: u32,
    mask: u32,
    service: &'static str,
    is_c2_bot: bool,
}

static CIDR_TABLE: Lazy<Vec<CidrEntry>> = Lazy::new(|| {
    const RAW: &[(&str, &str, bool)] = &[
        ("149.154.160.0/20", "Telegram Bot API / DC", true),
        ("91.108.4.0/22", "Telegram Bot API / DC", true),
        ("91.108.8.0/22", "Telegram Bot API / DC", true),
        ("91.108.12.0/22", "Telegram Bot API / DC", true),
        ("91.108.16.0/22", "Telegram Bot API / DC", true),
        ("91.108.56.0/22", "Telegram Bot API / DC", true),
        ("95.161.64.0/20", "Telegram Bot API / DC", true),
        ("162.159.128.0/19", "Discord / Cloudflare Edge", false),
        ("104.16.0.0/12", "Cloudflare CDN / Edge", false),
        ("172.64.0.0/13", "Cloudflare CDN / Edge", false),
        ("188.114.96.0/20", "Cloudflare CDN / Edge", false),
        ("1.1.1.0/24", "Cloudflare DNS (1.1.1.1)", false),
        ("1.0.0.0/24", "Cloudflare DNS (1.0.0.1)", false),
        ("155.133.224.0/19", "Valve / Steam Network", false),
        ("162.254.192.0/21", "Valve / Steam Network", false),
        ("185.25.180.0/22", "Valve / Steam Network", false),
        ("205.196.6.0/24", "Valve / Steam Network", false),
        ("208.64.200.0/22", "Valve / Steam Network", false),
        ("185.199.108.0/22", "GitHub Raw / Pages", false),
        ("140.82.112.0/20", "GitHub API / Git", false),
        ("8.8.8.0/24", "Google DNS (8.8.8.8)", false),
        ("8.8.4.0/24", "Google DNS (8.8.4.4)", false),
        ("142.250.0.0/15", "Google / YouTube", false),
        ("172.217.0.0/16", "Google / GCP", false),
        ("34.0.0.0/9", "Google Cloud (GCP)", false),
        ("35.184.0.0/13", "Google Cloud (GCP)", false),
        ("20.0.0.0/8", "Microsoft Azure", false),
        ("13.64.0.0/11", "Microsoft Azure", false),
        ("40.64.0.0/10", "Microsoft Cloud", false),
        ("52.96.0.0/12", "Microsoft 365 / Cloud", false),
    ];
    let mut out = Vec::with_capacity(RAW.len());
    for &(cidr, service, is_c2_bot) in RAW {
        if let Some((ip_s, bits_s)) = cidr.split_once('/') {
            if let (Ok(v4), Ok(bits)) = (ip_s.parse::<Ipv4Addr>(), bits_s.parse::<u32>()) {
                let mask = if bits == 0 {
                    0
                } else {
                    !0u32 << (32 - bits.min(32))
                };
                out.push(CidrEntry {
                    net: u32::from(v4) & mask,
                    mask,
                    service,
                    is_c2_bot,
                });
            }
        }
    }
    out
});

static DNS_CACHE: Lazy<RwLock<HashMap<String, String>>> = Lazy::new(|| RwLock::new(HashMap::new()));

pub fn identify_remote_service(remote_ip: &str, remote_port: u16) -> (String, bool, String) {
    let Ok(ip) = remote_ip.parse::<IpAddr>() else {
        return (String::new(), false, String::new());
    };
    let is_local = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    };
    if is_local {
        return ("Local / Private LAN".to_string(), false, String::new());
    }

    let host = DNS_CACHE
        .read()
        .ok()
        .and_then(|c| c.get(remote_ip).cloned())
        .unwrap_or_default();

    if let IpAddr::V4(v4) = ip {
        let u = u32::from(v4);
        for entry in CIDR_TABLE.iter() {
            if (u & entry.mask) == entry.net {
                return (entry.service.to_string(), entry.is_c2_bot, host);
            }
        }
    }

    match remote_port {
        3333 | 14444 | 45700 => return ("Stratum Mining Pool Port".into(), false, host),
        9001 | 9050 => return ("Tor Relay / SOCKS Port".into(), false, host),
        4444 | 1337 | 5555 | 6666 | 6667 | 7777 => {
            return ("Known RAT / Backdoor Port".into(), false, host);
        }
        _ => {}
    }
    if !host.is_empty() {
        return (host.clone(), false, host);
    }
    ("External Server".to_string(), false, String::new())
}

pub fn score_outbound_connection(
    proc_name: &str,
    exe_path: &str,
    remote_ip: &str,
    remote_port: u16,
    risky_dirs: &[String],
) -> (String, String) {
    if remote_ip.is_empty()
        || matches!(remote_ip, "0.0.0.0" | "127.0.0.1" | "::" | "::1")
        || remote_ip.starts_with("127.")
        || remote_ip.starts_with("10.")
        || remote_ip.starts_with("192.168.")
    {
        return ("CLEAN".into(), "Koneksi lokal / LAN internal".into());
    }
    let (svc, is_telegram_dc, _) = identify_remote_service(remote_ip, remote_port);
    let low_proc = proc_name.to_ascii_lowercase();
    let suspicious_port = matches!(
        remote_port,
        4444 | 1337 | 5555 | 6666 | 6667 | 7777 | 9001 | 9050 | 3333 | 14444 | 45700
    );

    if matches!(
        low_proc.as_str(),
        "powershell.exe"
            | "pwsh.exe"
            | "mshta.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "regsvr32.exe"
            | "rundll32.exe"
            | "certutil.exe"
            | "cmd.exe"
    ) {
        return (
            "HIGH".into(),
            format!(
                "LOLBin sistem ({proc_name}) terhubung langsung ke IP eksternal {remote_ip}:{remote_port} ({svc})!"
            ),
        );
    }

    if is_telegram_dc && !low_proc.contains("telegram") {
        return (
            "HIGH".into(),
            format!(
                "BAHAYA C2: Proses {proc_name} (bukan aplikasi Telegram!) mengirim koneksi ke server Telegram Bot API ({remote_ip}:{remote_port})!"
            ),
        );
    }

    let from_risky = is_in_risky_dir(exe_path, risky_dirs);
    if suspicious_port {
        return (
            "HIGH".into(),
            format!("Terhubung ke port C2/RAT/Miner berisiko tinggi (:{remote_port} · {svc})"),
        );
    }
    if from_risky {
        if svc.contains("Discord") || svc.contains("Cloudflare") {
            return (
                "MEDIUM".into(),
                "Program dari folder rawan terhubung ke Discord/Cloudflare Edge (waspada pengiriman webhook stealer)".into(),
            );
        }
        return (
            "MEDIUM".into(),
            format!("Program dari folder Downloads/Games/Temp mengakses internet keluar ({svc})"),
        );
    }
    ("CLEAN".into(), format!("Koneksi aplikasi standar ({svc})"))
}

// ---------------------------------------------------------------------------
// Platform Implementation (Windows native Win32/ntdll vs Non-Windows Stub)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod platform {
    use super::{
        identify_remote_service, risky_execution_dirs, score_outbound_connection, NetConnection,
        ProcSnapItem,
    };
    use crate::procutil::{encode_powershell_command, hide_window};
    use crate::yara::run_with_timeout;
    use std::collections::HashMap;
    use std::ffi::{c_void, OsStr};
    use std::net::Ipv4Addr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
        PROCESS_TERMINATE,
    };

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(process_handle: HANDLE) -> i32;
        fn NtResumeProcess(process_handle: HANDLE) -> i32;
    }

    pub fn is_process_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elev as *mut _ as *mut c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elev.TokenIsElevated != 0
        }
    }

    pub fn hide_canary_file(path: &Path) {
        let wide: Vec<u16> = OsStr::new(path)
            .encode_wide()
            .chain(Some(0))
            .collect();
        unsafe {
            SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_HIDDEN);
        }
    }

    pub fn query_process_exe_path(pid: u32) -> String {
        if pid <= 4 {
            return String::new();
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return String::new();
            }
            let mut buf = [0u16; 1024];
            let mut sz = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut sz);
            CloseHandle(h);
            if ok == 0 || sz == 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..sz as usize])
        }
    }

    pub fn suspend_process(pid: u32) -> Result<(), String> {
        unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h.is_null() {
                return Err(format!("OpenProcess({pid}) failed"));
            }
            let st = NtSuspendProcess(h);
            CloseHandle(h);
            if st != 0 {
                return Err(format!("NtSuspendProcess status 0x{:X}", st as u32));
            }
            Ok(())
        }
    }

    pub fn resume_process(pid: u32) -> Result<(), String> {
        unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h.is_null() {
                return Err(format!("OpenProcess({pid}) failed"));
            }
            let st = NtResumeProcess(h);
            CloseHandle(h);
            if st != 0 {
                return Err(format!("NtResumeProcess status 0x{:X}", st as u32));
            }
            Ok(())
        }
    }

    pub fn kill_process(pid: u32) -> Result<(), String> {
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return Err(format!("OpenProcess({pid}) failed"));
            }
            let ok = TerminateProcess(h, 1);
            CloseHandle(h);
            if ok == 0 {
                return Err(format!("TerminateProcess({pid}) failed"));
            }
            Ok(())
        }
    }

    pub(super) fn snapshot_running_processes() -> Vec<ProcSnapItem> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(160);
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
            loop {
                let pid = entry.th32ProcessID;
                if pid > 4 {
                    let nul = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
                    out.push(ProcSnapItem {
                        pid,
                        name,
                        exe_path: query_process_exe_path(pid),
                    });
                }
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
        out
    }

    pub fn list_connections() -> Result<Vec<NetConnection>, String> {
        let mut size = 0u32;
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; (size as usize) + 1024];
        let mut ret = ERROR_INSUFFICIENT_BUFFER;
        for _ in 0..3 {
            let mut sz = buf.len() as u32;
            ret = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut sz,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if ret == 0 {
                break;
            }
            if ret == ERROR_INSUFFICIENT_BUFFER {
                buf.resize((sz as usize).max(buf.len() * 2) + 1024, 0);
            } else {
                return Err(format!("GetExtendedTcpTable error {ret}"));
            }
        }
        if ret != 0 {
            return Err(format!("GetExtendedTcpTable error {ret}"));
        }
        if buf.len() < 4 {
            return Ok(Vec::new());
        }
        let num_entries = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();

        let proc_map: HashMap<u32, ProcSnapItem> = snapshot_running_processes()
            .into_iter()
            .map(|p| (p.pid, p))
            .collect();
        let risky = risky_execution_dirs();
        let mut out = Vec::new();
        let mut offset = 4usize;

        for _ in 0..num_entries {
            if offset + row_size > buf.len() {
                break;
            }
            let row: MIB_TCPROW_OWNER_PID = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const MIB_TCPROW_OWNER_PID)
            };
            offset += row_size;

            if row.dwState == 2 || row.dwRemoteAddr == 0 {
                continue;
            }
            let rem_ip = Ipv4Addr::from(row.dwRemoteAddr.to_le_bytes()).to_string();
            if rem_ip == "127.0.0.1" || rem_ip == "0.0.0.0" {
                continue;
            }
            let loc_ip = Ipv4Addr::from(row.dwLocalAddr.to_le_bytes()).to_string();
            let loc_port = ntohs(row.dwLocalPort);
            let rem_port = ntohs(row.dwRemotePort);

            let (pname, exe_path) = match proc_map.get(&row.dwOwningPid) {
                Some(pi) if !pi.name.is_empty() => (pi.name.clone(), pi.exe_path.clone()),
                _ if row.dwOwningPid == 4 => ("System".to_string(), String::new()),
                _ => (format!("PID-{}", row.dwOwningPid), String::new()),
            };
            let (svc, _, rhost) = identify_remote_service(&rem_ip, rem_port);
            let (risk, reason) =
                score_outbound_connection(&pname, &exe_path, &rem_ip, rem_port, &risky);
            out.push(NetConnection {
                protocol: "TCP".into(),
                local_addr: loc_ip,
                local_port: loc_port,
                remote_addr: rem_ip,
                remote_port: rem_port,
                remote_host: rhost,
                service: svc,
                state: tcp_state_name(row.dwState).into(),
                pid: row.dwOwningPid,
                process: pname,
                exe_path,
                risk,
                reason,
            });
        }

        out.sort_by(|a, b| {
            risk_rank(&b.risk)
                .cmp(&risk_rank(&a.risk))
                .then_with(|| a.process.cmp(&b.process))
        });
        Ok(out)
    }

    fn risk_rank(r: &str) -> u8 {
        match r {
            "HIGH" => 3,
            "MEDIUM" => 2,
            _ => 1,
        }
    }

    fn ntohs(p: u32) -> u16 {
        (((p & 0xFF) << 8) | ((p & 0xFF00) >> 8)) as u16
    }

    fn tcp_state_name(st: u32) -> &'static str {
        match st {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "ACTIVE",
        }
    }

    /// Hardened WFP Firewall add rule: invokes `netsh.exe` directly with an
    /// argument array (NO `cmd.exe /c`!), or via `-EncodedCommand` when UAC is needed.
    pub fn netsh_add_block_rule(rule_name: &str, clean_exe: &str) -> Result<(), String> {
        let args = [
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            format!("name={rule_name}"),
            "dir=out".to_string(),
            "action=block".to_string(),
            format!("program={clean_exe}"),
            "enable=yes".to_string(),
        ];
        run_netsh_args(&args)
    }

    pub fn netsh_delete_block_rule(rule_name: &str, clean_exe: &str) -> Result<(), String> {
        let args = [
            "advfirewall".to_string(),
            "firewall".to_string(),
            "delete".to_string(),
            "rule".to_string(),
            format!("name={rule_name}"),
            format!("program={clean_exe}"),
        ];
        run_netsh_args(&args)
    }

    fn run_netsh_args(args: &[String]) -> Result<(), String> {
        if is_process_elevated() {
            let mut cmd = Command::new("netsh.exe");
            cmd.args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            hide_window(&mut cmd);
            let out = run_with_timeout(cmd, Duration::from_secs(25))?;
            if !out.status.success() {
                let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Err(format!(
                    "gagal memasang rule WFP: exit {:?} ({msg})",
                    out.status.code()
                ));
            }
            return Ok(());
        }

        // Non-admin: pass arguments cleanly via PowerShell single-quoted array + -EncodedCommand
        let ps_array: Vec<String> = args
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "''")))
            .collect();
        let ps_script = format!(
            "$p = Start-Process -FilePath 'netsh.exe' -ArgumentList @({}) -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode",
            ps_array.join(",")
        );
        let enc = encode_powershell_command(&ps_script);
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &enc])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        hide_window(&mut cmd);
        let out = run_with_timeout(cmd, Duration::from_secs(30))?;
        if !out.status.success() {
            return Err(format!(
                "izin Administrator (UAC) dibatalkan atau gagal saat memasang blokir Kernel WFP (exit {:?})",
                out.status.code()
            ));
        }
        Ok(())
    }

    pub fn set_defender_cfa(enable: bool) -> Result<(), String> {
        let val = if enable { "Enabled" } else { "Disabled" };
        let inner = format!("Set-MpPreference -EnableControlledFolderAccess {val}");
        let enc_inner = encode_powershell_command(&inner);
        if is_process_elevated() {
            let mut cmd = Command::new("powershell.exe");
            cmd.args([
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                &enc_inner,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            hide_window(&mut cmd);
            let out = run_with_timeout(cmd, Duration::from_secs(25))?;
            return if out.status.success() {
                Ok(())
            } else {
                Err(format!("Defender CFA exit {:?}", out.status.code()))
            };
        }
        let uac = format!(
            "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-WindowStyle','Hidden','-EncodedCommand','{enc_inner}') -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
        );
        let enc_uac = encode_powershell_command(&uac);
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-EncodedCommand",
            &enc_uac,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        hide_window(&mut cmd);
        let out = run_with_timeout(cmd, Duration::from_secs(30))?;
        if !out.status.success() {
            return Err(
                "izin UAC dibatalkan atau Defender tidak mengizinkan perubahan Controlled Folder Access"
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn query_kernel_drivers_status() -> (bool, bool, bool) {
        let mut wfp = false;
        let mut wd_filter = false;
        let mut cfa = false;

        let mut c1 = Command::new("sc.exe");
        c1.args(["query", "bfe"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        hide_window(&mut c1);
        if let Ok(o) = run_with_timeout(c1, Duration::from_secs(3)) {
            if String::from_utf8_lossy(&o.stdout).contains("RUNNING") {
                wfp = true;
            }
        }

        let mut c2 = Command::new("sc.exe");
        c2.args(["query", "WdFilter"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        hide_window(&mut c2);
        if let Ok(o) = run_with_timeout(c2, Duration::from_secs(3)) {
            if String::from_utf8_lossy(&o.stdout).contains("RUNNING") {
                wd_filter = true;
            }
        }

        let mut c3 = Command::new("reg.exe");
        c3.args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            "/v",
            "EnableControlledFolderAccess",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        hide_window(&mut c3);
        if let Ok(o) = run_with_timeout(c3, Duration::from_secs(3)) {
            if String::from_utf8_lossy(&o.stdout).contains("0x1") {
                cfa = true;
            }
        }
        (wfp, wd_filter, cfa)
    }
}

#[cfg(not(windows))]
mod platform {
    use super::{NetConnection, ProcSnapItem};
    use std::path::Path;

    pub fn is_process_elevated() -> bool {
        false
    }
    pub fn hide_canary_file(_path: &Path) {}
    pub fn query_process_exe_path(_pid: u32) -> String {
        String::new()
    }
    pub fn suspend_process(_pid: u32) -> Result<(), String> {
        Err("Active Process Shield hanya didukung di Windows".into())
    }
    pub fn resume_process(_pid: u32) -> Result<(), String> {
        Err("Active Process Shield hanya didukung di Windows".into())
    }
    pub fn kill_process(_pid: u32) -> Result<(), String> {
        Err("Active Process Shield hanya didukung di Windows".into())
    }
    pub(super) fn snapshot_running_processes() -> Vec<ProcSnapItem> {
        Vec::new()
    }
    pub fn list_connections() -> Result<Vec<NetConnection>, String> {
        Ok(Vec::new())
    }
    pub fn netsh_add_block_rule(_rule_name: &str, _clean_exe: &str) -> Result<(), String> {
        Err("WFP Kernel Firewall hanya didukung di Windows".into())
    }
    pub fn netsh_delete_block_rule(_rule_name: &str, _clean_exe: &str) -> Result<(), String> {
        Err("WFP Kernel Firewall hanya didukung di Windows".into())
    }
    pub fn set_defender_cfa(_enable: bool) -> Result<(), String> {
        Err("Defender CFA hanya didukung di Windows".into())
    }
    pub fn query_kernel_drivers_status() -> (bool, bool, bool) {
        (false, false, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_intel_flags_non_telegram_to_telegram_dc_and_lolbin_c2() {
        let risky = vec![r"C:\Users\op\Downloads".to_string()];
        let (r1, msg1) = score_outbound_connection(
            "crack_setup.exe",
            r"C:\Users\op\Downloads\crack_setup.exe",
            "149.154.167.99",
            443,
            &risky,
        );
        assert_eq!(r1, "HIGH");
        assert!(msg1.contains("Telegram Bot API"));

        let (r2, _) = score_outbound_connection(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "1.2.3.4",
            443,
            &risky,
        );
        assert_eq!(r2, "HIGH");

        let (r3, _) = score_outbound_connection(
            "steam.exe",
            r"C:\Program Files (x86)\Steam\steam.exe",
            "155.133.230.10",
            443,
            &risky,
        );
        assert_eq!(r3, "CLEAN");
    }
}
