//! Axum HTTP Web UI, Extension Bridge, Async Scan Jobs, Quarantine Vault,
//! Active Shield API, PC Audit API, and SSE Desktop Lifecycle Server.
//!
//! 1:1 API parity with Go's `internal/ui` (all 43 routes + embedded `index.html`,
//! `favicon.png`, `favicon.ico`).

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use chrono::Local;
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use walkdir::WalkDir;

use crate::model::{DownloadSource, FileResult, Finding, Summary, Verdict};
use crate::motw;
use crate::online;
use crate::procutil::{encode_powershell_command, hide_window};
use crate::report;
use crate::scan::{self, Scanner};
use crate::shield;
use crate::sigfeed;
use crate::sysaudit;
use crate::updater;
use crate::version;
use crate::watch;
use crate::wininteg;
use crate::winsandbox;
use crate::yara::{self, run_with_timeout};

const INDEX_HTML: &[u8] = include_bytes!("../../../../internal/ui/web/index.html");
const FAVICON_PNG: &[u8] = include_bytes!("../../../../internal/ui/web/favicon.png");
const FAVICON_ICO: &[u8] = include_bytes!("../../../../internal/ui/web/favicon.ico");

#[derive(Clone)]
pub struct Options {
    pub addr: String,
    pub workers: usize,
    pub max_size_mb: i64,
    pub extract_depth: usize,
    pub extract_max_mb: i64,
    pub temp_dir: PathBuf,
    pub data_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub cache_path: PathBuf,
    pub corpus_path: PathBuf,
    pub online: Option<Arc<online::Client>>,
    pub yara: Option<Arc<yara::Runner>>,
    pub open_browser: bool,
    pub desktop_mode: bool,
    pub on_quit: Option<Arc<dyn Fn() + Send + Sync>>,
    pub watch_dir: String,
    pub public_mode: bool,
    pub allowed_origins: Vec<String>,
    pub access_key: String,
    pub max_upload_mb: i64,
    pub max_concurrent: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:8787".to_string(),
            workers: 3,
            max_size_mb: 512,
            extract_depth: 2,
            extract_max_mb: 500,
            temp_dir: PathBuf::new(),
            data_dir: PathBuf::new(),
            quarantine_dir: PathBuf::new(),
            cache_path: PathBuf::from(".gamecrack-cache.jsonl"),
            corpus_path: PathBuf::from("corpus.json"),
            online: None,
            yara: None,
            open_browser: false,
            desktop_mode: false,
            on_quit: None,
            watch_dir: String::new(),
            public_mode: false,
            allowed_origins: Vec::new(),
            access_key: String::new(),
            max_upload_mb: 0,
            max_concurrent: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryItem {
    pub id: String,
    pub time: String,
    pub source: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin_url: String,
    pub summary: Option<Summary>,
    pub top_verdict: String,
    pub max_score: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopSettings {
    pub workers: usize,
    pub max_size_mb: i64,
    pub extract_depth: usize,
    pub extract_max_mb: i64,
    pub temp_dir: String,
    pub quarantine_dir: String,
    pub skip_assets: bool,
    pub carve: bool,
    pub use_cache: bool,
    #[serde(rename = "vt_api_key", default, skip_serializing_if = "String::is_empty")]
    pub vt_key: String,
    #[serde(rename = "mb_api_key", default, skip_serializing_if = "String::is_empty")]
    pub mb_key: String,
    pub watch_auto_start: bool,
    pub watch_dir: String,
    pub watch_interval: u64,
    pub watch_quarantine: bool,
    pub watch_toast: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub quarantined_path: String,
    pub original_path: String,
    pub filename: String,
    pub size: i64,
    pub sha256: String,
    pub score: i32,
    pub verdict: String,
    pub quarantined_at: String,
    pub top_finding: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_source: Option<DownloadSource>,
}

struct ScanJobState {
    id: String,
    status: String,
    targets: Vec<String>,
    started_at: String,
    start_time: Instant,
    elapsed_ms: i64,
    files_scanned: usize,
    bytes_scanned: i64,
    malicious: usize,
    suspicious: usize,
    clean: usize,
    current_file: String,
    recent_flagged: Vec<FileResult>,
    history_id: String,
    result: Option<HistoryItem>,
    error: String,
}

struct ScanJob {
    inner: Mutex<ScanJobState>,
    cancel_flag: Arc<AtomicBool>,
}

impl ScanJob {
    fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
    }

    fn snapshot(&self, include_result: bool) -> Value {
        let g = self.inner.lock().unwrap();
        let elapsed = if g.status == "running" {
            g.start_time.elapsed().as_millis() as i64
        } else {
            g.elapsed_ms
        };
        let mut obj = json!({
            "id": g.id,
            "status": g.status,
            "targets": g.targets,
            "started_at": g.started_at,
            "elapsed_ms": elapsed,
            "files_scanned": g.files_scanned,
            "bytes_scanned": g.bytes_scanned,
            "malicious": g.malicious,
            "suspicious": g.suspicious,
            "clean": g.clean,
            "current_file": g.current_file,
            "recent_flagged": g.recent_flagged,
            "history_id": g.history_id,
            "error": g.error,
        });
        if include_result {
            if let Some(ref res) = g.result {
                obj["result"] = serde_json::to_value(res).unwrap_or(Value::Null);
            }
        }
        obj
    }
}

struct WatchState {
    cancel: Option<Arc<AtomicBool>>,
    active: bool,
    dir: String,
    quar: bool,
    toast: bool,
    events: Vec<watch::Event>,
}

struct UpdateCache {
    cached: Option<updater::ReleaseInfo>,
    at: Option<Instant>,
}

struct ServerState {
    opts: Options,
    history: Vec<HistoryItem>,
    flagged_path: HashMap<String, FileResult>,
    settings: DesktopSettings,
    jobs: HashMap<String, Arc<ScanJob>>,
    job_order: Vec<String>,
}

pub struct Server {
    inner: RwLock<ServerState>,
    public_mode: bool,
    desktop_mode: bool,
    allowed_origins: Vec<String>,
    access_key: String,
    max_upload_mb: i64,
    on_quit: Option<Arc<dyn Fn() + Send + Sync>>,
    seq: AtomicU64,
    scan_sem: Option<Arc<Semaphore>>,
    last_heartbeat: AtomicI64,
    active_clients: AtomicI64,
    seen_client: AtomicI64,
    update_cache: Mutex<UpdateCache>,
    watch_state: Mutex<WatchState>,
    shield_mgr: Option<Arc<shield::Manager>>,
}

impl Server {
    pub fn new(mut opts: Options) -> Arc<Self> {
        if opts.addr.is_empty() {
            opts.addr = "127.0.0.1:8787".to_string();
        }
        if opts.workers == 0 {
            opts.workers = 3;
        }
        if opts.max_size_mb <= 0 {
            opts.max_size_mb = 512;
        }
        if opts.extract_depth == 0 {
            opts.extract_depth = 2;
        }
        if opts.extract_max_mb <= 0 {
            opts.extract_max_mb = 500;
        }
        if opts.temp_dir.as_os_str().is_empty() {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    opts.temp_dir = dir.join("tmp");
                }
            }
        }
        if opts.quarantine_dir.as_os_str().is_empty() && !opts.public_mode {
            if !opts.data_dir.as_os_str().is_empty() {
                if let Some(parent) = opts.data_dir.parent() {
                    opts.quarantine_dir = parent.join("quarantine");
                }
            } else if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    opts.quarantine_dir = dir.join("quarantine");
                }
            }
        }
        if opts.cache_path.as_os_str().is_empty() {
            opts.cache_path = PathBuf::from(".gamecrack-cache.jsonl");
        }
        if opts.corpus_path.as_os_str().is_empty() {
            opts.corpus_path = PathBuf::from("corpus.json");
        }
        if opts.public_mode {
            if opts.max_upload_mb <= 0 {
                opts.max_upload_mb = 100;
            }
            if opts.max_concurrent == 0 {
                opts.max_concurrent = 2;
            }
        }
        let scan_sem = if opts.max_concurrent > 0 {
            Some(Arc::new(Semaphore::new(opts.max_concurrent)))
        } else {
            None
        };

        let settings = DesktopSettings {
            workers: opts.workers,
            max_size_mb: opts.max_size_mb,
            extract_depth: opts.extract_depth,
            extract_max_mb: opts.extract_max_mb,
            temp_dir: opts.temp_dir.to_string_lossy().into_owned(),
            quarantine_dir: opts.quarantine_dir.to_string_lossy().into_owned(),
            skip_assets: true,
            carve: true,
            use_cache: true,
            vt_key: String::new(),
            mb_key: String::new(),
            watch_auto_start: false,
            watch_dir: default_downloads_dir(),
            watch_interval: 4,
            watch_quarantine: false,
            watch_toast: true,
        };

        let public_mode = opts.public_mode;
        let desktop_mode = opts.desktop_mode;
        let allowed_origins = opts.allowed_origins.clone();
        let access_key = opts.access_key.clone();
        let max_upload_mb = opts.max_upload_mb;
        let on_quit = opts.on_quit.clone();
        let data_dir_for_shield = opts.data_dir.clone();

        let srv = Arc::new_cyclic(|weak: &std::sync::Weak<Server>| {
            let shield_mgr = if !public_mode {
                let w_srv = weak.clone();
                let scan_cb: shield::ScanFn = Arc::new(move |exe_path: &Path| {
                    let Some(s) = w_srv.upgrade() else {
                        return Err("server stopped".into());
                    };
                    let root = exe_path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf();
                    let cfg = s.base_scan_config(root, 1, false, false);
                    let (res, _) = scan::scan_one(cfg, exe_path)?;
                    Ok(res)
                });
                let toast_cb: shield::ToastFn = Arc::new(|title: &str, body: &str| {
                    watch::notify_toast(title, body);
                });
                Some(shield::Manager::new(
                    data_dir_for_shield,
                    Some(scan_cb),
                    Some(toast_cb),
                ))
            } else {
                None
            };

            Self {
                inner: RwLock::new(ServerState {
                    opts,
                    history: Vec::new(),
                    flagged_path: HashMap::new(),
                    settings,
                    jobs: HashMap::new(),
                    job_order: Vec::new(),
                }),
                public_mode,
                desktop_mode,
                allowed_origins,
                access_key,
                max_upload_mb,
                on_quit,
                seq: AtomicU64::new(0),
                scan_sem,
                last_heartbeat: AtomicI64::new(unix_now()),
                active_clients: AtomicI64::new(0),
                seen_client: AtomicI64::new(0),
                update_cache: Mutex::new(UpdateCache {
                    cached: None,
                    at: None,
                }),
                watch_state: Mutex::new(WatchState {
                    cancel: None,
                    active: false,
                    dir: String::new(),
                    quar: false,
                    toast: false,
                    events: Vec::new(),
                }),
                shield_mgr,
            }
        });

        srv.init_desktop_state();
        srv
    }

    pub fn router(self: &Arc<Self>) -> Router {
        let upload_route = if self.max_upload_mb > 0 {
            post(handle_upload).layer(DefaultBodyLimit::max(
                (self.max_upload_mb as usize).saturating_mul(1024 * 1024) + (2 << 20),
            ))
        } else {
            post(handle_upload).layer(DefaultBodyLimit::disable())
        };

        Router::new()
            .route("/", get(handle_index))
            .route("/favicon.png", get(handle_favicon_png))
            .route("/favicon.ico", get(handle_favicon_ico))
            .route("/api/health", get(handle_health))
            .route("/api/dashboard", get(handle_dashboard))
            .route("/api/upload", upload_route)
            .route("/api/scan-paths", post(handle_scan_paths))
            .route("/api/jobs", get(handle_jobs_list))
            .route("/api/jobs/scan-paths", post(handle_job_start_scan_paths))
            .route("/api/jobs/:id", get(handle_job_get))
            .route("/api/jobs/:id/cancel", post(handle_job_cancel))
            .route("/api/check-url", post(handle_check_url))
            .route("/api/pick", post(handle_pick))
            .route("/api/quarantine", post(handle_quarantine))
            .route("/api/quarantine/list", get(handle_quarantine_list))
            .route("/api/quarantine/restore", post(handle_quarantine_restore))
            .route("/api/quarantine/delete", post(handle_quarantine_delete))
            .route("/api/history", get(handle_history))
            .route("/api/history/clear", post(handle_history_clear))
            .route("/api/history/:id", get(handle_history_detail))
            .route("/api/report/:id_ext", get(handle_report_download))
            .route("/api/watch/status", get(handle_watch_status))
            .route("/api/watch/start", post(handle_watch_start))
            .route("/api/watch/stop", post(handle_watch_stop))
            .route("/api/corpus/label", post(handle_corpus_label))
            .route("/api/settings", get(handle_settings_get).post(handle_settings_post))
            .route("/api/cache/clear", post(handle_cache_clear))
            .route("/api/open-explorer", post(handle_open_explorer))
            .route("/api/desktop/shortcut", post(handle_desktop_shortcut))
            .route("/api/app/heartbeat", any(handle_app_heartbeat))
            .route("/api/app/stream", get(handle_app_stream))
            .route("/api/app/quit", post(handle_app_quit))
            .route("/api/update/check", get(handle_update_check))
            .route("/api/update/apply", post(handle_update_apply))
            .route("/api/signatures/status", get(handle_signatures_status))
            .route("/api/signatures/sync", post(handle_signatures_sync))
            .route("/api/audit/run", post(handle_audit_run))
            .route("/api/audit/fix", post(handle_audit_fix))
            .route("/api/sandbox/status", get(handle_sandbox_status))
            .route("/api/sandbox/launch", post(handle_sandbox_launch))
            .route(
                "/api/windows/integration",
                get(handle_win_integ_get).post(handle_win_integ_post),
            )
            .route("/api/shield/status", get(handle_shield_status))
            .route("/api/shield/config", post(handle_shield_config))
            .route("/api/shield/netwatch", get(handle_shield_netwatch))
            .route("/api/shield/block", post(handle_shield_block))
            .route("/api/shield/unblock", post(handle_shield_unblock))
            .route("/api/shield/kill", post(handle_shield_kill))
            .route("/api/shield/cfa", post(handle_shield_cfa))
            .layer(middleware::from_fn_with_state(Arc::clone(self), origin_guard))
            .with_state(Arc::clone(self))
    }

    pub async fn bind_loopback(&self) -> Result<(TcpListener, String), String> {
        let mut addr_str = self.inner.read().unwrap().opts.addr.clone();
        if addr_str.starts_with(':') {
            if self.public_mode {
                addr_str = format!("0.0.0.0{addr_str}");
            } else {
                addr_str = format!("127.0.0.1{addr_str}");
            }
        }
        if !self.public_mode {
            if let Some((host, _port)) = addr_str.rsplit_once(':') {
                let h = host.trim_matches(|c| c == '[' || c == ']');
                if !matches!(h, "127.0.0.1" | "localhost" | "::1") {
                    return Err(format!(
                        "refusing to bind UI server to non-loopback address {addr_str:?} (use 127.0.0.1 or -public)"
                    ));
                }
            }
        }
        let listener = TcpListener::bind(&addr_str)
            .await
            .map_err(|e| e.to_string())?;
        let local: SocketAddr = listener.local_addr().map_err(|e| e.to_string())?;
        Ok((listener, format!("http://{local}")))
    }

    pub fn start_background_services(self: &Arc<Self>) {
        let (watch_dir, auto_start, wdir, wint, wquar, wtoast) = {
            let g = self.inner.read().unwrap();
            (
                g.opts.watch_dir.clone(),
                g.settings.watch_auto_start,
                g.settings.watch_dir.clone(),
                g.settings.watch_interval,
                g.settings.watch_quarantine,
                g.settings.watch_toast,
            )
        };
        if !watch_dir.is_empty() {
            let _ = self.start_watch(&watch_dir, 4, false, true);
        } else if !self.public_mode && auto_start && !wdir.is_empty() {
            let _ = self.start_watch(&wdir, wint, wquar, wtoast);
        }
        if !self.public_mode {
            if let Some(ref mgr) = self.shield_mgr {
                mgr.start_configured();
            }
        }
    }

    pub async fn listen_and_serve(self: &Arc<Self>) -> Result<(), String> {
        let (listener, url) = self.bind_loopback().await?;
        let (temp_dir, open_br) = {
            let g = self.inner.read().unwrap();
            (g.opts.temp_dir.clone(), g.opts.open_browser)
        };
        println!("CrackSentinel UI {} listening on {url}", version::short());
        println!("  temp dir : {}", temp_dir.display());
        println!("  press Ctrl+C to stop");

        if open_br {
            let u = url.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(350));
                open_browser(&u);
            });
        }
        self.start_background_services();
        axum::serve(listener, self.router())
            .await
            .map_err(|e| e.to_string())
    }

    pub fn stop_background_services(&self) {
        self.stop_watch();
        if let Some(ref mgr) = self.shield_mgr {
            mgr.stop_all();
        }
    }

    pub fn last_heartbeat(&self) -> i64 {
        self.last_heartbeat.load(Ordering::Relaxed)
    }

    pub fn active_clients(&self) -> i64 {
        self.active_clients.load(Ordering::Relaxed)
    }

    pub fn seen_client(&self) -> bool {
        self.seen_client.load(Ordering::Relaxed) > 0
    }

    pub fn active_jobs(&self) -> usize {
        let g = self.inner.read().unwrap();
        g.jobs
            .values()
            .filter(|j| j.inner.lock().unwrap().status == "running")
            .count()
    }

    pub fn watch_active(&self) -> bool {
        self.watch_state.lock().unwrap().active
    }

    pub fn shield_active(&self) -> bool {
        self.shield_mgr.as_ref().is_some_and(|m| m.active())
    }

    pub fn shield_states(&self) -> (bool, bool, bool) {
        let w_on = self.watch_active();
        if let Some(ref m) = self.shield_mgr {
            let st = m.status();
            (st.process_shield_on, st.ransom_guard_on, w_on)
        } else {
            (false, false, w_on)
        }
    }

    pub fn toggle_process_shield(&self) {
        if let Some(ref m) = self.shield_mgr {
            let st = m.status();
            let _ = m.apply_config(shield::Config {
                process_shield_on: !st.process_shield_on,
                process_auto_kill: st.process_auto_kill,
                ransom_guard_on: st.ransom_guard_on,
            });
        }
    }

    pub fn toggle_ransom_guard(&self) {
        if let Some(ref m) = self.shield_mgr {
            let st = m.status();
            let _ = m.apply_config(shield::Config {
                process_shield_on: st.process_shield_on,
                process_auto_kill: st.process_auto_kill,
                ransom_guard_on: !st.ransom_guard_on,
            });
        }
    }

    fn init_desktop_state(&self) {
        if self.public_mode {
            return;
        }
        let data_dir = self.inner.read().unwrap().opts.data_dir.clone();
        if data_dir.as_os_str().is_empty() {
            return;
        }
        let _ = fs::create_dir_all(&data_dir);
        let _ = sigfeed::global().load_local(&data_dir.join("live-signatures.json"));
        self.load_settings();
        self.load_history();
    }

    fn settings_path(&self) -> Option<PathBuf> {
        let d = &self.inner.read().unwrap().opts.data_dir;
        if d.as_os_str().is_empty() {
            None
        } else {
            Some(d.join("settings.json"))
        }
    }

    fn history_path(&self) -> Option<PathBuf> {
        let d = &self.inner.read().unwrap().opts.data_dir;
        if d.as_os_str().is_empty() {
            None
        } else {
            Some(d.join("history.json"))
        }
    }

    fn load_settings(&self) {
        let Some(p) = self.settings_path() else {
            return;
        };
        let Ok(b) = fs::read(&p) else {
            return;
        };
        if let Ok(st) = serde_json::from_slice::<DesktopSettings>(&b) {
            let mut g = self.inner.write().unwrap();
            apply_settings_locked(&mut g, st);
        }
    }

    fn save_settings(&self) -> Result<(), String> {
        if self.public_mode {
            return Ok(());
        }
        let Some(p) = self.settings_path() else {
            return Ok(());
        };
        let st = self.inner.read().unwrap().settings.clone();
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let b = serde_json::to_vec_pretty(&st).map_err(|e| e.to_string())?;
        fs::write(&p, b).map_err(|e| e.to_string())
    }

    fn load_history(&self) {
        let Some(p) = self.history_path() else {
            return;
        };
        let Ok(b) = fs::read(&p) else {
            return;
        };
        let Ok(mut items) = serde_json::from_slice::<Vec<HistoryItem>>(&b) else {
            return;
        };
        if items.len() > 100 {
            items = items.split_off(items.len() - 100);
        }
        let mut g = self.inner.write().unwrap();
        for it in &items {
            if it.source == "drag-drop" {
                continue;
            }
            if let Some(ref sum) = it.summary {
                for r in &sum.results {
                    if !r.skipped && r.score >= 30 && Path::new(&r.path).is_absolute() {
                        g.flagged_path.insert(r.path.clone(), r.clone());
                    }
                }
            }
        }
        g.history = items;
    }

    fn persist_history(&self) {
        if self.public_mode {
            return;
        }
        let Some(p) = self.history_path() else {
            return;
        };
        let cp = self.inner.read().unwrap().history.clone();
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(b) = serde_json::to_vec(&cp) {
            let mut tmp = p.as_os_str().to_os_string();
            tmp.push(".tmp");
            let tmp_p = PathBuf::from(tmp);
            if fs::write(&tmp_p, b).is_ok() {
                if fs::rename(&tmp_p, &p).is_err() {
                    let _ = fs::copy(&tmp_p, &p);
                    let _ = fs::remove_file(&tmp_p);
                }
            }
        }
    }

    fn base_scan_config(&self, root: PathBuf, extract_depth: usize, use_online: bool, carve: bool) -> scan::Config {
        let g = self.inner.read().unwrap();
        let oc = if use_online && g.opts.online.as_ref().is_some_and(|o| o.enabled()) {
            g.opts.online.clone()
        } else {
            None
        };
        scan::Config {
            root,
            workers: g.opts.workers,
            max_size_mb: g.opts.max_size_mb,
            skip_assets: g.settings.skip_assets,
            use_cache: g.settings.use_cache,
            cache_path: g.opts.cache_path.clone(),
            quiet: true,
            full_read_mb: 32,
            online: oc,
            yara: g.opts.yara.clone(),
            extract_depth,
            extract_max_mb: g.opts.extract_max_mb,
            temp_dir: if g.opts.temp_dir.as_os_str().is_empty() {
                None
            } else {
                Some(g.opts.temp_dir.clone())
            },
            carve,
            carve_max_mb: 16384,
            ..Default::default()
        }
    }

    fn record_history(&self, source: &str, target: &str, origin_url: &str, sum: Summary) -> HistoryItem {
        let id = format!(
            "{}-{}",
            unix_now(),
            self.seq.fetch_add(1, Ordering::Relaxed) + 1
        );
        let mut top_v = "CLEAN";
        let mut max_s = 0i32;
        for r in &sum.results {
            if r.skipped {
                continue;
            }
            if r.score > max_s {
                max_s = r.score;
            }
            if r.verdict == Verdict::Malicious {
                top_v = "MALICIOUS";
            } else if r.verdict == Verdict::Suspicious && top_v != "MALICIOUS" {
                top_v = "SUSPICIOUS";
            }
        }
        let item = HistoryItem {
            id,
            time: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            source: source.to_string(),
            target: target.to_string(),
            origin_url: origin_url.to_string(),
            summary: Some(sum),
            top_verdict: top_v.to_string(),
            max_score: max_s,
        };
        {
            let mut g = self.inner.write().unwrap();
            if source != "drag-drop" {
                if let Some(ref s) = item.summary {
                    for r in &s.results {
                        if !r.skipped && r.score >= 30 && Path::new(&r.path).is_absolute() {
                            g.flagged_path.insert(r.path.clone(), r.clone());
                        }
                    }
                }
            }
            g.history.push(item.clone());
            if g.history.len() > 100 {
                let drop_n = g.history.len() - 100;
                g.history.drain(..drop_n);
            }
        }
        self.persist_history();
        item
    }

    pub fn start_watch(self: &Arc<Self>, dir: &str, interval: u64, quarantine: bool, toast: bool) -> Result<(), String> {
        let p = Path::new(dir);
        if !p.is_dir() {
            return Err(format!("folder not found: {dir}"));
        }
        self.stop_watch();
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut ws = self.watch_state.lock().unwrap();
            ws.cancel = Some(cancel.clone());
            ws.active = true;
            ws.dir = dir.to_string();
            ws.quar = quarantine;
            ws.toast = toast;
        }
        let extract_depth = self.inner.read().unwrap().opts.extract_depth;
        let scan_cfg = self.base_scan_config(p.to_path_buf(), extract_depth, false, true);
        let me = Arc::clone(self);
        let me_done = Arc::clone(self);
        let dir_owned = dir.to_string();

        let wcfg = watch::Config {
            root: p.to_path_buf(),
            interval_sec: interval.max(2),
            quarantine,
            toast,
            threat_score: 70,
            notify_score: 30,
            settle_sec: 2,
            quiet: true,
            scan: scan_cfg,
            cancel: Some(cancel),
            on_event: Some(Arc::new(move |ev: &watch::Event, fr: &FileResult| {
                {
                    let mut ws = me.watch_state.lock().unwrap();
                    ws.events.insert(0, ev.clone());
                    if ws.events.len() > 100 {
                        ws.events.truncate(100);
                    }
                }
                if fr.score >= 30 {
                    let mut sum = Summary {
                        files_scanned: 1,
                        bytes_scanned: fr.size,
                        results: vec![fr.clone()],
                        ..Default::default()
                    };
                    recount_summary(&mut sum);
                    let base = Path::new(&fr.path)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| fr.path.clone());
                    me.record_history("watch", &base, &ev.origin_url, sum);
                }
            })),
            ..Default::default()
        };

        std::thread::spawn(move || {
            let _ = watch::run(wcfg);
            let mut ws = me_done.watch_state.lock().unwrap();
            if ws.dir == dir_owned {
                ws.active = false;
            }
        });
        Ok(())
    }

    pub fn stop_watch(&self) {
        let mut ws = self.watch_state.lock().unwrap();
        if let Some(c) = ws.cancel.take() {
            c.store(true, Ordering::Relaxed);
        }
        ws.active = false;
    }

    fn quarantine_roots(&self) -> Vec<PathBuf> {
        let mut seen = HashSet::new();
        let mut roots = Vec::new();
        let mut add = |p: PathBuf| {
            if p.as_os_str().is_empty() {
                return;
            }
            let abs = if p.is_absolute() {
                p
            } else {
                std::env::current_dir()
                    .map(|c| c.join(&p))
                    .unwrap_or(p)
            };
            let key = abs.to_string_lossy().to_ascii_lowercase();
            if abs.is_dir() && seen.insert(key) {
                roots.push(abs);
            }
        };
        let qdir = self.inner.read().unwrap().opts.quarantine_dir.clone();
        add(qdir);
        let wdir = self.watch_state.lock().unwrap().dir.clone();
        if !wdir.is_empty() {
            add(PathBuf::from(wdir).join(".quarantine"));
        }
        let dl = default_downloads_dir();
        if !dl.is_empty() {
            add(PathBuf::from(dl).join(".quarantine"));
        }
        roots
    }

    fn collect_quarantine_items(&self) -> Vec<QuarantineItem> {
        let roots = self.quarantine_roots();
        let mut items = Vec::new();
        let mut seen = HashSet::new();
        #[derive(Deserialize, Default)]
        struct QMeta {
            #[serde(default)]
            original_path: String,
            #[serde(default)]
            sha256: String,
            #[serde(default)]
            score: i32,
            #[serde(default)]
            verdict: String,
            #[serde(default)]
            findings: Vec<Finding>,
            #[serde(default)]
            download_source: Option<DownloadSource>,
            #[serde(default)]
            quarantined_at: String,
        }
        for root in roots {
            for entry in WalkDir::new(root).into_iter().filter_map(Result::ok) {
                if !entry.file_type().is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !name.ends_with(".quarantined.json") {
                    continue;
                }
                let json_path = entry.path();
                let json_str = json_path.to_string_lossy();
                let q_path_str = json_str.strip_suffix(".json").unwrap_or(&json_str).to_string();
                let key = q_path_str.to_ascii_lowercase();
                if !seen.insert(key) {
                    continue;
                }
                let q_path = Path::new(&q_path_str);
                let Ok(st) = fs::metadata(q_path) else {
                    continue;
                };
                let Ok(b) = fs::read(json_path) else {
                    continue;
                };
                let meta: QMeta = serde_json::from_slice(&b).unwrap_or_default();
                let mut top = String::new();
                let mut best_sev = -1;
                for f in &meta.findings {
                    if f.severity > best_sev {
                        best_sev = f.severity;
                        top = format!("{}: {}", f.rule, f.detail);
                    }
                }
                let fname = Path::new(&meta.original_path)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty() && s != ".")
                    .unwrap_or_else(|| {
                        q_path
                            .file_name()
                            .map(|s| {
                                s.to_string_lossy()
                                    .strip_suffix(".quarantined")
                                    .unwrap_or(&s.to_string_lossy())
                                    .to_string()
                            })
                            .unwrap_or_default()
                    });
                items.push(QuarantineItem {
                    quarantined_path: q_path_str,
                    original_path: meta.original_path,
                    filename: fname,
                    size: st.len() as i64,
                    sha256: meta.sha256,
                    score: meta.score,
                    verdict: meta.verdict,
                    quarantined_at: meta.quarantined_at,
                    top_finding: top,
                    findings: meta.findings,
                    download_source: meta.download_source,
                });
            }
        }
        items.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
        items
    }

    fn find_quarantine_item(&self, q_path: &str) -> Option<QuarantineItem> {
        let want = q_path.trim().replace('/', "\\").to_ascii_lowercase();
        self.collect_quarantine_items()
            .into_iter()
            .find(|it| it.quarantined_path.replace('/', "\\").to_ascii_lowercase() == want)
    }
}

fn apply_settings_locked(g: &mut ServerState, mut st: DesktopSettings) {
    st.workers = st.workers.clamp(1, 16);
    if st.max_size_mb < 16 {
        st.max_size_mb = 512;
    }
    st.extract_depth = st.extract_depth.min(4);
    if st.extract_max_mb < 50 {
        st.extract_max_mb = 500;
    }
    if st.temp_dir.trim().is_empty() {
        st.temp_dir = g.opts.temp_dir.to_string_lossy().into_owned();
    }
    if st.quarantine_dir.trim().is_empty() {
        st.quarantine_dir = g.opts.quarantine_dir.to_string_lossy().into_owned();
    }
    if st.watch_interval < 2 {
        st.watch_interval = 4;
    }
    if st.watch_dir.trim().is_empty() {
        st.watch_dir = default_downloads_dir();
    }
    g.opts.workers = st.workers;
    g.opts.max_size_mb = st.max_size_mb;
    g.opts.extract_depth = st.extract_depth;
    g.opts.extract_max_mb = st.extract_max_mb;
    g.opts.temp_dir = PathBuf::from(&st.temp_dir);
    g.opts.quarantine_dir = PathBuf::from(&st.quarantine_dir);
    if !st.vt_key.is_empty() || !st.mb_key.is_empty() {
        g.opts.online = Some(Arc::new(online::Client::new(
            &st.vt_key,
            &st.mb_key,
            Duration::from_secs(16),
        )));
    }
    g.settings = st;
}

// ---------------------------------------------------------------------------
// Middleware: Origin Guard + Constant-Time AccessKey Auth
// ---------------------------------------------------------------------------

async fn origin_guard(
    State(srv): State<Arc<Server>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_default();

    let mut cors_origin: Option<String> = None;
    if let Some(ref orig) = origin {
        let mut allowed = orig.starts_with("http://127.0.0.1")
            || orig.starts_with("http://localhost")
            || orig.starts_with("chrome-extension://")
            || orig.starts_with("edge-extension://")
            || orig.starts_with("moz-extension://");
        if !allowed && !host.is_empty() {
            if orig == &format!("https://{host}") || orig == &format!("http://{host}") {
                allowed = true;
            }
        }
        if !allowed {
            let trimmed = orig.trim_end_matches('/');
            for ao in &srv.allowed_origins {
                if trimmed.eq_ignore_ascii_case(ao.trim_end_matches('/')) {
                    allowed = true;
                    break;
                }
            }
        }
        if !allowed {
            return (StatusCode::FORBIDDEN, "forbidden cross-origin request").into_response();
        }
        cors_origin = Some(orig.clone());
    }

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        attach_cors(resp.headers_mut(), cors_origin.as_deref());
        return resp;
    }

    let path = req.uri().path();
    if !srv.access_key.is_empty() && path.starts_with("/api/") && path != "/api/health" {
        let mut got = req
            .headers()
            .get("x-access-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if got.is_empty() {
            if let Some(q) = req.uri().query() {
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "key" {
                            got = v.to_string();
                            break;
                        }
                    }
                }
            }
        }
        let ok = got.len() == srv.access_key.len()
            && bool::from(got.as_bytes().ct_eq(srv.access_key.as_bytes()));
        if !ok {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "access key required" })),
            )
                .into_response();
            attach_cors(resp.headers_mut(), cors_origin.as_deref());
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    attach_cors(resp.headers_mut(), cors_origin.as_deref());
    resp
}

fn attach_cors(headers: &mut HeaderMap, origin: Option<&str>) {
    if let Some(orig) = origin {
        if let Ok(v) = HeaderValue::from_str(orig) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
        }
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type, X-Access-Key"),
        );
    }
}

// ---------------------------------------------------------------------------
// Static Asset Handlers
// ---------------------------------------------------------------------------

async fn handle_index() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
}

async fn handle_favicon_png() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_PNG,
    )
}

async fn handle_favicon_ico() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_ICO,
    )
}

// ---------------------------------------------------------------------------
// Core API Handlers
// ---------------------------------------------------------------------------

async fn handle_health(State(s): State<Arc<Server>>) -> impl IntoResponse {
    let (watching, wdir, wq, wt) = {
        let ws = s.watch_state.lock().unwrap();
        (ws.active, ws.dir.clone(), ws.quar, ws.toast)
    };
    let (workers, online_on, yara_on) = {
        let g = s.inner.read().unwrap();
        (
            g.opts.workers,
            g.opts.online.as_ref().is_some_and(|o| o.enabled()),
            g.opts.yara.is_some(),
        )
    };
    Json(json!({
        "status": "ok",
        "version": version::short(),
        "sig_db": sigfeed::global().status().version,
        "workers": workers,
        "public_mode": s.public_mode,
        "desktop_mode": s.desktop_mode,
        "auth_required": !s.access_key.is_empty(),
        "max_upload_mb": s.max_upload_mb,
        "yara": yara_on,
        "online": online_on,
        "watching": watching,
        "shield_active": s.shield_active(),
        "watch_dir": if s.public_mode { String::new() } else { wdir },
        "watch_quarantine": wq,
        "watch_toast": wt,
        "default_downloads": if s.public_mode { String::new() } else { default_downloads_dir() },
    }))
}

async fn handle_dashboard(State(s): State<Arc<Server>>) -> impl IntoResponse {
    let (watching, wdir, mut w_events) = {
        let ws = s.watch_state.lock().unwrap();
        (ws.active, ws.dir.clone(), ws.events.clone())
    };
    w_events.truncate(8);

    let (
        total_scans,
        total_files,
        total_mal,
        total_sus,
        total_clean,
        recents,
        workers,
        temp_dir,
        quar_dir,
        cache_path,
        online_on,
        yara_on,
        yara_rules,
        active_jobs,
    ) = {
        let g = s.inner.read().unwrap();
        let total_scans = g.history.len();
        let mut total_files = 0usize;
        let mut total_mal = 0usize;
        let mut total_sus = 0usize;
        let mut total_clean = 0usize;
        let mut recents = Vec::new();
        for h in g.history.iter().rev() {
            if let Some(ref sum) = h.summary {
                total_files += sum.files_scanned;
                total_mal += sum.malicious;
                total_sus += sum.suspicious;
                total_clean += sum.clean;
            }
            if recents.len() < 8 {
                let (sc, mal, sus, dur) = h
                    .summary
                    .as_ref()
                    .map(|sum| (sum.files_scanned, sum.malicious, sum.suspicious, sum.duration_ms))
                    .unwrap_or((0, 0, 0, 0));
                recents.push(json!({
                    "id": h.id,
                    "time": h.time,
                    "source": h.source,
                    "target": h.target,
                    "top_verdict": h.top_verdict,
                    "max_score": h.max_score,
                    "files_scanned": sc,
                    "malicious": mal,
                    "suspicious": sus,
                    "duration_ms": dur,
                }));
            }
        }
        let active_jobs = g
            .jobs
            .values()
            .filter(|j| j.inner.lock().unwrap().status == "running")
            .count();
        let yr_rules = g.opts.yara.as_ref().map(|y| y.rules_loaded).unwrap_or(0);
        (
            total_scans,
            total_files,
            total_mal,
            total_sus,
            total_clean,
            recents,
            g.opts.workers,
            g.opts.temp_dir.to_string_lossy().into_owned(),
            g.opts.quarantine_dir.to_string_lossy().into_owned(),
            g.opts.cache_path.to_string_lossy().into_owned(),
            g.opts.online.as_ref().is_some_and(|o| o.enabled()),
            g.opts.yara.is_some(),
            yr_rules,
            active_jobs,
        )
    };

    let (has_7z, has_unrar, has_freearc) = scan::extractors_available();
    let (cache_entries, cache_bytes) = cache_file_stats(Path::new(&cache_path));
    let prot_state = if s.public_mode {
        "online"
    } else if watching {
        "protected"
    } else {
        "ready"
    };
    let (quar_count, quick_targets) = if !s.public_mode {
        (s.collect_quarantine_items().len(), detect_quick_targets())
    } else {
        (0, Vec::new())
    };
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let mut resp = json!({
        "protection_state": prot_state,
        "version": version::short(),
        "public_mode": s.public_mode,
        "desktop_mode": s.desktop_mode,
        "watching": watching,
        "watch_dir": "",
        "active_jobs": active_jobs,
        "yara": yara_on,
        "yara_rules": yara_rules,
        "sig_status": sigfeed::global().status(),
        "extractor_7z": has_7z,
        "extractor_unrar": has_unrar,
        "extractor_freearc": has_freearc,
        "online_enabled": online_on,
        "cpu_cores": cpu_cores,
        "workers": workers,
        "cache_entries": cache_entries,
        "cache_bytes": cache_bytes,
        "stats": {
            "total_scans": total_scans,
            "total_files": total_files,
            "total_malicious": total_mal,
            "total_suspicious": total_sus,
            "total_clean": total_clean,
            "quarantine_count": quar_count,
            "watch_events": w_events.len(),
        },
        "quick_targets": quick_targets,
        "recent_scans": recents,
        "recent_watch": w_events,
    });
    if !s.public_mode {
        resp["watch_dir"] = Value::String(wdir);
        resp["temp_dir"] = Value::String(temp_dir);
        resp["quarantine_dir"] = Value::String(quar_dir);
        resp["cache_path"] = Value::String(cache_path);
    }
    Json(resp)
}

async fn handle_upload(
    State(s): State<Arc<Server>>,
    mut multipart: Multipart,
) -> Response {
    let _permit = if let Some(ref sem) = s.scan_sem {
        match sem.clone().try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({ "error": "server sedang sibuk scan file lain, coba beberapa detik lagi" })),
                )
                    .into_response();
            }
        }
    } else {
        None
    };

    let (temp_base, mut extract_depth) = {
        let g = s.inner.read().unwrap();
        (g.opts.temp_dir.clone(), g.opts.extract_depth)
    };
    let staging = if !temp_base.as_os_str().is_empty() {
        let _ = fs::create_dir_all(&temp_base);
        tempfile::Builder::new()
            .prefix("cs-drop-")
            .tempdir_in(&temp_base)
            .or_else(|_| tempfile::Builder::new().prefix("cs-drop-").tempdir())
    } else {
        tempfile::Builder::new().prefix("cs-drop-").tempdir()
    };
    let staging = match staging {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("temp dir error: {e}") })),
            )
                .into_response();
        }
    };

    let mut use_online = false;
    let mut carve = true;
    let mut rel_paths: Vec<String> = Vec::new();
    let mut uploaded: Vec<PathBuf> = Vec::new();
    let mut total_bytes: u64 = 0;
    let max_bytes = if s.max_upload_mb > 0 {
        (s.max_upload_mb as u64).saturating_mul(1024 * 1024)
    } else {
        u64::MAX
    };

    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid multipart upload: {e}") })),
                )
                    .into_response();
            }
        };
        let name = field.name().unwrap_or("").to_string();
        if name == "extract" {
            if let Ok(v) = field.text().await {
                let t = v.trim();
                if t == "false" || t == "0" {
                    extract_depth = 0;
                }
            }
            continue;
        }
        if name == "online" {
            if let Ok(v) = field.text().await {
                let t = v.trim();
                use_online = t == "true" || t == "1";
            }
            continue;
        }
        if name == "carve" {
            if let Ok(v) = field.text().await {
                let t = v.trim();
                carve = t != "false" && t != "0";
            }
            continue;
        }
        if name == "paths" {
            if let Ok(v) = field.text().await {
                if let Ok(p) = serde_json::from_str::<Vec<String>>(&v) {
                    rel_paths = p;
                }
            }
            continue;
        }
        let Some(fn_name) = field.file_name().map(|x| x.to_string()).filter(|x| !x.is_empty()) else {
            continue;
        };
        let rel = if uploaded.len() < rel_paths.len() && !rel_paths[uploaded.len()].is_empty() {
            rel_paths[uploaded.len()].clone()
        } else {
            fn_name
        };
        let clean_rel = sanitize_rel_path(&rel);
        let dst = staging.path().join(&clean_rel);
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut out = match tokio::fs::File::create(&dst).await {
            Ok(f) => f,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        };
        let mut field = field;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                    if total_bytes > max_bytes {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(json!({ "error": format!("ukuran upload melebihi batas {} MB", s.max_upload_mb) })),
                        )
                            .into_response();
                    }
                    if let Err(e) = out.write_all(&chunk).await {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({ "error": e.to_string() })),
                        )
                            .into_response();
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
            }
        }
        let _ = out.flush().await;
        uploaded.push(dst);
    }

    if uploaded.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "no files uploaded" })),
        )
            .into_response();
    }

    let staging_path = staging.path().to_path_buf();
    let cfg = s.base_scan_config(staging_path.clone(), extract_depth, use_online, carve);
    let scan_res = tokio::task::spawn_blocking(move || {
        let sc = Scanner::new(cfg)?;
        let sum = sc.run()?;
        sc.close();
        Ok::<Summary, String>(sum)
    })
    .await;

    let mut sum = match scan_res {
        Ok(Ok(sum)) => sum,
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    for r in &mut sum.results {
        if let Ok(rel) = Path::new(&r.path).strip_prefix(&staging_path) {
            r.path = rel.to_string_lossy().replace('\\', "/");
        }
    }
    let label = if uploaded.len() == 1 {
        uploaded[0]
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_else(|| "uploaded".to_string())
    } else {
        format!("Drop ({} file)", uploaded.len())
    };
    let item = s.record_history("drag-drop", &label, "", sum);
    (StatusCode::OK, Json(item)).into_response()
}

#[derive(Deserialize)]
struct ScanPathsRequest {
    #[serde(default)]
    paths: Vec<String>,
    extract_depth: Option<usize>,
    #[serde(default)]
    online: bool,
    carve: Option<bool>,
    #[serde(default)]
    source: String,
    #[serde(default)]
    source_url: String,
    #[serde(default)]
    referrer: String,
}

async fn handle_scan_paths(
    State(s): State<Arc<Server>>,
    Json(req): Json<ScanPathsRequest>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "local disk path scanning is disabled in public web mode; use drag-and-drop upload" })),
        )
            .into_response();
    }
    let clean_paths: Vec<PathBuf> = req
        .paths
        .iter()
        .map(|p| p.trim().trim_matches(|c| c == '"' || c == '\''))
        .filter(|p| !p.is_empty() && Path::new(p).exists())
        .map(PathBuf::from)
        .collect();
    if clean_paths.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "no valid existing paths provided" })),
        )
            .into_response();
    }
    let depth = req
        .extract_depth
        .unwrap_or_else(|| s.inner.read().unwrap().opts.extract_depth);
    let carve = req.carve.unwrap_or(true);
    let cfg = s.base_scan_config(clean_paths[0].clone(), depth, req.online, carve);
    let paths_clone = clean_paths.clone();

    let scan_res = tokio::task::spawn_blocking(move || {
        let sc = Scanner::new(cfg)?;
        let sum = sc.scan_paths(&paths_clone)?;
        sc.close();
        Ok::<Summary, String>(sum)
    })
    .await;

    let mut sum = match scan_res {
        Ok(Ok(sum)) => sum,
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };

    if !req.source_url.is_empty() || !req.referrer.is_empty() {
        for r in &mut sum.results {
            if r.download_source.is_none() {
                r.download_source = Some(DownloadSource {
                    zone_id: 3,
                    zone_name: "Internet".to_string(),
                    host_url: req.source_url.clone(),
                    referrer_url: req.referrer.clone(),
                    host_domain: motw::extract_domain(&req.source_url),
                });
            }
            let base = Path::new(&r.path)
                .file_name()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ua = motw::analyze_url(&req.source_url, &req.referrer, &base, r.size);
            let mut added = 0i32;
            for f in ua.findings {
                if f.severity <= 0 || r.findings.iter().any(|ex| ex.rule == f.rule) {
                    continue;
                }
                added += f.severity;
                r.findings.push(f);
            }
            if added > 0 {
                r.score = (r.score + added).min(100);
                if r.score >= 70 {
                    r.verdict = Verdict::Malicious;
                } else if r.score >= 30 && r.verdict == Verdict::Clean {
                    r.verdict = Verdict::Suspicious;
                }
            }
        }
        recount_summary(&mut sum);
    }

    let src = if req.source.is_empty() {
        "paths"
    } else {
        &req.source
    };
    let label = if clean_paths.len() > 1 {
        let base = clean_paths[0]
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_else(|| clean_paths[0].to_string_lossy().into_owned());
        format!("{base} (+{} more)", clean_paths.len() - 1)
    } else {
        clean_paths[0].to_string_lossy().into_owned()
    };
    let item = s.record_history(src, &label, &req.source_url, sum);
    (StatusCode::OK, Json(item)).into_response()
}

async fn handle_jobs_list(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "local scan jobs are disabled in public web mode" })),
        )
            .into_response();
    }
    let g = s.inner.read().unwrap();
    let jobs: Vec<Value> = g
        .job_order
        .iter()
        .rev()
        .filter_map(|id| g.jobs.get(id).map(|j| j.snapshot(false)))
        .collect();
    (StatusCode::OK, Json(json!({ "jobs": jobs }))).into_response()
}

async fn handle_job_start_scan_paths(
    State(s): State<Arc<Server>>,
    Json(req): Json<ScanPathsRequest>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "local disk path scanning is disabled in public web mode" })),
        )
            .into_response();
    }
    let clean_paths: Vec<PathBuf> = req
        .paths
        .iter()
        .map(|p| p.trim().trim_matches(|c| c == '"' || c == '\''))
        .filter(|p| !p.is_empty() && Path::new(p).exists())
        .map(PathBuf::from)
        .collect();
    if clean_paths.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "tidak ada folder/file valid yang ditemukan" })),
        )
            .into_response();
    }

    let (default_depth, default_carve) = {
        let g = s.inner.read().unwrap();
        (g.opts.extract_depth, g.settings.carve)
    };
    let depth = req.extract_depth.unwrap_or(default_depth);
    let carve = req.carve.unwrap_or(default_carve);
    let job_id = format!(
        "job-{}-{}",
        unix_now(),
        s.seq.fetch_add(1, Ordering::Relaxed) + 1
    );
    let targets_str: Vec<String> = clean_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let job = Arc::new(ScanJob {
        inner: Mutex::new(ScanJobState {
            id: job_id.clone(),
            status: "running".to_string(),
            targets: targets_str,
            started_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            start_time: Instant::now(),
            elapsed_ms: 0,
            files_scanned: 0,
            bytes_scanned: 0,
            malicious: 0,
            suspicious: 0,
            clean: 0,
            current_file: String::new(),
            recent_flagged: Vec::new(),
            history_id: String::new(),
            result: None,
            error: String::new(),
        }),
        cancel_flag: Arc::new(AtomicBool::new(false)),
    });

    {
        let mut g = s.inner.write().unwrap();
        g.jobs.insert(job_id.clone(), Arc::clone(&job));
        g.job_order.push(job_id.clone());
        if g.job_order.len() > 25 {
            let old = g.job_order.remove(0);
            g.jobs.remove(&old);
        }
    }

    let src = if req.source.is_empty() {
        if clean_paths.len() > 1 {
            "mass".to_string()
        } else {
            "paths".to_string()
        }
    } else {
        req.source
    };
    let source_url = req.source_url;
    let me = Arc::clone(&s);
    let job_bg = Arc::clone(&job);
    let online_flag = req.online;

    std::thread::spawn(move || {
        let mut cfg = me.base_scan_config(clean_paths[0].clone(), depth, online_flag, carve);
        cfg.cancel = Some(Arc::clone(&job_bg.cancel_flag));
        let j_prog = Arc::clone(&job_bg);
        cfg.on_progress = Some(Arc::new(move |scanned: usize, res: &FileResult| {
            let mut g = j_prog.inner.lock().unwrap();
            g.files_scanned = scanned;
            g.bytes_scanned += res.size;
            g.current_file = res.path.clone();
            match res.verdict {
                Verdict::Malicious => g.malicious += 1,
                Verdict::Suspicious => g.suspicious += 1,
                Verdict::Clean => g.clean += 1,
            }
            if res.score >= 30 {
                g.recent_flagged.insert(0, res.clone());
                if g.recent_flagged.len() > 20 {
                    g.recent_flagged.truncate(20);
                }
            }
        }));

        let sc = match Scanner::new(cfg) {
            Ok(sc) => sc,
            Err(e) => {
                let mut g = job_bg.inner.lock().unwrap();
                g.status = "error".to_string();
                g.error = e;
                g.elapsed_ms = g.start_time.elapsed().as_millis() as i64;
                return;
            }
        };
        let sum = match sc.scan_paths(&clean_paths) {
            Ok(sum) => {
                sc.close();
                sum
            }
            Err(e) => {
                sc.close();
                let mut g = job_bg.inner.lock().unwrap();
                g.status = "error".to_string();
                g.error = e;
                g.elapsed_ms = g.start_time.elapsed().as_millis() as i64;
                return;
            }
        };

        let canceled = job_bg.cancel_flag.load(Ordering::Relaxed);
        let mut label = if clean_paths.len() > 1 {
            let base = clean_paths[0]
                .file_name()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_else(|| clean_paths[0].to_string_lossy().into_owned());
            format!("{base} (+{} target)", clean_paths.len() - 1)
        } else {
            clean_paths[0].to_string_lossy().into_owned()
        };
        if canceled {
            label.push_str(" [Dibatalkan]");
        }
        let files_scanned = sum.files_scanned;
        let bytes_scanned = sum.bytes_scanned;
        let mal = sum.malicious;
        let sus = sum.suspicious;
        let clean = sum.clean;
        let item = me.record_history(&src, &label, &source_url, sum);

        let mut g = job_bg.inner.lock().unwrap();
        g.elapsed_ms = g.start_time.elapsed().as_millis() as i64;
        g.files_scanned = files_scanned;
        g.bytes_scanned = bytes_scanned;
        g.malicious = mal;
        g.suspicious = sus;
        g.clean = clean;
        g.history_id = item.id.clone();
        g.result = Some(item);
        g.status = if canceled {
            "canceled".to_string()
        } else {
            "done".to_string()
        };
    });

    (StatusCode::OK, Json(job.snapshot(false))).into_response()
}

async fn handle_job_get(
    State(s): State<Arc<Server>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "local scan jobs are disabled in public web mode" })),
        )
            .into_response();
    }
    let job = s.inner.read().unwrap().jobs.get(&id).cloned();
    match job {
        Some(j) => (StatusCode::OK, Json(j.snapshot(true))).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_job_cancel(
    State(s): State<Arc<Server>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "local scan jobs are disabled in public web mode" })),
        )
            .into_response();
    }
    let job = s.inner.read().unwrap().jobs.get(&id).cloned();
    match job {
        Some(j) => {
            j.cancel();
            (StatusCode::OK, Json(json!({ "id": id, "canceling": true }))).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Deserialize)]
struct CheckUrlReq {
    #[serde(default)]
    url: String,
    #[serde(default)]
    referrer: String,
    #[serde(default)]
    filename: String,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    probe: bool,
}

async fn handle_check_url(Json(req): Json<CheckUrlReq>) -> Response {
    let url = req.url.trim().to_string();
    if url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "url is required" })),
        )
            .into_response();
    }
    if req.probe {
        let referrer = req.referrer;
        let res = tokio::task::spawn_blocking(move || motw::probe_url(&url, &referrer)).await;
        match res {
            Ok(a) => (StatusCode::OK, Json(a)).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        }
    } else {
        let res = motw::analyze_url(&url, &req.referrer, &req.filename, req.size);
        (StatusCode::OK, Json(res)).into_response()
    }
}

#[derive(Deserialize, Default)]
struct PickReq {
    #[serde(default)]
    mode: String,
}

async fn handle_pick(
    State(s): State<Arc<Server>>,
    body: axum::body::Bytes,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "native picker is disabled in public web mode" })),
        )
            .into_response();
    }
    if !cfg!(windows) {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "native picker is Windows-only; paste paths directly" })),
        )
            .into_response();
    }
    let req: PickReq = serde_json::from_slice(&body).unwrap_or_default();
    let mode = req.mode;
    let res = tokio::task::spawn_blocking(move || {
        let ps = if mode == "files" {
            r#"Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.Form; $f.TopMost = $true; $f.ShowInTaskbar = $false; $f.StartPosition = 'CenterScreen'; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = 'CrackSentinel — Pilih File Game / Archive (bisa pilih banyak)'; $d.Multiselect = $true; $d.Filter = 'All files (*.*)|*.*'; if ($d.ShowDialog($f) -eq 'OK') { $d.FileNames -join [Environment]::NewLine }; $f.Dispose()"#
        } else {
            r#"Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.Form; $f.TopMost = $true; $f.ShowInTaskbar = $false; $f.StartPosition = 'CenterScreen'; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = 'CrackSentinel — Pilih Folder Game untuk Di-scan Langsung'; $d.UseDescriptionForTitle = $true; if ($d.ShowDialog($f) -eq 'OK') { $d.SelectedPath }; $f.Dispose()"#
        };
        let enc = encode_powershell_command(ps);
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-STA",
            "-WindowStyle",
            "Hidden",
            "-EncodedCommand",
            &enc,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        hide_window(&mut cmd);
        run_with_timeout(cmd, Duration::from_secs(120))
    })
    .await;

    match res {
        Ok(Ok(out)) => {
            let paths: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            (StatusCode::OK, Json(json!({ "paths": paths }))).into_response()
        }
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "picker canceled or failed" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct QuarantineReq {
    path: String,
}

async fn handle_quarantine(
    State(s): State<Arc<Server>>,
    Json(req): Json<QuarantineReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "quarantine is disabled in public web mode" })),
        )
            .into_response();
    }
    let (fr_opt, vault_dir) = {
        let g = s.inner.read().unwrap();
        (g.flagged_path.get(&req.path).cloned(), g.opts.quarantine_dir.clone())
    };
    let Some(fr) = fr_opt else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "only flagged files from a local path scan can be quarantined" })),
        )
            .into_response();
    };
    let res = if !vault_dir.as_os_str().is_empty() {
        watch::quarantine_to_dir(&vault_dir, &fr)
    } else {
        watch::quarantine_file(Path::new(&fr.path).parent(), &fr)
    };
    match res {
        Ok(dest) => (
            StatusCode::OK,
            Json(json!({ "quarantined_to": dest.to_string_lossy() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn handle_quarantine_list(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "quarantine vault is disabled in public web mode" })),
        )
            .into_response();
    }
    let qdir = s
        .inner
        .read()
        .unwrap()
        .opts
        .quarantine_dir
        .to_string_lossy()
        .into_owned();
    let items = s.collect_quarantine_items();
    (
        StatusCode::OK,
        Json(json!({ "vault_dir": qdir, "items": items })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct QPathReq {
    quarantined_path: String,
}

async fn handle_quarantine_restore(
    State(s): State<Arc<Server>>,
    Json(req): Json<QPathReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "quarantine vault is disabled in public web mode" })),
        )
            .into_response();
    }
    let Some(item) = s.find_quarantine_item(&req.quarantined_path) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "file karantina tidak ditemukan di vault" })),
        )
            .into_response();
    };
    let mut dst = if item.original_path.is_empty() {
        PathBuf::from(default_downloads_dir()).join(&item.filename)
    } else {
        PathBuf::from(&item.original_path)
    };
    if let Some(parent) = dst.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    }
    if dst.exists() {
        let ext = dst
            .extension()
            .and_then(|x| x.to_str())
            .map(|x| format!(".{x}"))
            .unwrap_or_default();
        let stem = dst
            .to_string_lossy()
            .strip_suffix(&ext)
            .unwrap_or(&dst.to_string_lossy())
            .to_string();
        dst = PathBuf::from(format!("{stem}.restored-{}{ext}", unix_now()));
    }
    let q_p = Path::new(&item.quarantined_path);
    if fs::rename(q_p, &dst).is_err() {
        if let Err(e) = fs::copy(q_p, &dst) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("gagal restore: {e}") })),
            )
                .into_response();
        }
        let _ = fs::remove_file(q_p);
    }
    let _ = fs::remove_file(format!("{}.json", item.quarantined_path));
    (
        StatusCode::OK,
        Json(json!({ "restored_to": dst.to_string_lossy() })),
    )
        .into_response()
}

async fn handle_quarantine_delete(
    State(s): State<Arc<Server>>,
    Json(req): Json<QPathReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "quarantine vault is disabled in public web mode" })),
        )
            .into_response();
    }
    let Some(item) = s.find_quarantine_item(&req.quarantined_path) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "file karantina tidak ditemukan di vault" })),
        )
            .into_response();
    };
    let q_p = Path::new(&item.quarantined_path);
    if let Err(e) = fs::remove_file(q_p) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    }
    let _ = fs::remove_file(format!("{}.json", item.quarantined_path));
    (
        StatusCode::OK,
        Json(json!({ "deleted": item.quarantined_path })),
    )
        .into_response()
}

async fn handle_history(State(s): State<Arc<Server>>) -> impl IntoResponse {
    let g = s.inner.read().unwrap();
    let items: Vec<Value> = g
        .history
        .iter()
        .rev()
        .map(|h| {
            let (sc, mal, sus, cln, dur) = h
                .summary
                .as_ref()
                .map(|sum| {
                    (
                        sum.files_scanned,
                        sum.malicious,
                        sum.suspicious,
                        sum.clean,
                        sum.duration_ms,
                    )
                })
                .unwrap_or((0, 0, 0, 0, 0));
            json!({
                "id": h.id,
                "time": h.time,
                "source": h.source,
                "target": h.target,
                "origin_url": h.origin_url,
                "top_verdict": h.top_verdict,
                "max_score": h.max_score,
                "files_scanned": sc,
                "malicious": mal,
                "suspicious": sus,
                "clean": cln,
                "duration_ms": dur,
            })
        })
        .collect();
    Json(json!({ "items": items }))
}

async fn handle_history_clear(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "disabled in public web mode" })),
        )
            .into_response();
    }
    {
        let mut g = s.inner.write().unwrap();
        g.history.clear();
        g.flagged_path.clear();
    }
    if let Some(hp) = s.history_path() {
        let _ = fs::remove_file(hp);
    }
    (StatusCode::OK, Json(json!({ "cleared": true }))).into_response()
}

async fn handle_history_detail(
    State(s): State<Arc<Server>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let found = s
        .inner
        .read()
        .unwrap()
        .history
        .iter()
        .find(|h| h.id == id)
        .cloned();
    match found {
        Some(h) => (StatusCode::OK, Json(h)).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_report_download(
    State(s): State<Arc<Server>>,
    AxumPath(raw_id): AxumPath<String>,
) -> Response {
    let is_json = raw_id.ends_with(".json");
    let id = raw_id
        .strip_suffix(".html")
        .or_else(|| raw_id.strip_suffix(".json"))
        .unwrap_or(&raw_id);
    let found = s
        .inner
        .read()
        .unwrap()
        .history
        .iter()
        .find(|h| h.id == id)
        .cloned();
    let Some(item) = found else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if is_json {
        let Ok(b) = serde_json::to_vec_pretty(&item) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let disp = format!("attachment; filename=\"cracksentinel-{id}.json\"");
        return (
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
                (header::CONTENT_DISPOSITION, disp),
            ],
            b,
        )
            .into_response();
    }
    let sum = item.summary.unwrap_or_default();
    let html = report::render_html(&sum, &item.target, &version::full_string());
    let disp = format!("attachment; filename=\"cracksentinel-{id}.html\"");
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, disp),
        ],
        html,
    )
        .into_response()
}

async fn handle_watch_status(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "local watch mode is disabled in public web mode" })),
        )
            .into_response();
    }
    let ws = s.watch_state.lock().unwrap();
    (
        StatusCode::OK,
        Json(json!({
            "active": ws.active,
            "dir": ws.dir,
            "quarantine": ws.quar,
            "toast": ws.toast,
            "events": ws.events,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct WatchStartReq {
    #[serde(default)]
    dir: String,
    #[serde(default)]
    interval: u64,
    #[serde(default)]
    quarantine: bool,
    #[serde(default)]
    toast: bool,
}

async fn handle_watch_start(
    State(s): State<Arc<Server>>,
    Json(req): Json<WatchStartReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "local watch mode is disabled in public web mode" })),
        )
            .into_response();
    }
    let dir = if req.dir.trim().is_empty() {
        default_downloads_dir()
    } else {
        req.dir.trim().to_string()
    };
    let interval = if req.interval == 0 { 4 } else { req.interval };
    if let Err(e) = s.start_watch(&dir, interval, req.quarantine, req.toast) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    handle_watch_status(State(s)).await
}

async fn handle_watch_stop(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "local watch mode is disabled in public web mode" })),
        )
            .into_response();
    }
    s.stop_watch();
    handle_watch_status(State(s)).await
}

#[derive(Deserialize)]
struct LabelReq {
    path: String,
    label: String,
    #[serde(default)]
    note: String,
}

async fn handle_corpus_label(
    State(s): State<Arc<Server>>,
    Json(req): Json<LabelReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "corpus labeling is disabled in public web mode" })),
        )
            .into_response();
    }
    if req.path.is_empty() || (req.label != "legitimate" && req.label != "malicious") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "path and label ('legitimate' or 'malicious') required" })),
        )
            .into_response();
    }
    let corpus_path = s.inner.read().unwrap().opts.corpus_path.clone();
    match append_corpus_label(&corpus_path, &req.path, &req.label, &req.note) {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "status": "saved", "corpus": corpus_path.to_string_lossy() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn handle_settings_get(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "settings are disabled in public web mode" })),
        )
            .into_response();
    }
    let st = s.inner.read().unwrap().settings.clone();
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    (
        StatusCode::OK,
        Json(json!({
            "workers": st.workers,
            "max_size_mb": st.max_size_mb,
            "extract_depth": st.extract_depth,
            "extract_max_mb": st.extract_max_mb,
            "temp_dir": st.temp_dir,
            "quarantine_dir": st.quarantine_dir,
            "skip_assets": st.skip_assets,
            "carve": st.carve,
            "use_cache": st.use_cache,
            "vt_key_set": !st.vt_key.is_empty(),
            "mb_key_set": !st.mb_key.is_empty(),
            "watch_auto_start": st.watch_auto_start,
            "watch_dir": st.watch_dir,
            "watch_interval": st.watch_interval,
            "watch_quarantine": st.watch_quarantine,
            "watch_toast": st.watch_toast,
            "cpu_cores": cpu_cores,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SettingsPatchReq {
    workers: Option<usize>,
    max_size_mb: Option<i64>,
    extract_depth: Option<usize>,
    extract_max_mb: Option<i64>,
    temp_dir: Option<String>,
    quarantine_dir: Option<String>,
    skip_assets: Option<bool>,
    carve: Option<bool>,
    use_cache: Option<bool>,
    #[serde(rename = "vt_api_key")]
    vt_key: Option<String>,
    #[serde(rename = "mb_api_key")]
    mb_key: Option<String>,
    #[serde(default)]
    clear_vt_key: bool,
    #[serde(default)]
    clear_mb_key: bool,
    watch_auto_start: Option<bool>,
    watch_dir: Option<String>,
    watch_interval: Option<u64>,
    watch_quarantine: Option<bool>,
    watch_toast: Option<bool>,
}

async fn handle_settings_post(
    State(s): State<Arc<Server>>,
    Json(req): Json<SettingsPatchReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "settings are disabled in public web mode" })),
        )
            .into_response();
    }
    {
        let mut g = s.inner.write().unwrap();
        let mut st = g.settings.clone();
        if let Some(v) = req.workers {
            st.workers = v;
        }
        if let Some(v) = req.max_size_mb {
            st.max_size_mb = v;
        }
        if let Some(v) = req.extract_depth {
            st.extract_depth = v;
        }
        if let Some(v) = req.extract_max_mb {
            st.extract_max_mb = v;
        }
        if let Some(v) = req.temp_dir {
            if !v.trim().is_empty() {
                st.temp_dir = v.trim().to_string();
            }
        }
        if let Some(v) = req.quarantine_dir {
            if !v.trim().is_empty() {
                st.quarantine_dir = v.trim().to_string();
            }
        }
        if let Some(v) = req.skip_assets {
            st.skip_assets = v;
        }
        if let Some(v) = req.carve {
            st.carve = v;
        }
        if let Some(v) = req.use_cache {
            st.use_cache = v;
        }
        if req.clear_vt_key {
            st.vt_key.clear();
        } else if let Some(v) = req.vt_key {
            if !v.trim().is_empty() {
                st.vt_key = v.trim().to_string();
            }
        }
        if req.clear_mb_key {
            st.mb_key.clear();
        } else if let Some(v) = req.mb_key {
            if !v.trim().is_empty() {
                st.mb_key = v.trim().to_string();
            }
        }
        if let Some(v) = req.watch_auto_start {
            st.watch_auto_start = v;
        }
        if let Some(v) = req.watch_dir {
            if !v.trim().is_empty() {
                st.watch_dir = v.trim().to_string();
            }
        }
        if let Some(v) = req.watch_interval {
            st.watch_interval = v;
        }
        if let Some(v) = req.watch_quarantine {
            st.watch_quarantine = v;
        }
        if let Some(v) = req.watch_toast {
            st.watch_toast = v;
        }
        let no_keys = st.vt_key.is_empty() && st.mb_key.is_empty();
        apply_settings_locked(&mut g, st);
        if no_keys {
            g.opts.online = None;
        }
    }
    if let Err(e) = s.save_settings() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("gagal menyimpan pengaturan: {e}") })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(json!({ "saved": true }))).into_response()
}

async fn handle_cache_clear(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "disabled in public web mode" })),
        )
            .into_response();
    }
    let cp = s.inner.read().unwrap().opts.cache_path.clone();
    if !cp.as_os_str().is_empty() {
        let _ = fs::remove_file(cp);
    }
    (StatusCode::OK, Json(json!({ "cleared": true }))).into_response()
}

#[derive(Deserialize)]
struct OpenPathReq {
    path: String,
}

async fn handle_open_explorer(
    State(s): State<Arc<Server>>,
    Json(req): Json<OpenPathReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "disabled in public web mode" })),
        )
            .into_response();
    }
    if !cfg!(windows) {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "Windows-only feature" })),
        )
            .into_response();
    }
    let p = req.path.trim();
    let Ok(st) = fs::metadata(p) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "path tidak ditemukan" })),
        )
            .into_response();
    };
    if st.is_dir() {
        let _ = Command::new("explorer.exe").arg(p).spawn();
    } else {
        let _ = Command::new("explorer.exe")
            .arg(format!("/select,{p}"))
            .spawn();
    }
    (StatusCode::OK, Json(json!({ "opened": p }))).into_response()
}

async fn handle_desktop_shortcut(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "disabled in public web mode" })),
        )
            .into_response();
    }
    if !cfg!(windows) {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({ "error": "Windows-only feature" })),
        )
            .into_response();
    }
    let Ok(exe) = std::env::current_exe() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to locate executable" })),
        )
            .into_response();
    };
    let dir = exe
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let cand = dir.join("CrackSentinel.exe");
    let target_exe = if cand.is_file() { cand } else { exe };
    let ps = r#"$ws = New-Object -ComObject WScript.Shell; $desk = [Environment]::GetFolderPath('Desktop'); $lnk = $ws.CreateShortcut((Join-Path $desk 'CrackSentinel.lnk')); $lnk.TargetPath = $env:CS_EXE; $lnk.WorkingDirectory = $env:CS_DIR; $lnk.IconLocation = "$env:CS_EXE,0"; $lnk.Description = 'CrackSentinel — Game Malware Guard'; $lnk.Save(); Write-Output $lnk.FullName"#;
    let enc = encode_powershell_command(ps);
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &enc])
        .env("CS_EXE", &target_exe)
        .env("CS_DIR", &dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide_window(&mut cmd);
    match run_with_timeout(cmd, Duration::from_secs(15)) {
        Ok(out) if out.status.success() => (
            StatusCode::OK,
            Json(json!({ "shortcut": String::from_utf8_lossy(&out.stdout).trim() })),
        )
            .into_response(),
        Ok(out) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("gagal membuat shortcut: {}", String::from_utf8_lossy(&out.stderr).trim()) })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn handle_app_heartbeat(State(s): State<Arc<Server>>) -> impl IntoResponse {
    s.last_heartbeat.store(unix_now(), Ordering::Relaxed);
    Json(json!({ "ok": true }))
}

struct AppStream {
    srv: Arc<Server>,
    sent_ready: bool,
    interval: tokio::time::Interval,
}

impl Drop for AppStream {
    fn drop(&mut self) {
        self.srv.active_clients.fetch_sub(1, Ordering::Relaxed);
        self.srv.last_heartbeat.store(unix_now(), Ordering::Relaxed);
    }
}

impl Stream for AppStream {
    type Item = Result<SseEvent, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        if !self.sent_ready {
            self.sent_ready = true;
            return Poll::Ready(Some(Ok(SseEvent::default().event("ready").data("ok"))));
        }
        match self.interval.poll_tick(cx) {
            Poll::Ready(_) => {
                self.srv.last_heartbeat.store(unix_now(), Ordering::Relaxed);
                Poll::Ready(Some(Ok(SseEvent::default().comment("ping"))))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

async fn handle_app_stream(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "disabled in public mode" })),
        )
            .into_response();
    }
    s.active_clients.fetch_add(1, Ordering::Relaxed);
    s.seen_client.store(1, Ordering::Relaxed);
    s.last_heartbeat.store(unix_now(), Ordering::Relaxed);

    let mut interval = tokio::time::interval(Duration::from_secs(15));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Advance past immediate first tick so ping fires after 15s
    interval.reset();

    let stream = AppStream {
        srv: s,
        sent_ready: false,
        interval,
    };
    Sse::new(stream).into_response()
}

async fn handle_app_quit(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "disabled in public mode" })),
        )
            .into_response();
    }
    if let Some(ref cb) = s.on_quit {
        let cb = Arc::clone(cb);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            cb();
        });
    }
    (StatusCode::OK, Json(json!({ "quitting": true }))).into_response()
}

#[derive(Deserialize, Default)]
struct ForceQuery {
    #[serde(default)]
    force: String,
}

async fn handle_update_check(
    State(s): State<Arc<Server>>,
    Query(q): Query<ForceQuery>,
) -> Response {
    let force = q.force == "1" || q.force == "true";
    if !force {
        let g = s.update_cache.lock().unwrap();
        if let (Some(ref cached), Some(at)) = (&g.cached, g.at) {
            if at.elapsed() < Duration::from_secs(15 * 60) {
                return (StatusCode::OK, Json(cached.clone())).into_response();
            }
        }
    }
    let info = tokio::task::spawn_blocking(|| {
        updater::check_latest(version::short(), updater::DEFAULT_REPO)
    })
    .await
    .unwrap_or_default();
    {
        let mut g = s.update_cache.lock().unwrap();
        g.cached = Some(info.clone());
        g.at = Some(Instant::now());
    }
    (StatusCode::OK, Json(info)).into_response()
}

async fn handle_update_apply(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "self-update is disabled in public web mode" })),
        )
            .into_response();
    }
    let Ok(exe) = std::env::current_exe() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to determine executable path" })),
        )
            .into_response();
    };
    let exe_clone = exe.clone();
    let res = tokio::task::spawn_blocking(move || {
        let info = updater::check_latest(version::short(), updater::DEFAULT_REPO);
        if !info.error.is_empty() {
            return Err((StatusCode::BAD_GATEWAY, info.error));
        }
        if !info.available {
            return Ok((false, info.current_version));
        }
        updater::apply_windows_update(&info, &exe_clone)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        Ok((true, info.latest_version))
    })
    .await;

    match res {
        Ok(Ok((false, ver))) => (
            StatusCode::OK,
            Json(json!({ "updated": false, "version": ver, "message": "sudah menggunakan versi terbaru" })),
        )
            .into_response(),
        Ok(Ok((true, ver))) => {
            let on_quit = s.on_quit.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(450));
                let _ = updater::relaunch(&exe);
                if let Some(cb) = on_quit {
                    std::thread::sleep(Duration::from_millis(250));
                    cb();
                }
            });
            (
                StatusCode::OK,
                Json(json!({ "updated": true, "restarting": true, "version": ver })),
            )
                .into_response()
        }
        Ok(Err((code, msg))) => (code, Json(json!({ "error": msg }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_signatures_status() -> impl IntoResponse {
    Json(sigfeed::global().status())
}

async fn handle_signatures_sync(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "signature sync is automatic in public web mode" })),
        )
            .into_response();
    }
    let res = tokio::task::spawn_blocking(|| sigfeed::global().sync("")).await;
    match res {
        Ok(Ok((st, changed))) => (
            StatusCode::OK,
            Json(json!({ "synced": true, "changed": changed, "status": st })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": e, "status": sigfeed::global().status() })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_audit_run(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "PC health audit is disabled in public web mode" })),
        )
            .into_response();
    }
    let rep = tokio::task::spawn_blocking(sysaudit::run)
        .await
        .unwrap_or_default();
    (StatusCode::OK, Json(rep)).into_response()
}

#[derive(Deserialize)]
struct AuditFixReq {
    fix_action: String,
    fix_target: String,
}

async fn handle_audit_fix(
    State(s): State<Arc<Server>>,
    Json(req): Json<AuditFixReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Auto-Fix is disabled in public web mode" })),
        )
            .into_response();
    }
    let qdir = s.inner.read().unwrap().opts.quarantine_dir.clone();
    let res = tokio::task::spawn_blocking(move || {
        sysaudit::apply_fix(&req.fix_action, &req.fix_target, Some(&qdir))
    })
    .await;
    match res {
        Ok(Ok(msg)) => (
            StatusCode::OK,
            Json(json!({ "fixed": true, "message": msg })),
        )
            .into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_sandbox_status(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Windows Sandbox is disabled in public web mode" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(winsandbox::check_availability())).into_response()
}

#[derive(Deserialize)]
struct SandboxLaunchReq {
    path: String,
    auto_launch: Option<bool>,
}

async fn handle_sandbox_launch(
    State(s): State<Arc<Server>>,
    Json(req): Json<SandboxLaunchReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Windows Sandbox is disabled in public web mode" })),
        )
            .into_response();
    }
    let p = req.path.trim().to_string();
    if p.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "path diperlukan" })),
        )
            .into_response();
    }
    let launch = req.auto_launch.unwrap_or(true);
    let out_dir = s.inner.read().unwrap().opts.temp_dir.clone();
    match winsandbox::prepare_and_launch(Path::new(&p), Some(&out_dir), launch) {
        Ok((wsb_path, launched, hint)) => (
            StatusCode::OK,
            Json(json!({ "wsb_path": wsb_path, "launched": launched, "message": hint })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn handle_win_integ_get(State(s): State<Arc<Server>>) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Windows integration is disabled in public web mode" })),
        )
            .into_response();
    }
    let st = tokio::task::spawn_blocking(wininteg::status)
        .await
        .unwrap_or_default();
    (StatusCode::OK, Json(st)).into_response()
}

#[derive(Deserialize)]
struct WinIntegReq {
    context_menu: Option<bool>,
    autostart_guard: Option<bool>,
}

async fn handle_win_integ_post(
    State(s): State<Arc<Server>>,
    Json(req): Json<WinIntegReq>,
) -> Response {
    if s.public_mode {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Windows integration is disabled in public web mode" })),
        )
            .into_response();
    }
    let Ok(exe) = std::env::current_exe() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to locate exe" })),
        )
            .into_response();
    };
    let dir = exe
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let cand = dir.join("CrackSentinel.exe");
    let target = if cand.is_file() { cand } else { exe };
    let res = tokio::task::spawn_blocking(move || {
        if let Some(cm) = req.context_menu {
            wininteg::set_context_menu(cm, &target)?;
        }
        if let Some(ag) = req.autostart_guard {
            wininteg::set_background_guard_autostart(ag, &target)?;
        }
        Ok::<wininteg::ContextMenuStatus, String>(wininteg::status())
    })
    .await;
    match res {
        Ok(Ok(st)) => (StatusCode::OK, Json(st)).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Active Shield API Handlers
// ---------------------------------------------------------------------------

fn require_shield(s: &Server) -> Result<Arc<shield::Manager>, Response> {
    if s.public_mode {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Active Protection & Kernel WFP hanya tersedia di aplikasi desktop lokal" })),
        )
            .into_response());
    }
    s.shield_mgr.clone().ok_or_else(|| {
        (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Active Protection & Kernel WFP hanya tersedia di aplikasi desktop lokal" })),
        )
            .into_response()
    })
}

async fn handle_shield_status(State(s): State<Arc<Server>>) -> Response {
    let mgr = match require_shield(&s) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let st = tokio::task::spawn_blocking(move || mgr.status())
        .await
        .unwrap_or_default();
    (StatusCode::OK, Json(st)).into_response()
}

#[derive(Deserialize)]
struct ShieldCfgReq {
    process_shield_on: Option<bool>,
    process_auto_kill: Option<bool>,
    ransom_guard_on: Option<bool>,
}

async fn handle_shield_config(
    State(s): State<Arc<Server>>,
    Json(req): Json<ShieldCfgReq>,
) -> Response {
    let mgr = match require_shield(&s) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let res = tokio::task::spawn_blocking(move || {
        let cur = mgr.status();
        let cfg = shield::Config {
            process_shield_on: req.process_shield_on.unwrap_or(cur.process_shield_on),
            process_auto_kill: req.process_auto_kill.unwrap_or(cur.process_auto_kill),
            ransom_guard_on: req.ransom_guard_on.unwrap_or(cur.ransom_guard_on),
        };
        mgr.apply_config(cfg)?;
        Ok::<shield::Status, String>(mgr.status())
    })
    .await;
    match res {
        Ok(Ok(st)) => (StatusCode::OK, Json(st)).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_shield_netwatch(State(s): State<Arc<Server>>) -> Response {
    let mgr = match require_shield(&s) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let res = tokio::task::spawn_blocking(move || mgr.list_connections()).await;
    match res {
        Ok(Ok(conns)) => (
            StatusCode::OK,
            Json(json!({ "count": conns.len(), "connections": conns })),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ShieldBlockReq {
    #[serde(default)]
    exe_path: String,
    #[serde(default)]
    pid: u32,
    #[serde(default)]
    kill_now: bool,
}

async fn handle_shield_block(
    State(s): State<Arc<Server>>,
    Json(req): Json<ShieldBlockReq>,
) -> Response {
    let mgr = match require_shield(&s) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let res = tokio::task::spawn_blocking(move || {
        mgr.block_app_wfp(&req.exe_path, req.pid, req.kill_now)?;
        Ok::<shield::Status, String>(mgr.status())
    })
    .await;
    match res {
        Ok(Ok(st)) => (StatusCode::OK, Json(st)).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ShieldUnblockReq {
    exe_path: String,
}

async fn handle_shield_unblock(
    State(s): State<Arc<Server>>,
    Json(req): Json<ShieldUnblockReq>,
) -> Response {
    let mgr = match require_shield(&s) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let res = tokio::task::spawn_blocking(move || {
        mgr.unblock_app_wfp(&req.exe_path)?;
        Ok::<shield::Status, String>(mgr.status())
    })
    .await;
    match res {
        Ok(Ok(st)) => (StatusCode::OK, Json(st)).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ShieldKillReq {
    pid: u32,
    #[serde(default)]
    suspend: bool,
}

async fn handle_shield_kill(
    State(s): State<Arc<Server>>,
    Json(req): Json<ShieldKillReq>,
) -> Response {
    if let Err(r) = require_shield(&s) {
        return r;
    }
    if req.pid <= 4 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "PID tidak valid" })),
        )
            .into_response();
    }
    let res = if req.suspend {
        shield::suspend_process(req.pid)
    } else {
        let _ = shield::suspend_process(req.pid);
        shield::kill_process(req.pid)
    };
    match res {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ShieldCfaReq {
    enable: bool,
}

async fn handle_shield_cfa(
    State(s): State<Arc<Server>>,
    Json(req): Json<ShieldCfaReq>,
) -> Response {
    let mgr = match require_shield(&s) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let res = tokio::task::spawn_blocking(move || {
        mgr.set_defender_cfa(req.enable)?;
        Ok::<shield::Status, String>(mgr.status())
    })
    .await;
    match res {
        Ok(Ok(st)) => (StatusCode::OK, Json(st)).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn recount_summary(sum: &mut Summary) {
    sum.clean = 0;
    sum.suspicious = 0;
    sum.malicious = 0;
    for r in &sum.results {
        if r.skipped {
            continue;
        }
        match r.verdict {
            Verdict::Malicious => sum.malicious += 1,
            Verdict::Suspicious => sum.suspicious += 1,
            Verdict::Clean => sum.clean += 1,
        }
    }
}

fn sanitize_rel_path(raw: &str) -> PathBuf {
    let norm = raw.replace('\\', "/");
    let mut out = PathBuf::new();
    for seg in norm.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." || s == ".." || s.contains(':') {
            continue;
        }
        out.push(s);
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("dropped_file")
    } else {
        out
    }
}

pub fn default_downloads_dir() -> String {
    let Some(home) = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
    else {
        return String::new();
    };
    let dl = home.join("Downloads");
    if dl.is_dir() {
        dl.to_string_lossy().into_owned()
    } else {
        home.to_string_lossy().into_owned()
    }
}

fn cache_file_stats(path: &Path) -> (usize, i64) {
    if path.as_os_str().is_empty() {
        return (0, 0);
    }
    let Ok(st) = fs::metadata(path) else {
        return (0, 0);
    };
    let bytes = st.len() as i64;
    let Ok(f) = File::open(path) else {
        return (0, bytes);
    };
    let entries = BufReader::new(f)
        .lines()
        .map_while(Result::ok)
        .filter(|l| !l.trim().is_empty())
        .count();
    (entries, bytes)
}

fn detect_quick_targets() -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |label: &str, kind: &str, path: &str| {
        if path.is_empty() {
            return;
        }
        let p = Path::new(path);
        if !p.is_dir() {
            return;
        }
        let key = path.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(json!({ "label": label, "kind": kind, "path": path }));
        }
    };
    let dl = default_downloads_dir();
    if !dl.is_empty() {
        add("Downloads", "downloads", &dl);
    }
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let desk = PathBuf::from(home).join("Desktop");
        add("Desktop", "desktop", &desk.to_string_lossy());
    }
    for p in [
        r"E:\Games",
        r"D:\Games",
        r"C:\Games",
        r"E:\Downloads",
        r"D:\Downloads",
        r"E:\Game",
        r"D:\Game",
    ] {
        add(p, "games", p);
    }
    out
}

fn append_corpus_label(
    corpus_path: &Path,
    target_path: &str,
    label: &str,
    note: &str,
) -> Result<(), String> {
    #[derive(Serialize, Deserialize, Default)]
    struct CCase {
        path: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
        label: String,
        note: String,
    }
    #[derive(Serialize, Deserialize, Default)]
    struct CorpusDoc {
        #[serde(rename = "_comment", default, skip_serializing_if = "String::is_empty")]
        comment: String,
        #[serde(default)]
        cases: Vec<CCase>,
    }
    let mut doc: CorpusDoc = fs::read(corpus_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let tp = Path::new(target_path);
    let (root, rel) = if tp.is_absolute() {
        (
            tp.parent()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default(),
            tp.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| target_path.to_string()),
        )
    } else {
        (String::new(), target_path.replace('\\', "/"))
    };
    let note = if note.is_empty() {
        format!(
            "human-labelled via CrackSentinel UI ({})",
            Local::now().format("%Y-%m-%d")
        )
    } else {
        note.to_string()
    };
    let mut updated = false;
    for c in &mut doc.cases {
        if c.path == rel && c.root == root {
            c.label = label.to_string();
            c.note = note.clone();
            updated = true;
            break;
        }
    }
    if !updated {
        doc.cases.push(CCase {
            path: rel,
            root,
            label: label.to_string(),
            note,
        });
    }
    let b = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
    fs::write(corpus_path, b).map_err(|e| e.to_string())
}

pub fn open_browser(url: &str) {
    if cfg!(windows) {
        let _ = Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn();
    } else if cfg!(target_os = "macos") {
        let _ = Command::new("open").arg(url).spawn();
    } else {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_test_server(mut opts: Options) -> (String, tokio::task::JoinHandle<()>) {
        opts.addr = "127.0.0.1:0".to_string();
        let srv = Server::new(opts);
        let (listener, url) = srv.bind_loopback().await.expect("bind loopback");
        let router = srv.router();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (url, handle)
    }

    #[tokio::test]
    async fn ui_health_root_url_check_scan_and_history_work() {
        let tmp = std::env::temp_dir().join(format!(
            "cs_ui_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&tmp);
        let sample = tmp.join("clean_note.txt");
        fs::write(&sample, b"hello cracksentinel rust test\n").unwrap();

        let opts = Options {
            temp_dir: tmp.join("tmp"),
            data_dir: tmp.join("data"),
            quarantine_dir: tmp.join("quarantine"),
            cache_path: tmp.join("cache.jsonl"),
            corpus_path: tmp.join("corpus.json"),
            ..Options::default()
        };
        let (base, handle) = spawn_test_server(opts).await;

        let res = tokio::task::spawn_blocking(move || {
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(10))
                .build();

            // 1. Root HTML
            let r = agent.get(&format!("{base}/")).call().expect("GET /");
            assert_eq!(r.status(), 200);
            let html = r.into_string().unwrap();
            assert!(html.contains("CrackSentinel"));

            // 2. /api/health
            let r = agent
                .get(&format!("{base}/api/health"))
                .call()
                .expect("GET /api/health");
            assert_eq!(r.status(), 200);
            let v: Value = r.into_json().unwrap();
            assert_eq!(v["status"], "ok");

            // 3. /api/check-url (trusted official vs fake decoy mirror)
            let r = agent
                .post(&format!("{base}/api/check-url"))
                .send_json(json!({ "url": "https://fitgirl-repacks.site/game/" }))
                .expect("POST /api/check-url");
            assert_eq!(r.status(), 200);
            let v: Value = r.into_json().unwrap();
            assert_eq!(v["verdict"], "CLEAN");

            let r = agent
                .post(&format!("{base}/api/check-url"))
                .send_json(json!({ "url": "http://192169531.com/FarCry_Repack.pdf.exe" }))
                .expect("POST /api/check-url decoy");
            assert_eq!(r.status(), 200);
            let v: Value = r.into_json().unwrap();
            assert_eq!(v["verdict"], "MALICIOUS");

            // 4. /api/scan-paths on clean file
            let r = agent
                .post(&format!("{base}/api/scan-paths"))
                .send_json(json!({ "paths": [sample.to_string_lossy().to_string()] }))
                .expect("POST /api/scan-paths");
            assert_eq!(r.status(), 200);
            let scan_item: Value = r.into_json().unwrap();
            let id = scan_item["id"].as_str().unwrap().to_string();
            assert!(!id.is_empty());
            assert_eq!(scan_item["top_verdict"], "CLEAN");

            // 5. /api/history & /api/report/:id.html
            let r = agent
                .get(&format!("{base}/api/history"))
                .call()
                .expect("GET /api/history");
            assert_eq!(r.status(), 200);
            let hist: Value = r.into_json().unwrap();
            assert!(!hist["items"].as_array().unwrap().is_empty());

            let r = agent
                .get(&format!("{base}/api/report/{id}.html"))
                .call()
                .expect("GET /api/report/:id.html");
            assert_eq!(r.status(), 200);
            let rep_html = r.into_string().unwrap();
            assert!(rep_html.contains("<!doctype html>"));

            // 6. CORS rejection for untrusted Origin
            let err = agent
                .get(&format!("{base}/api/health"))
                .set("Origin", "https://evil.example.com")
                .call();
            match err {
                Err(ureq::Error::Status(code, _)) => assert_eq!(code, 403),
                other => panic!("expected 403 for evil Origin, got {:?}", other),
            }
        })
        .await;

        handle.abort();
        let _ = fs::remove_dir_all(&tmp);
        res.unwrap();
    }

    #[tokio::test]
    async fn ui_access_key_and_public_mode_lockdown() {
        let tmp = std::env::temp_dir().join(format!(
            "cs_ui_pub_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&tmp);

        let opts = Options {
            temp_dir: tmp.join("tmp"),
            public_mode: true,
            access_key: "super-secret-key".to_string(),
            ..Options::default()
        };
        let (base, handle) = spawn_test_server(opts).await;

        let res = tokio::task::spawn_blocking(move || {
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(10))
                .build();

            // /api/health is exempt from access key
            let r = agent.get(&format!("{base}/api/health")).call().unwrap();
            assert_eq!(r.status(), 200);

            // Missing access key -> 401
            let err = agent.get(&format!("{base}/api/dashboard")).call();
            match err {
                Err(ureq::Error::Status(code, _)) => assert_eq!(code, 401),
                other => panic!("expected 401 without X-Access-Key, got {:?}", other),
            }

            // Valid access key on allowed endpoint -> 200
            let r = agent
                .get(&format!("{base}/api/dashboard"))
                .set("X-Access-Key", "super-secret-key")
                .call()
                .unwrap();
            assert_eq!(r.status(), 200);

            // Public mode blocks local disk scanning even with valid access key -> 403
            let err = agent
                .post(&format!("{base}/api/scan-paths"))
                .set("X-Access-Key", "super-secret-key")
                .send_json(json!({ "paths": ["C:\\Windows\\System32"] }));
            match err {
                Err(ureq::Error::Status(code, _)) => assert_eq!(code, 403),
                other => panic!("expected 403 for /api/scan-paths in public mode, got {:?}", other),
            }
        })
        .await;

        handle.abort();
        let _ = fs::remove_dir_all(&tmp);
        res.unwrap();
    }
}
