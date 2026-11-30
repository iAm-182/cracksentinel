//! `CrackSentinel.exe` — Windows desktop application wrapper:
//! - Single-instance detection on `127.0.0.1:8787` (ephemeral fallback if busy)
//! - Native Win32 System Tray (`Shell_NotifyIconW`)
//! - Chromeless Chrome/Edge/Brave `--app=` window launcher
//! - `--background` tray-guard autostart mode + Explorer drag-and-drop `autopath`
//! - Persistent SSE lifecycle manager (zero orphan processes)

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use cracksentinel_core::online;
use cracksentinel_core::sigfeed;
use cracksentinel_core::tray;
use cracksentinel_core::ui;
use cracksentinel_core::updater;
use cracksentinel_core::version;
use cracksentinel_core::yara;
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEFAULT_ADDR: &str = "127.0.0.1:8787";

fn main() {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    updater::cleanup_old_binary(&exe);

    let app_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let data_dir = app_dir.join("data");
    let tmp_dir = app_dir.join("tmp");
    let quar_dir = app_dir.join("quarantine");
    let cache_path = app_dir.join(".gamecrack-cache.jsonl");
    let corpus_path = app_dir.join("corpus.json");

    let _ = fs::create_dir_all(&data_dir);
    let _ = fs::create_dir_all(&tmp_dir);
    let _ = fs::create_dir_all(&quar_dir);
    let _ = sigfeed::global().load_local(&data_dir.join("live-signatures.json"));
    std::thread::spawn(|| {
        let _ = sigfeed::global().sync("");
    });

    let mut drop_args: Vec<String> = Vec::new();
    let mut bg_mode = false;
    for raw in std::env::args().skip(1) {
        let a = raw.trim();
        if a == "--background" || a == "-background" {
            bg_mode = true;
            continue;
        }
        if a.is_empty() || a.starts_with('-') {
            continue;
        }
        if fs::metadata(a).is_ok() {
            drop_args.push(a.to_string());
        }
    }

    let existing_url = format!("http://{DEFAULT_ADDR}");
    if is_cracksentinel_alive(&existing_url) {
        if !bg_mode {
            let launch_url = build_launch_url(&existing_url, &drop_args);
            launch_app_window(&launch_url);
        }
        return;
    }

    let vt_key = std::env::var("VT_API_KEY").unwrap_or_default();
    let mb_key = std::env::var("MB_API_KEY").unwrap_or_default();
    let oc = if !vt_key.is_empty() || !mb_key.is_empty() {
        Some(Arc::new(online::Client::new(
            &vt_key,
            &mb_key,
            Duration::from_secs(16),
        )))
    } else {
        None
    };

    let yr = yara::Runner::new(None, true, Some(&tmp_dir))
        .ok()
        .map(Arc::new);

    let quit_flag = Arc::new(AtomicBool::new(false));
    let quit_notify = Arc::new(tokio::sync::Notify::new());
    let request_quit: Arc<dyn Fn() + Send + Sync> = {
        let f = Arc::clone(&quit_flag);
        let n = Arc::clone(&quit_notify);
        Arc::new(move || {
            f.store(true, Ordering::SeqCst);
            n.notify_waiters();
        })
    };

    let mut watch_dir = String::new();
    if bg_mode {
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            let dl = PathBuf::from(home).join("Downloads");
            if dl.is_dir() {
                watch_dir = dl.to_string_lossy().into_owned();
            }
        }
    }

    let mut opts = ui::Options {
        addr: DEFAULT_ADDR.to_string(),
        workers: 3,
        max_size_mb: 512,
        extract_depth: 2,
        extract_max_mb: 500,
        temp_dir: tmp_dir,
        data_dir,
        quarantine_dir: quar_dir,
        cache_path,
        corpus_path,
        online: oc,
        yara: yr.clone(),
        open_browser: false,
        desktop_mode: true,
        on_quit: Some(Arc::clone(&request_quit)),
        watch_dir,
        ..Default::default()
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => std::process::exit(1),
    };

    rt.block_on(async move {
        let mut srv = ui::Server::new(opts.clone());
        let (listener, base_url) = match srv.bind_loopback().await {
            Ok(pair) => pair,
            Err(_) => {
                opts.addr = "127.0.0.1:0".to_string();
                srv = ui::Server::new(opts);
                match srv.bind_loopback().await {
                    Ok(pair) => pair,
                    Err(_) => std::process::exit(1),
                }
            }
        };

        srv.start_background_services();
        let router = srv.router();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        for _ in 0..30 {
            let u = base_url.clone();
            let alive = tokio::task::spawn_blocking(move || is_cracksentinel_alive(&u))
                .await
                .unwrap_or(false);
            if alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        if !bg_mode {
            let launch_url = build_launch_url(&base_url, &drop_args);
            launch_app_window(&launch_url);
        }

        let tray_inst = tray::start(tray::Callbacks {
            tooltip: format!("CrackSentinel v{} — Game Malware Guard", version::short()),
            on_open_dashboard: Some({
                let base = base_url.clone();
                Arc::new(move |view: &str| {
                    let target = if view.is_empty() {
                        base.clone()
                    } else {
                        let encoded: String =
                            url::form_urlencoded::Serializer::new(String::new())
                                .append_pair("view", view)
                                .finish();
                        format!("{base}/?{encoded}")
                    };
                    launch_app_window(&target);
                })
            }),
            get_shield_state: Some({
                let s = Arc::clone(&srv);
                Arc::new(move || s.shield_states())
            }),
            on_toggle_process: Some({
                let s = Arc::clone(&srv);
                Arc::new(move || s.toggle_process_shield())
            }),
            on_toggle_ransom: Some({
                let s = Arc::clone(&srv);
                Arc::new(move || s.toggle_ransom_guard())
            }),
            on_quit: Some(Arc::clone(&request_quit)),
        });

        let started_at = Instant::now();
        let mut zero_since: Option<Instant> = None;
        let mut interval = tokio::time::interval(Duration::from_secs(1));

        loop {
            tokio::select! {
                _ = quit_notify.notified() => {
                    if quit_flag.load(Ordering::SeqCst) {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if quit_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    if bg_mode || srv.watch_active() || srv.shield_active() || srv.active_jobs() > 0 {
                        zero_since = None;
                        continue;
                    }
                    if srv.active_clients() > 0 {
                        zero_since = None;
                        continue;
                    }
                    if srv.seen_client() {
                        let since = *zero_since.get_or_insert_with(Instant::now);
                        if since.elapsed() > Duration::from_secs(3) {
                            break;
                        }
                        continue;
                    }
                    if started_at.elapsed() > Duration::from_secs(45) {
                        break;
                    }
                }
            }
        }

        tray_inst.stop();
        srv.stop_background_services();
        server_task.abort();
    });
}

fn build_launch_url(base: &str, paths: &[String]) -> String {
    if paths.is_empty() {
        return base.to_string();
    }
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for p in paths {
        ser.append_pair("autopath", p);
    }
    format!("{base}/?{}", ser.finish())
}

#[derive(Deserialize)]
struct HealthBody {
    #[serde(default)]
    status: String,
}

fn is_cracksentinel_alive(base_url: &str) -> bool {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(600))
        .build();
    let Ok(resp) = agent.get(&format!("{base_url}/api/health")).call() else {
        return false;
    };
    if resp.status() != 200 {
        return false;
    }
    resp.into_json::<HealthBody>()
        .map(|b| b.status == "ok")
        .unwrap_or(false)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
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

fn find_app_browser() -> Option<PathBuf> {
    if cfg!(windows) {
        let mut candidates: Vec<PathBuf> = vec![
            PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
            PathBuf::from(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ];
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let base = PathBuf::from(local_app);
            candidates.push(base.join(r"Google\Chrome\Application\chrome.exe"));
            candidates.push(base.join(r"Microsoft\Edge\Application\msedge.exe"));
            candidates.push(base.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"));
        }
        for p in candidates {
            if p.is_file() {
                return Some(p);
            }
        }
        for name in ["chrome", "msedge", "brave"] {
            if let Some(p) = find_in_path(name) {
                return Some(p);
            }
        }
        None
    } else {
        for name in [
            "google-chrome",
            "microsoft-edge",
            "chromium",
            "chromium-browser",
            "brave-browser",
        ] {
            if let Some(p) = find_in_path(name) {
                return Some(p);
            }
        }
        None
    }
}

fn launch_app_window(target_url: &str) {
    if let Some(browser) = find_app_browser() {
        let spawned = Command::new(&browser)
            .args([
                &format!("--app={target_url}"),
                "--window-size=1360,860",
                "--new-window",
            ])
            .spawn();
        if spawned.is_ok() {
            return;
        }
    }
    ui::open_browser(target_url);
}
