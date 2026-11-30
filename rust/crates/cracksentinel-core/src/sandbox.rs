use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::procutil::hide_window;

static DET_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub exit_code: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connects: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_dropped: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_procs: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stdout_note: String,
    pub elapsed_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

pub fn image_exists(image: &str) -> bool {
    let mut cmd = Command::new("docker");
    cmd.args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    hide_window(&mut cmd);
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

pub fn build_image(tag: &str, context_dir: &str) -> Result<(), String> {
    let mut dir = PathBuf::from(context_dir);
    if !dir.join("Dockerfile").exists() {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                if let Some(base) = dir.file_name() {
                    let alt = parent.join(base);
                    if alt.join("Dockerfile").exists() {
                        dir = alt;
                    }
                }
            }
        }
        if !dir.join("Dockerfile").exists() {
            return Err(format!("detonator dir missing Dockerfile: {}", dir.display()));
        }
    }
    let mut cmd = Command::new("docker");
    cmd.args(["build", "-t", tag]).arg(&dir);
    hide_window(&mut cmd);
    let out = cmd.output().map_err(|e| format!("docker build {tag}: {e}"))?;
    if !out.status.success() {
        let mut log = String::from_utf8_lossy(&out.stdout).into_owned();
        log.push_str(&String::from_utf8_lossy(&out.stderr));
        if log.len() > 4000 {
            let cut = log.len() - 4000;
            let start = log
                .char_indices()
                .find(|(idx, _)| *idx >= cut)
                .map(|(idx, _)| idx)
                .unwrap_or(0);
            log = log[start..].to_string();
        }
        return Err(format!("docker build {tag}: exit {:?}\n{log}", out.status.code()));
    }
    Ok(())
}

/// Detonate a Windows sample in the isolated network-none Wine container.
/// Fixes Go's broken `docker kill` (missing container name) by assigning a
/// deterministic `--name` and explicitly killing + removing it on timeout.
pub fn detonate(target_path: &Path, image: &str, timeout_sec: u64, temp_base: Option<&Path>) -> Result<Report, String> {
    let abs = fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf());
    if !image_exists(image) {
        return Err(format!("image {image} not built"));
    }

    let make_tmp = |prefix: &str| -> Result<tempfile::TempDir, String> {
        let mut b = tempfile::Builder::new();
        b.prefix(prefix);
        if let Some(base) = temp_base {
            let _ = fs::create_dir_all(base);
            b.tempdir_in(base).map_err(|e| e.to_string())
        } else {
            b.tempdir().map_err(|e| e.to_string())
        }
    };

    let out_dir = make_tmp("gc-detonate-")?;
    let stage_dir = make_tmp("gc-detonate-in-")?;
    fs::copy(&abs, stage_dir.path().join("target.exe"))
        .map_err(|e| format!("stage target: {e}"))?;

    let timeout = if timeout_sec == 0 || timeout_sec > 300 {
        Duration::from_secs(150)
    } else {
        Duration::from_secs(timeout_sec)
    };

    let container_name = format!(
        "cracksentinel-det-{}-{}",
        std::process::id(),
        DET_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let out_mount = format!("{}:/out", to_slash(out_dir.path()));
    let det_mount = format!("{}:/det:ro", to_slash(stage_dir.path()));

    let mut cmd = Command::new("docker");
    cmd.args([
        "run",
        "--rm",
        "--name",
        &container_name,
        "--network",
        "none",
        "--security-opt",
        "seccomp=unconfined",
        "--cap-add",
        "SYS_PTRACE",
        "--memory",
        "1g",
        "--pids-limit",
        "512",
        "-v",
        &out_mount,
        "-v",
        &det_mount,
        image,
    ])
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    hide_window(&mut cmd);

    let t0 = Instant::now();
    let mut child = cmd.spawn().map_err(|e| format!("docker run: {e}"))?;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                if !st.success() {
                    return Ok(Report {
                        error: format!("docker run: exit {:?}", st.code()),
                        elapsed_ms: t0.elapsed().as_millis() as i64,
                        ..Default::default()
                    });
                }
                break;
            }
            Ok(None) => {
                if t0.elapsed() >= timeout {
                    timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            Err(e) => {
                return Ok(Report {
                    error: format!("docker run wait: {e}"),
                    elapsed_ms: t0.elapsed().as_millis() as i64,
                    ..Default::default()
                });
            }
        }
    }

    if timed_out {
        let mut kill_cmd = Command::new("docker");
        kill_cmd
            .args(["kill", &container_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        hide_window(&mut kill_cmd);
        let _ = kill_cmd.status();
        let mut rm_cmd = Command::new("docker");
        rm_cmd
            .args(["rm", "-f", &container_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        hide_window(&mut rm_cmd);
        let _ = rm_cmd.status();
        let _ = child.kill();
        let _ = child.wait();
        return Ok(Report {
            error: "detonation timeout".to_string(),
            elapsed_ms: t0.elapsed().as_millis() as i64,
            ..Default::default()
        });
    }

    let mut rep = Report {
        elapsed_ms: t0.elapsed().as_millis() as i64,
        ..Default::default()
    };
    if let Ok(b) = fs::read_to_string(out_dir.path().join("exit.log")) {
        rep.exit_code = b.trim().strip_prefix("exit=").unwrap_or(b.trim()).to_string();
    }
    if let Ok(b) = fs::read_to_string(out_dir.path().join("stdout.log")) {
        let trimmed = b.trim();
        if !trimmed.is_empty() {
            rep.stdout_note = truncate_str(trimmed, 200);
        }
    }
    if let Ok(entries) = fs::read_dir(out_dir.path()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("sys.") {
                if let Ok(content) = fs::read_to_string(entry.path()) {
                    parse_syscalls(&content, &mut rep);
                }
            }
        }
    }
    if let Ok(b) = fs::read_to_string(out_dir.path().join("files.log")) {
        for line in b.lines() {
            let line = line.trim();
            if !line.is_empty() {
                push_unique(&mut rep.files_dropped, wine_to_windows(line), 50);
            }
        }
    }
    Ok(rep)
}

static RE_CONNECT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"connect\([^)]*?sin_addr=inet_addr\("([0-9.]+)"\), sin_port=htons\(([0-9]+)\)"#)
        .unwrap()
});
static RE_EXECVE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"execve\("([^"]+)""#).unwrap());
static RE_OPENAT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"openat\([^,]*, "([^"]+)", O_(WRONLY|RDWR)[^)]*\)"#).unwrap());

pub fn parse_syscalls(content: &str, rep: &mut Report) {
    for line in content.lines() {
        if let Some(c) = RE_CONNECT.captures(line) {
            push_unique(&mut rep.connects, format!("{}:{}", &c[1], &c[2]), 20);
            continue;
        }
        if let Some(c) = RE_EXECVE.captures(line) {
            let p = &c[1];
            if !is_noise(p) {
                push_unique(&mut rep.child_procs, p.to_string(), 20);
            }
            continue;
        }
        if let Some(c) = RE_OPENAT.captures(line) {
            let p = &c[1];
            if is_noise(p) {
                continue;
            }
            if p.contains("/wine/drive_c/") {
                push_unique(&mut rep.files_dropped, wine_to_windows(p), 50);
            }
        }
    }
}

fn is_noise(p: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "/proc",
        "/dev",
        "/sys",
        "/etc",
        "/var",
        "/usr",
        "/lib",
        "/bin",
        "/sbin",
        "/root/.cache",
        "/tmp/.",
    ];
    PREFIXES.iter().any(|n| p.starts_with(n))
}

fn wine_to_windows(p: &str) -> String {
    p.replace("/wine/drive_c/", r"C:\").replace('/', r"\")
}

fn push_unique(list: &mut Vec<String>, v: String, cap: usize) {
    if list.len() >= cap || list.iter().any(|x| x == &v) {
        return;
    }
    list.push(v);
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn to_slash(p: &Path) -> String {
    let s = p.to_string_lossy();
    // Strip Windows extended verbatim prefix `\\?\` so Docker accepts the mount path.
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    s.replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_strace_connect_execve_and_drop() {
        let trace = r#"
connect(4, {sa_family=AF_INET, sin_addr=inet_addr("185.100.87.202"), sin_port=htons(4444)}, 16) = -1 ENETUNREACH
execve("/wine/drive_c/windows/system32/powershell.exe", ["powershell"], 0x0) = 0
openat(AT_FDCWD, "/wine/drive_c/users/Public/payload.dll", O_WRONLY|O_CREAT, 0644) = 5
openat(AT_FDCWD, "/usr/lib/foo.so", O_WRONLY, 0644) = 6
"#;
        let mut rep = Report::default();
        parse_syscalls(trace, &mut rep);
        assert_eq!(rep.connects, vec!["185.100.87.202:4444"]);
        assert_eq!(
            rep.child_procs,
            vec!["/wine/drive_c/windows/system32/powershell.exe"]
        );
        assert_eq!(rep.files_dropped, vec![r"C:\users\Public\payload.dll"]);
    }
}
