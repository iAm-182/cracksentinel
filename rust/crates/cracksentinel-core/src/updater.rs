//! GitHub Releases checker & mandatory SHA-256 verified Windows self-updater.
//!
//! Security improvement over Go:
//! - Requires a non-empty verified SHA-256 entry from `checksums.txt` for BOTH
//!   the primary executable AND the sibling `scanner.exe` (Go silently skipped
//!   hash verification when `checksums["scanner.exe"]` was absent).

use chrono::Local;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::filetype;

pub const DEFAULT_REPO: &str = "iAm-182/cracksentinel";
const DEFAULT_API_BASE: &str = "https://api.github.com";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub current_version: String,
    pub latest_version: String,
    pub available: bool,
    pub release_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub published_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub desktop_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scanner_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub checksums_url: String,
    pub checked_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Deserialize, Default)]
struct GhAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
}

#[derive(Deserialize, Default)]
struct GhRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

pub fn check_latest(current_version: &str, repo: &str) -> ReleaseInfo {
    check_latest_from(DEFAULT_API_BASE, current_version, repo)
}

pub fn check_latest_from(api_base: &str, current_version: &str, repo: &str) -> ReleaseInfo {
    let repo = if repo.trim().is_empty() {
        DEFAULT_REPO
    } else {
        repo.trim()
    };
    let mut info = ReleaseInfo {
        current_version: normalize_ver(current_version),
        checked_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        ..Default::default()
    };
    let url = format!("{}/repos/{repo}/releases/latest", api_base.trim_end_matches('/'));
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(12))
        .build();
    let (status, resp) = match agent
        .get(&url)
        .set("Accept", "application/vnd.github+json")
        .set("User-Agent", &format!("CrackSentinel/{}", info.current_version))
        .call()
    {
        Ok(r) => (r.status(), r),
        Err(ureq::Error::Status(code, r)) => (code, r),
        Err(e) => {
            info.error = format!("gagal menghubungi GitHub Releases: {e}");
            return info;
        }
    };
    if status == 404 {
        info.latest_version = info.current_version.clone();
        info.error = "belum ada rilis di GitHub".to_string();
        return info;
    }
    if status != 200 {
        info.error = format!("GitHub API HTTP {status}");
        return info;
    }
    let mut body = Vec::new();
    if let Err(e) = resp.into_reader().take(2 << 20).read_to_end(&mut body) {
        info.error = format!("invalid GitHub response: {e}");
        return info;
    }
    let rel: GhRelease = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            info.error = format!("invalid GitHub response: {e}");
            return info;
        }
    };
    info.latest_version = normalize_ver(&rel.tag_name);
    info.release_url = rel.html_url;
    info.published_at = rel.published_at;
    let trimmed = rel.body.trim();
    info.notes = if trimmed.chars().count() > 2000 {
        let mut s: String = trimmed.chars().take(2000).collect();
        s.push_str("\n...");
        s
    } else {
        trimmed.to_string()
    };
    for a in rel.assets {
        match a.name.to_ascii_lowercase().as_str() {
            "cracksentinel.exe" => info.desktop_url = a.browser_download_url,
            "scanner.exe" => info.scanner_url = a.browser_download_url,
            "checksums.txt" | "sha256sums.txt" => info.checksums_url = a.browser_download_url,
            _ => {}
        }
    }
    info.available = compare_versions(&info.latest_version, &info.current_version) > 0;
    info
}

pub fn compare_versions(a: &str, b: &str) -> i32 {
    let pa = parse_ver(a);
    let pb = parse_ver(b);
    for i in 0..3 {
        if pa[i] > pb[i] {
            return 1;
        }
        if pa[i] < pb[i] {
            return -1;
        }
    }
    0
}

fn normalize_ver(v: &str) -> String {
    let v = v.trim();
    let v = v.strip_prefix('v').or_else(|| v.strip_prefix('V')).unwrap_or(v);
    match v.find('-') {
        Some(idx) if idx > 0 => v[..idx].to_string(),
        _ => v.to_string(),
    }
}

fn parse_ver(v: &str) -> [i32; 3] {
    let mut out = [0i32; 3];
    for (i, part) in normalize_ver(v).split('.').take(3).enumerate() {
        out[i] = part.parse::<i32>().unwrap_or(0);
    }
    out
}

pub fn apply_windows_update(info: &ReleaseInfo, exe_path: &Path) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("auto-update binary swap hanya didukung di Windows".to_string());
    }
    if !info.available {
        return Err(format!(
            "sudah menggunakan versi terbaru ({})",
            info.current_version
        ));
    }
    let base = exe_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (target_asset_name, download_url) = if base.eq_ignore_ascii_case("scanner.exe") {
        ("scanner.exe", &info.scanner_url)
    } else {
        ("CrackSentinel.exe", &info.desktop_url)
    };
    if download_url.is_empty() {
        return Err(format!(
            "file {target_asset_name} tidak ditemukan di rilis GitHub {}",
            info.latest_version
        ));
    }
    if info.checksums_url.is_empty() {
        return Err(format!(
            "checksums.txt tidak tersedia pada rilis {} (update dibatalkan demi keamanan)",
            info.latest_version
        ));
    }
    let checksums = fetch_checksums(&info.checksums_url)
        .map_err(|e| format!("gagal mengunduh checksums.txt: {e}"))?;
    let expected = checksums
        .get(&target_asset_name.to_ascii_lowercase())
        .cloned()
        .unwrap_or_default();
    if expected.is_empty() {
        return Err(format!(
            "checksum SHA-256 untuk {target_asset_name} tidak ditemukan di checksums.txt"
        ));
    }

    download_and_swap_pe(download_url, exe_path, &expected)?;

    // SECURITY FIX: Only update sibling scanner.exe if checksums.txt ALSO has a verified SHA-256 for it!
    if target_asset_name.eq_ignore_ascii_case("CrackSentinel.exe") && !info.scanner_url.is_empty() {
        if let Some(parent) = exe_path.parent() {
            let sib = parent.join("scanner.exe");
            if sib.is_file() {
                if let Some(sib_sha) = checksums.get("scanner.exe").filter(|s| !s.is_empty()) {
                    let _ = download_and_swap_pe(&info.scanner_url, &sib, sib_sha);
                }
            }
        }
    }
    Ok(())
}

fn download_and_swap_pe(url: &str, dst_path: &Path, expected_sha: &str) -> Result<(), String> {
    if expected_sha.len() != 64 {
        return Err("expected SHA-256 wajib 64 karakter hex".to_string());
    }
    let tmp_path = append_ext(dst_path, ".new");
    let _ = fs::remove_file(&tmp_path);

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(120))
        .build();
    let resp = agent
        .get(url)
        .set("User-Agent", "CrackSentinel-Updater")
        .call()
        .map_err(|e| format!("download gagal: {e}"))?;
    if resp.status() != 200 {
        return Err(format!("download HTTP {}", resp.status()));
    }

    let mut out = File::create(&tmp_path).map_err(|e| e.to_string())?;
    let mut reader = resp.into_reader().take(128 << 20);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                if let Err(e) = out.write_all(&buf[..n]) {
                    drop(out);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e.to_string());
                }
            }
            Err(e) => {
                drop(out);
                let _ = fs::remove_file(&tmp_path);
                return Err(e.to_string());
            }
        }
    }
    if let Err(e) = out.flush() {
        drop(out);
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    drop(out);

    let got_sha = hex::encode(hasher.finalize());
    if !got_sha.eq_ignore_ascii_case(expected_sha) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "verifikasi SHA-256 GAGAL (diharapkan {}, didapat {})",
            &expected_sha[..12],
            &got_sha[..12]
        ));
    }
    if !filetype::has_valid_pe_header(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(
            "file update yang diunduh bukan executable Windows (PE) yang valid".to_string(),
        );
    }

    let old_path = append_ext(dst_path, ".old");
    let _ = fs::remove_file(&old_path);
    if let Err(e) = fs::rename(dst_path, &old_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("gagal mengganti binary berjalan: {e}"));
    }
    if let Err(e) = fs::rename(&tmp_path, dst_path) {
        let _ = fs::rename(&old_path, dst_path);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("gagal memasang binary baru: {e}"));
    }
    Ok(())
}

fn fetch_checksums(url: &str) -> Result<HashMap<String, String>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build();
    let resp = agent
        .get(url)
        .set("User-Agent", "CrackSentinel-Updater")
        .call()
        .map_err(|e| e.to_string())?;
    if resp.status() != 200 {
        return Err(format!("HTTP {}", resp.status()));
    }
    let mut body = Vec::new();
    resp.into_reader()
        .take(512 * 1024)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    Ok(parse_checksums(&String::from_utf8_lossy(&body)))
}

pub fn parse_checksums(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let hash = fields[0].to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let raw = fields[1].trim_start_matches('*').replace('\\', "/");
        let name = raw.rsplit('/').next().unwrap_or(&raw).to_ascii_lowercase();
        out.insert(name, hash);
    }
    out
}

pub fn cleanup_old_binary(exe_path: &Path) {
    if exe_path.as_os_str().is_empty() {
        return;
    }
    let _ = fs::remove_file(append_ext(exe_path, ".old"));
    if let Some(parent) = exe_path.parent() {
        let _ = fs::remove_file(parent.join("scanner.exe.old"));
    }
}

pub fn relaunch(exe_path: &Path) -> Result<(), String> {
    let mut cmd = Command::new(exe_path);
    if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

fn append_ext(p: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = p.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_and_parses_checksums() {
        assert_eq!(compare_versions("2.6.0", "2.5.0"), 1);
        assert_eq!(compare_versions("v2.5.0-rc1", "2.5.0"), 0);
        assert_eq!(compare_versions("1.9.9", "2.0.0"), -1);

        let text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  dist/CrackSentinel.exe\n\
                    bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *scanner.exe\n\
                    badhash  ignored.exe\n";
        let m = parse_checksums(text);
        assert_eq!(
            m.get("cracksentinel.exe").map(String::as_str),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            m.get("scanner.exe").map(String::as_str),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert!(!m.contains_key("ignored.exe"));
    }
}
