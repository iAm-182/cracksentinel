use std::process::Command;

fn main() {
    let raw_ver = std::env::var("CS_VERSION")
        .ok()
        .map(|s| s.trim().trim_start_matches(['v', 'V']).to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    println!("cargo:rustc-env=CS_VERSION={}", raw_ver);
    println!("cargo:rerun-if-env-changed=CS_VERSION");

    let commit = std::env::var("CS_GIT_COMMIT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .output()
                .ok()
                .and_then(|o| {
                    if o.status.success() {
                        String::from_utf8(o.stdout).ok()
                    } else {
                        None
                    }
                })
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=CS_GIT_COMMIT={}", commit);
    println!("cargo:rerun-if-env-changed=CS_GIT_COMMIT");

    let date = std::env::var("CS_BUILD_DATE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "2026-11-30".to_string());
    println!("cargo:rustc-env=CS_BUILD_DATE={}", date);
    println!("cargo:rerun-if-env-changed=CS_BUILD_DATE");
}
