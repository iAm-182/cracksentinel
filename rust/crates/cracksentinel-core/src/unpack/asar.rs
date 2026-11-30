//! Pure-Rust Electron ASAR archive parser & hardened extractor.
//! Uses checked integer arithmetic and blocks path traversal & Windows reserved device names.

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Deserialize)]
struct AsarNode {
    #[serde(default)]
    files: BTreeMap<String, AsarNode>,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    offset: Option<Value>,
    #[serde(default)]
    unpacked: bool,
}

#[derive(Debug, Clone)]
pub struct AsarEntry {
    pub rel_path: String,
    pub offset: u64,
    pub size: u64,
}

fn is_asar_scan_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".js"
            | ".mjs"
            | ".cjs"
            | ".json"
            | ".html"
            | ".htm"
            | ".bat"
            | ".cmd"
            | ".ps1"
            | ".vbs"
            | ".wsf"
            | ".hta"
            | ".exe"
            | ".dll"
            | ".node"
            | ".scr"
            | ".py"
            | ".nsi"
            | ".iss"
    )
}

pub fn is_asar(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 32];
    let n = f.read(&mut hdr).unwrap_or(0);
    is_asar_header_bytes(&hdr[..n])
}

fn is_asar_header_bytes(hdr: &[u8]) -> bool {
    if hdr.len() < 24 || u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) != 4 {
        return false;
    }
    let json_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    if !(10..=(64 << 20)).contains(&json_len) {
        return false;
    }
    let rest = &hdr[16..];
    let trimmed = rest
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .map_or(&[][..], |i| &rest[i..]);
    trimmed.starts_with(br#"{"files""#) || trimmed.starts_with(br#"{"integrity""#)
}

fn parse_asar_header(f: &mut File) -> Result<(AsarNode, u64, u64), String> {
    let file_size = f.metadata().map_err(|e| e.to_string())?.len();
    if file_size < 24 {
        return Err("file too small for ASAR".into());
    }
    let mut pre = [0u8; 16];
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    f.read_exact(&mut pre).map_err(|e| e.to_string())?;
    if u32::from_le_bytes([pre[0], pre[1], pre[2], pre[3]]) != 4 {
        return Err("invalid ASAR pickle magic".into());
    }
    let header_size = u32::from_le_bytes([pre[4], pre[5], pre[6], pre[7]]) as u64;
    let json_len = u32::from_le_bytes([pre[12], pre[13], pre[14], pre[15]]) as u64;
    if !(2..=(32 << 20)).contains(&json_len) || 16u64.saturating_add(json_len) > file_size {
        return Err(format!("invalid ASAR JSON header size {}", json_len));
    }
    let mut data_offset = 8u64.saturating_add(header_size);
    if data_offset < 16 + json_len || data_offset > file_size {
        let aligned = (json_len + 3) & !3;
        data_offset = 16u64.saturating_add(aligned);
        if data_offset > file_size {
            return Err("ASAR data offset out of bounds".into());
        }
    }
    let mut jbuf = vec![0u8; json_len as usize];
    f.seek(SeekFrom::Start(16)).map_err(|e| e.to_string())?;
    f.read_exact(&mut jbuf).map_err(|e| e.to_string())?;
    while jbuf.last() == Some(&0) {
        jbuf.pop();
    }
    let root: AsarNode = serde_json::from_slice(&jbuf).map_err(|e| e.to_string())?;
    Ok((root, data_offset, file_size))
}

fn parse_asar_offset(raw: Option<&Value>) -> Option<u64> {
    match raw? {
        Value::String(s) => s.trim().parse::<u64>().ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

pub fn list_asar(path: &Path) -> Result<(Vec<AsarEntry>, Vec<AsarEntry>, u64), String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let (root, data_offset, file_size) = parse_asar_header(&mut f)?;
    let mut all = Vec::new();
    let mut extractable = Vec::new();
    let mut total_extract = 0u64;

    fn walk(
        prefix: &str,
        node: &AsarNode,
        depth: usize,
        data_offset: u64,
        file_size: u64,
        all: &mut Vec<AsarEntry>,
        extractable: &mut Vec<AsarEntry>,
        total_extract: &mut u64,
    ) {
        if depth > 24 || all.len() > 10_000 {
            return;
        }
        if !node.files.is_empty() {
            for (name, child) in &node.files {
                let clean = sanitize_asar_seg(name);
                if clean.is_empty() {
                    continue;
                }
                let rel = if prefix.is_empty() {
                    clean
                } else {
                    format!("{}/{}", prefix, clean)
                };
                walk(
                    &rel,
                    child,
                    depth + 1,
                    data_offset,
                    file_size,
                    all,
                    extractable,
                    total_extract,
                );
            }
            return;
        }
        if node.unpacked || node.size <= 0 {
            return;
        }
        let sz = node.size as u64;
        let Some(off) = parse_asar_offset(node.offset.as_ref()) else {
            return;
        };
        let Some(abs_off) = data_offset.checked_add(off) else {
            return;
        };
        let Some(end) = abs_off.checked_add(sz) else {
            return;
        };
        if end > file_size {
            return;
        }
        let entry = AsarEntry {
            rel_path: prefix.to_string(),
            offset: abs_off,
            size: sz,
        };
        all.push(entry.clone());
        let ext = Path::new(prefix)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        if is_asar_scan_ext(&ext) && sz <= 64 << 20 {
            *total_extract = total_extract.saturating_add(sz);
            extractable.push(entry);
        }
    }

    walk(
        "",
        &root,
        0,
        data_offset,
        file_size,
        &mut all,
        &mut extractable,
        &mut total_extract,
    );
    Ok((all, extractable, total_extract))
}

pub fn extract_asar(path: &Path, dest_dir: &Path, max_bytes: u64) -> Result<(usize, u64), String> {
    let (_, entries, _) = list_asar(path)?;
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let limit = if max_bytes == 0 { 256 << 20 } else { max_bytes };
    std::fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let abs_dest = dest_dir
        .canonicalize()
        .unwrap_or_else(|_| dest_dir.to_path_buf());
    let abs_dest_low = abs_dest.to_string_lossy().to_ascii_lowercase();

    let mut written = 0u64;
    let mut count = 0usize;
    for e in entries {
        if count >= 2500 || written.saturating_add(e.size) > limit {
            break;
        }
        let out_path = abs_dest.join(e.rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
        let out_low = out_path.to_string_lossy().to_ascii_lowercase();
        if !out_low.starts_with(&abs_dest_low) {
            continue;
        }
        if let Some(parent) = out_path.parent() {
            if std::fs::create_dir_all(parent).is_err() {
                continue;
            }
        }
        if f.seek(SeekFrom::Start(e.offset)).is_err() {
            continue;
        }
        let Ok(mut w) = File::create(&out_path) else {
            continue;
        };
        if let Ok(n) = std::io::copy(&mut f.by_ref().take(e.size), &mut w) {
            written = written.saturating_add(n);
            count += 1;
        }
    }
    Ok((count, written))
}

fn sanitize_asar_seg(s: &str) -> String {
    let cleaned = s.trim().replace('\\', "_").replace('/', "_");
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || cleaned.contains(':') {
        return String::new();
    }
    let stem = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return format!("_{}", cleaned);
    }
    cleaned
}
