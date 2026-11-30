//! Static bytecode inspection for Minecraft Java `.jar` mods (`0xCAFEBABE`
//! Constant Pool), Sims 4 `.ts4script` archives, and Ren'Py `RPC2` `.rpyc` scripts.

use crate::unpack::extract_printable_strings;
use flate2::read::ZlibDecoder;
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zip::ZipArchive;

#[derive(Debug, Clone, Default)]
pub struct JavaJarReport {
    pub class_count: usize,
    pub pyc_count: usize,
    pub extracted_strings: Vec<String>,
    pub has_exec_or_net_api: bool,
    pub fractureiser_like: bool,
}

pub fn inspect_jar_or_mod_zip(path: &Path, max_classes: usize) -> Result<JavaJarReport, String> {
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut za = ZipArchive::new(f).map_err(|e| e.to_string())?;
    let max_classes = if max_classes == 0 { 600 } else { max_classes };

    let mut rep = JavaJarReport::default();
    let mut seen = HashSet::new();
    let mut add_str = |s: &str| {
        let trimmed = s.trim();
        if (5..=1024).contains(&trimmed.len())
            && rep.extracted_strings.len() < 12_000
            && seen.insert(trimmed.to_string())
        {
            rep.extracted_strings.push(trimmed.to_string());
        }
    };

    let mut has_url_cl = false;
    let mut has_runtime_exec = false;
    let mut has_c2_or_discord = false;

    for i in 0..za.len() {
        let Ok(zf) = za.by_index(i) else {
            continue;
        };
        if zf.is_dir() || zf.size() > (8 << 20) {
            continue;
        }
        let name = zf.name().to_string();
        let p = Path::new(&name);
        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        let base = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), ".class" | ".pyc" | ".json" | ".toml") && base != "manifest.mf" {
            continue;
        }
        if ext == ".class" && rep.class_count >= max_classes {
            continue;
        }
        let mut raw = Vec::new();
        if zf.take(4 << 20).read_to_end(&mut raw).is_err() || raw.len() < 10 {
            continue;
        }
        if ext == ".class" {
            rep.class_count += 1;
            for cs in parse_java_class_constant_pool(&raw) {
                let low = cs.to_ascii_lowercase();
                if low.contains("java/net/urlclassloader") || low.contains("defineclass") {
                    has_url_cl = true;
                }
                if low.contains("java/lang/runtime")
                    || low.contains("java/lang/processbuilder")
                    || low.contains("getruntime")
                {
                    has_runtime_exec = true;
                }
                if low.contains("discord")
                    || low.contains("webhooks")
                    || low.contains("telegram")
                    || low.contains("app_bound_encrypted_key")
                    || low.contains("login data")
                    || low.contains(" powershell")
                    || low.contains("cmd.exe")
                    || low.contains("http://")
                    || low.contains("https://")
                {
                    has_c2_or_discord = true;
                }
                if is_interesting_java_string(&cs) {
                    add_str(&cs);
                }
            }
        } else {
            if ext == ".pyc" {
                rep.pyc_count += 1;
            }
            for ps in extract_printable_strings(&raw, 6) {
                add_str(&ps);
            }
        }
    }

    rep.has_exec_or_net_api = has_runtime_exec || has_url_cl;
    if rep.has_exec_or_net_api && has_c2_or_discord {
        rep.fractureiser_like = true;
    }
    Ok(rep)
}

pub fn parse_java_class_constant_pool(b: &[u8]) -> Vec<String> {
    if b.len() < 10 || u32::from_be_bytes([b[0], b[1], b[2], b[3]]) != 0xCAFE_BABE {
        return Vec::new();
    }
    let cp_count = u16::from_be_bytes([b[8], b[9]]) as usize;
    if cp_count <= 1 || cp_count > 16384 {
        return Vec::new();
    }
    let mut pos = 10usize;
    let mut out = Vec::new();
    let mut idx = 1usize;
    while idx < cp_count && pos < b.len() {
        let tag = b[pos];
        pos += 1;
        match tag {
            1 => {
                if pos + 2 > b.len() {
                    break;
                }
                let ln = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
                pos += 2;
                if pos + ln > b.len() {
                    break;
                }
                if (4..=1024).contains(&ln) {
                    out.push(String::from_utf8_lossy(&b[pos..pos + ln]).into_owned());
                }
                pos += ln;
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => pos += 4,
            5 | 6 => {
                pos += 8;
                idx += 1;
            }
            7 | 8 | 16 | 19 | 20 => pos += 2,
            15 => pos += 3,
            _ => break,
        }
        idx += 1;
    }
    out
}

fn is_interesting_java_string(s: &str) -> bool {
    if s.starts_with('(') || s.starts_with("[L") {
        return false;
    }
    let low = s.to_ascii_lowercase();
    !(low.starts_with("java/lang/object")
        || low.starts_with("java/util/")
        || low.starts_with("org/objectweb/"))
}

pub fn inspect_rpyc(path: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read(path) else {
        return Vec::new();
    };
    if raw.len() < 32 || !raw.starts_with(b"RENPY RPC2") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut pos = 10usize;
    for _ in 0..4 {
        if pos + 12 > raw.len() {
            break;
        }
        let slot_id = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        let start = u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]])
            as usize;
        let len = u32::from_le_bytes([raw[pos + 8], raw[pos + 9], raw[pos + 10], raw[pos + 11]])
            as usize;
        pos += 12;
        if slot_id == 0 {
            break;
        }
        if start > 0 && len > 0 && len <= (4 << 20) {
            if let Some(comp) = raw.get(start..start.saturating_add(len)) {
                let mut plain = Vec::new();
                if ZlibDecoder::new(comp)
                    .take(4 << 20)
                    .read_to_end(&mut plain)
                    .is_ok()
                    && !plain.is_empty()
                {
                    out.extend(extract_printable_strings(&plain, 6));
                }
            }
        }
    }
    out
}
