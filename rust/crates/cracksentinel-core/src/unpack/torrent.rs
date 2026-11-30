//! Pure-Rust zero-copy BitTorrent (`.torrent`) Bencode pre-download inspector.
//!
//! Improvements over Go:
//! - Caps `.torrent` file read to 32 MB to prevent memory exhaustion.
//! - Zero-copy borrowed Bencode slices: skips raw `"pieces"` SHA-1 blobs without
//!   copying or UTF-8 converting megabytes of hashes.
//! - Rejects negative file lengths and uses saturating total size arithmetic.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct TorrentFileEntry {
    pub rel_path: String,
    pub size: i64,
}

#[derive(Debug, Clone)]
pub struct TorrentFinding {
    pub rule: String,
    pub category: String,
    pub severity: i32,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct TorrentReport {
    pub valid: bool,
    pub name: String,
    pub comment: String,
    pub created_by: String,
    pub total_size: i64,
    pub file_count: usize,
    pub files: Vec<TorrentFileEntry>,
    pub trackers: Vec<String>,
    pub extracted_strings: Vec<String>,
    pub findings: Vec<TorrentFinding>,
}

enum BVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<BVal<'a>>),
    Dict(BTreeMap<&'a [u8], BVal<'a>>),
}

impl<'a> BVal<'a> {
    fn as_str(&self) -> Option<String> {
        match self {
            BVal::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }
    fn as_int(&self) -> Option<i64> {
        match self {
            BVal::Int(n) => Some(*n),
            _ => None,
        }
    }
    fn as_dict(&self) -> Option<&BTreeMap<&'a [u8], BVal<'a>>> {
        match self {
            BVal::Dict(d) => Some(d),
            _ => None,
        }
    }
    fn as_list(&self) -> Option<&[BVal<'a>]> {
        match self {
            BVal::List(l) => Some(l),
            _ => None,
        }
    }
}

pub fn inspect_torrent(path: &Path) -> Result<TorrentReport, String> {
    let f = File::open(path).map_err(|e| e.to_string())?;
    let mut b = Vec::new();
    f.take(32 << 20)
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    if b.len() < 16 || b[0] != b'd' {
        return Err("not a valid Bencode .torrent dictionary".into());
    }
    let (val, _) = parse_bencode(&b, 0, 0)?;
    let root = val
        .as_dict()
        .ok_or("top-level Bencode value is not a dictionary")?;
    let info_map = root
        .get(b"info".as_slice())
        .and_then(|v| v.as_dict())
        .ok_or("missing torrent info dictionary")?;

    let mut rep = TorrentReport {
        valid: true,
        name: info_map
            .get(b"name".as_slice())
            .and_then(|v| v.as_str())
            .unwrap_or_default(),
        comment: root
            .get(b"comment".as_slice())
            .and_then(|v| v.as_str())
            .unwrap_or_default(),
        created_by: root
            .get(b"created by".as_slice())
            .and_then(|v| v.as_str())
            .unwrap_or_default(),
        ..Default::default()
    };

    if let Some(ann) = root.get(b"announce".as_slice()).and_then(|v| v.as_str()) {
        if !ann.is_empty() {
            rep.trackers.push(ann);
        }
    }
    if let Some(al) = root
        .get(b"announce-list".as_slice())
        .and_then(|v| v.as_list())
    {
        for tier in al {
            if let Some(tlist) = tier.as_list() {
                for u in tlist {
                    if let Some(us) = u.as_str() {
                        if !us.is_empty() && rep.trackers.len() < 32 {
                            rep.trackers.push(us);
                        }
                    }
                }
            }
        }
    }

    for s in [&rep.name, &rep.comment, &rep.created_by] {
        if !s.is_empty() {
            rep.extracted_strings.push(s.clone());
        }
    }
    rep.extracted_strings.extend(rep.trackers.clone());

    if let Some(files_raw) = info_map.get(b"files".as_slice()).and_then(|v| v.as_list()) {
        for item in files_raw {
            let Some(fm) = item.as_dict() else {
                continue;
            };
            let sz = fm
                .get(b"length".as_slice())
                .and_then(|v| v.as_int())
                .unwrap_or(0)
                .max(0);
            let mut parts = Vec::new();
            if let Some(plist) = fm.get(b"path".as_slice()).and_then(|v| v.as_list()) {
                for seg in plist {
                    if let Some(s) = seg.as_str() {
                        if !s.is_empty() {
                            parts.push(s);
                        }
                    }
                }
            }
            let rel = parts.join("/");
            if rel.is_empty() {
                continue;
            }
            rep.total_size = rep.total_size.saturating_add(sz);
            rep.file_count += 1;
            if rep.files.len() < 2500 {
                rep.files.push(TorrentFileEntry {
                    rel_path: rel.clone(),
                    size: sz,
                });
                rep.extracted_strings.push(rel);
            }
        }
    } else if let Some(single_len) = info_map.get(b"length".as_slice()).and_then(|v| v.as_int()) {
        let sz = single_len.max(0);
        rep.total_size = sz;
        rep.file_count = 1;
        let name = if rep.name.is_empty() {
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_string()
        } else {
            rep.name.clone()
        };
        rep.files.push(TorrentFileEntry {
            rel_path: name,
            size: sz,
        });
    }

    evaluate_torrent_heuristics(&mut rep);
    Ok(rep)
}

fn evaluate_torrent_heuristics(rep: &mut TorrentReport) {
    if rep.files.is_empty() {
        return;
    }
    let mut has_lnk = String::new();
    let mut inflated_lnk = String::new();
    let mut inflated_lnk_size = 0i64;
    let mut has_script_dropper = String::new();
    let mut has_double_ext = String::new();
    let mut has_exec_or_archive = String::new();
    let mut has_renpy_dir = false;
    let mut has_renpy_lib = false;
    let mut has_game_dir = false;
    let mut suspicious_blob = String::new();
    let mut blob_size = 0i64;

    for f in &rep.files {
        let low = f.rel_path.replace('\\', "/").to_ascii_lowercase();
        let base = low.rsplit('/').next().unwrap_or(&low);
        let ext = Path::new(base)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s))
            .unwrap_or_default();

        if has_torrent_double_ext(base) && has_double_ext.is_empty() {
            has_double_ext = f.rel_path.clone();
        }
        match ext.as_str() {
            ".lnk" | ".pif" | ".url" => {
                if has_lnk.is_empty() {
                    has_lnk = f.rel_path.clone();
                }
                if f.size >= 1024 * 1024 && inflated_lnk.is_empty() {
                    inflated_lnk = f.rel_path.clone();
                    inflated_lnk_size = f.size;
                }
            }
            ".hta" | ".vbs" | ".vbe" | ".jse" | ".wsf" | ".scr" | ".cpl" => {
                if has_script_dropper.is_empty() {
                    has_script_dropper = f.rel_path.clone();
                }
            }
            ".bat" | ".cmd" | ".ps1" => {
                if rep.total_size < 120 * 1024 * 1024 && has_script_dropper.is_empty() {
                    has_script_dropper = f.rel_path.clone();
                }
            }
            ".exe" | ".msi" | ".iso" | ".rar" | ".zip" | ".7z" => {
                if has_exec_or_archive.is_empty() {
                    has_exec_or_archive = f.rel_path.clone();
                }
            }
            _ => {}
        }

        if low.starts_with("renpy/") || low.contains("/renpy/") {
            has_renpy_dir = true;
        }
        if low.contains("librenpython.dll") {
            has_renpy_lib = true;
        }
        if low.starts_with("game/") || low.contains("/game/") {
            has_game_dir = true;
        }
        if (low.starts_with("data/") || low.contains("/data/")) && f.size >= 500 * 1024 {
            if !matches!(
                ext.as_str(),
                ".pak"
                    | ".rpa"
                    | ".rpy"
                    | ".rpyc"
                    | ".png"
                    | ".jpg"
                    | ".ogg"
                    | ".wav"
                    | ".mp3"
                    | ".mp4"
                    | ".ttf"
                    | ".json"
                    | ".txt"
            ) {
                suspicious_blob = f.rel_path.clone();
                blob_size = f.size;
            }
        }
    }

    if !inflated_lnk.is_empty() {
        rep.findings.push(TorrentFinding {
            rule: "lnk_size_inflated".into(),
            category: "evasion".into(),
            severity: 50,
            detail: format!(
                ".torrent payload contains artificially bloated .lnk shortcut {:?} ({:.1} MB) masquerading as game setup",
                inflated_lnk,
                inflated_lnk_size as f64 / (1024.0 * 1024.0)
            ),
        });
    }
    if !has_double_ext.is_empty() || !has_lnk.is_empty() || !has_script_dropper.is_empty() {
        let (sample, why) = if !has_double_ext.is_empty() {
            (&has_double_ext, "double-extension executable")
        } else if !has_lnk.is_empty() {
            (&has_lnk, "Windows .lnk shortcut launcher")
        } else {
            (&has_script_dropper, "script/LOLBin dropper")
        };
        rep.findings.push(TorrentFinding {
            rule: "torrent_shortcut_or_script_dropper".into(),
            category: "dropper".into(),
            severity: 65,
            detail: format!(
                "fake/trojanized .torrent payload contains {} ({:?}) — legitimate game torrents do not distribute shortcut/script droppers",
                why, sample
            ),
        });
    }
    if (has_renpy_dir || has_renpy_lib) && !has_game_dir && !suspicious_blob.is_empty() {
        rep.findings.push(TorrentFinding {
            rule: "torrent_decoy_renpy_dropper".into(),
            category: "dropper".into(),
            severity: 75,
            detail: format!(
                "decoy Ren'Py SDK game torrent detected BEFORE download: no game/ directory, carries encrypted payload blob {:?} ({:.1} MB)",
                suspicious_blob,
                blob_size as f64 / (1024.0 * 1024.0)
            ),
        });
    }
    if rep.total_size > 0 && rep.total_size < 45 * 1024 * 1024 && !has_exec_or_archive.is_empty() {
        let low = rep.name.to_ascii_lowercase();
        let looks_like_game = rep.file_count <= 3
            || low.contains("repack")
            || low.contains("fitgirl")
            || low.contains("dodi")
            || low.contains("setup")
            || low.contains("crack")
            || low.contains("edition")
            || low.contains("goty")
            || low.contains("game");
        if looks_like_game {
            rep.findings.push(TorrentFinding {
                rule: "torrent_tiny_fake_repack".into(),
                category: "dropper".into(),
                severity: 55,
                detail: format!(
                    ".torrent total payload is only {:.2} MB ({} file(s), {:?}) — classic fake-repack / malware dropper torrent",
                    rep.total_size as f64 / (1024.0 * 1024.0),
                    rep.file_count,
                    has_exec_or_archive
                ),
            });
        }
    }
}

fn has_torrent_double_ext(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let prev = parts[parts.len() - 2];
    let last = parts[parts.len() - 1];
    let is_doc = matches!(
        prev,
        "pdf"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "png"
            | "jpg"
            | "jpeg"
            | "mp4"
            | "mkv"
            | "txt"
            | "nfo"
            | "iso"
            | "rar"
            | "zip"
    );
    let is_exec = matches!(
        last,
        "exe" | "scr" | "bat" | "cmd" | "vbs" | "ps1" | "hta" | "js" | "lnk" | "com"
    );
    is_doc && is_exec
}

fn parse_bencode<'a>(b: &'a [u8], pos: usize, depth: usize) -> Result<(BVal<'a>, usize), String> {
    if depth > 32 {
        return Err("bencode nesting too deep".into());
    }
    if pos >= b.len() {
        return Err("unexpected EOF in bencode".into());
    }
    match b[pos] {
        b'i' => {
            let end = b[pos + 1..]
                .iter()
                .position(|&c| c == b'e')
                .map(|rel| pos + 1 + rel)
                .ok_or("unterminated bencode integer")?;
            let s = std::str::from_utf8(&b[pos + 1..end]).map_err(|e| e.to_string())?;
            let n = s.parse::<i64>().map_err(|e| e.to_string())?;
            Ok((BVal::Int(n), end + 1))
        }
        b'l' => {
            let mut cur = pos + 1;
            let mut list = Vec::new();
            while cur < b.len() && b[cur] != b'e' {
                let (item, next) = parse_bencode(b, cur, depth + 1)?;
                list.push(item);
                cur = next;
            }
            if cur >= b.len() {
                return Err("unterminated bencode list".into());
            }
            Ok((BVal::List(list), cur + 1))
        }
        b'd' => {
            let mut cur = pos + 1;
            let mut dict = BTreeMap::new();
            while cur < b.len() && b[cur] != b'e' {
                let (k_val, next) = parse_bencode(b, cur, depth + 1)?;
                let BVal::Bytes(k_bytes) = k_val else {
                    return Err("bencode dict key is not bytes".into());
                };
                if k_bytes == b"pieces" {
                    // Zero-copy fast skip of raw SHA-1 pieces blob!
                    let next2 = skip_bencode_value(b, next, depth + 1)?;
                    cur = next2;
                    continue;
                }
                let (v, next2) = parse_bencode(b, next, depth + 1)?;
                dict.insert(k_bytes, v);
                cur = next2;
            }
            if cur >= b.len() {
                return Err("unterminated bencode dict".into());
            }
            Ok((BVal::Dict(dict), cur + 1))
        }
        c if c.is_ascii_digit() => {
            let colon = b[pos..]
                .iter()
                .position(|&ch| !ch.is_ascii_digit())
                .map(|rel| pos + rel)
                .ok_or("invalid bencode string length")?;
            if colon >= b.len() || b[colon] != b':' {
                return Err("invalid bencode string length".into());
            }
            let len_s = std::str::from_utf8(&b[pos..colon]).map_err(|e| e.to_string())?;
            let str_len = len_s.parse::<usize>().map_err(|e| e.to_string())?;
            let start = colon + 1;
            let end = start
                .checked_add(str_len)
                .ok_or("bencode string overflow")?;
            if end > b.len() {
                return Err("bencode string out of bounds".into());
            }
            Ok((BVal::Bytes(&b[start..end]), end))
        }
        other => Err(format!("invalid bencode token 0x{:02x} at {}", other, pos)),
    }
}

fn skip_bencode_value(b: &[u8], pos: usize, depth: usize) -> Result<usize, String> {
    if depth > 32 || pos >= b.len() {
        return Err("bencode skip out of bounds".into());
    }
    if b[pos].is_ascii_digit() {
        let colon = b[pos..]
            .iter()
            .position(|&ch| !ch.is_ascii_digit())
            .map(|rel| pos + rel)
            .ok_or("invalid bencode string length")?;
        if colon >= b.len() || b[colon] != b':' {
            return Err("invalid bencode string length".into());
        }
        let str_len: usize = std::str::from_utf8(&b[pos..colon])
            .map_err(|e| e.to_string())?
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())?;
        let end = colon + 1 + str_len;
        if end > b.len() {
            return Err("bencode skip out of bounds".into());
        }
        return Ok(end);
    }
    let (_, next) = parse_bencode(b, pos, depth)?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_fake_tiny_lnk_torrent() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("fake_repack.torrent");
        // d8:announce22:http://tracker.x/a4:infod5:filesld6:lengthi2097152e4:pathl14:GameSetup.lnkeed6:lengthi1024e4:pathl10:readme.txteee4:name16:GTA6_FitGirl_Repackee
        let torrent = b"d8:announce18:http://tracker.x/a4:infod5:filesld6:lengthi2097152e4:pathl13:GameSetup.lnkeed6:lengthi1024e4:pathl10:readme.txteee4:name19:GTA6_FitGirl_Repackee";
        std::fs::write(&p, torrent).unwrap();
        let rep = inspect_torrent(&p).unwrap();
        assert!(rep.valid);
        assert!(rep.findings.iter().any(|f| f.rule == "lnk_size_inflated"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule == "torrent_shortcut_or_script_dropper"));
    }
}
