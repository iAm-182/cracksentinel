//! Magic-byte-first file classifier.
//!
//! Improvement over Go: opens each file ONCE per classification instead of up
//! to three separate `CreateFile` calls, and provides slice-based helpers so the
//! scanner reuses its already-read buffer with zero extra disk I/O.

use once_cell::sync::Lazy;
use regex::Regex;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Unknown,
    PE,
    Script,
    Archive,
    Shortcut,
    Asset,
    Doc,
    Text,
}

impl Kind {
    pub fn as_report_type(self) -> &'static str {
        match self {
            Kind::PE => "pe",
            Kind::Script => "script",
            Kind::Archive => "archive",
            Kind::Shortcut => "shortcut",
            Kind::Doc => "document",
            Kind::Asset => "asset",
            Kind::Text | Kind::Unknown => "other",
        }
    }
}

static RE_MULTI_PART_RAR: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\.part0*([0-9]+)\.rar$").unwrap());
static RE_OLD_SPLIT_RAR: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\.r[0-9]{2}$").unwrap());
static RE_SPLIT_ZIP: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\.z[0-9]{2}$").unwrap());
static RE_NUMERIC_SPLIT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\.[0-9]{3}$").unwrap());

fn lower_ext(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default()
}

pub fn is_text_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".txt"
            | ".md"
            | ".nfo"
            | ".log"
            | ".json"
            | ".xml"
            | ".csv"
            | ".ini"
            | ".cfg"
            | ".conf"
            | ".srt"
            | ".sub"
            | ".yaml"
            | ".yml"
            | ".toml"
            | ".htm"
            | ".html"
            | ".list"
            | ".sha"
            | ".md5"
            | ".sfv"
            | ".cue"
    )
}

pub fn is_script_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".bat"
            | ".cmd"
            | ".ps1"
            | ".psm1"
            | ".psd1"
            | ".vbs"
            | ".vbe"
            | ".js"
            | ".mjs"
            | ".cjs"
            | ".jse"
            | ".wsf"
            | ".hta"
            | ".py"
            | ".pyw"
            | ".rpy"
            | ".rpyc"
            | ".lua"
            | ".reg"
            | ".nsi"
            | ".nsh"
            | ".iss"
            | ".au3"
            | ".a3x"
    )
}

pub fn is_asset_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".pak"
            | ".mp4"
            | ".mkv"
            | ".avi"
            | ".wav"
            | ".uasset"
            | ".bundle"
            | ".bk2"
            | ".png"
            | ".jpg"
            | ".jpeg"
            | ".dds"
            | ".tga"
            | ".fbx"
            | ".bank"
            | ".wem"
            | ".tex"
            | ".asset"
    )
}

pub fn is_doc_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".pdf"
            | ".docm"
            | ".xlsm"
            | ".doc"
            | ".xls"
            | ".docx"
            | ".xlsx"
            | ".pptx"
            | ".pptm"
            | ".rtf"
            | ".chm"
    )
}

pub fn is_container_ext_str(ext: &str) -> bool {
    matches!(
        ext,
        ".zip"
            | ".7z"
            | ".rar"
            | ".iso"
            | ".cab"
            | ".arj"
            | ".tgz"
            | ".tar"
            | ".gz"
            | ".xz"
            | ".bz2"
            | ".msi"
            | ".img"
            | ".vhd"
            | ".vhdx"
            | ".udf"
            | ".asar"
            | ".jar"
            | ".ts4script"
    )
}

pub fn is_container_ext(path: &Path) -> bool {
    is_container_ext_str(&lower_ext(path))
}

pub fn is_pe_normal_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".exe"
            | ".dll"
            | ".sys"
            | ".scr"
            | ".ocx"
            | ".cpl"
            | ".drv"
            | ".efi"
            | ".pyd"
            | ".asi"
            | ".flt"
            | ".ax"
            | ".tsp"
            | ".ime"
            | ".com"
            | ".node"
            | ".bin"
            | ".tmp"
            | ""
    )
}

/// Reports whether `path` is part 2+ of a multi-volume split archive.
pub fn is_secondary_multi_volume(path: &Path) -> bool {
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if let Some(caps) = RE_MULTI_PART_RAR.captures(base) {
        if let Some(num) = caps.get(1) {
            return num.as_str() != "1";
        }
    }
    if RE_OLD_SPLIT_RAR.is_match(base) || RE_SPLIT_ZIP.is_match(base) {
        return true;
    }
    if RE_NUMERIC_SPLIT.is_match(base) && !base.to_ascii_lowercase().ends_with(".001") {
        return true;
    }
    false
}

/// Check if raw bytes begin with a genuine DOS `MZ` header whose `e_lfanew` points to `PE\0\0`.
pub fn has_valid_pe_header_bytes(data: &[u8]) -> bool {
    if data.len() < 64 || data[0] != b'M' || data[1] != b'Z' {
        return false;
    }
    let lfanew = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if !(0x40..=(16 << 20)).contains(&lfanew) {
        return false;
    }
    data.get(lfanew..lfanew + 4) == Some(b"PE\0\0")
}

/// Check if a file on disk carries a valid `MZ` -> `PE\0\0` header.
pub fn has_valid_pe_header(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    has_valid_pe_header_file(&mut f)
}

fn has_valid_pe_header_file(f: &mut File) -> bool {
    let mut hdr = [0u8; 64];
    if f.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    let Ok(n) = read_up_to(f, &mut hdr) else {
        return false;
    };
    if n < 64 || hdr[0] != b'M' || hdr[1] != b'Z' {
        return false;
    }
    let lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as u64;
    if !(0x40..=(16 << 20)).contains(&lfanew) {
        return false;
    }
    if f.seek(SeekFrom::Start(lfanew)).is_err() {
        return false;
    }
    let mut sig = [0u8; 4];
    if read_up_to(f, &mut sig).unwrap_or(0) < 4 {
        return false;
    }
    &sig == b"PE\0\0"
}

pub fn is_disguised_pe_bytes(path: &Path, data: &[u8]) -> bool {
    let ext = lower_ext(path);
    if is_pe_normal_ext(&ext) {
        return false;
    }
    has_valid_pe_header_bytes(data)
}

pub fn is_disguised_pe(path: &Path) -> bool {
    let ext = lower_ext(path);
    if is_pe_normal_ext(&ext) {
        return false;
    }
    has_valid_pe_header(path)
}

pub fn archive_format_bytes(head: &[u8]) -> &'static str {
    if head.len() >= 24 && u32::from_le_bytes([head[0], head[1], head[2], head[3]]) == 4 {
        let jlen = u32::from_le_bytes([head[12], head[13], head[14], head[15]]);
        if (10..=(64 << 20)).contains(&jlen) {
            let rest = trim_ascii_left(&head[16..]);
            if rest.starts_with(br#"{"files""#) || rest.starts_with(br#"{"integrity""#) {
                return "asar";
            }
        }
    }
    if head.len() >= 4 {
        if head[0] == b'P'
            && head[1] == b'K'
            && ((head[2] == 0x03 && head[3] == 0x04) || (head[2] == 0x05 && head[3] == 0x06))
        {
            return "zip";
        }
        if head[0] == b'A' && head[1] == b'r' && head[2] == b'C' && head[3] == 0x01 {
            return "freearc";
        }
    }
    if head.len() >= 6 && &head[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return "7z";
    }
    if head.len() >= 7 && &head[..7] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00] {
        return "rar";
    }
    if head.len() >= 8 && &head[..8] == [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00] {
        return "rar";
    }
    if head.len() >= 2 && head[0] == 0x1F && head[1] == 0x8B {
        return "gzip";
    }
    ""
}

pub fn archive_format(path: &Path) -> &'static str {
    let Ok(mut f) = File::open(path) else {
        return "";
    };
    let mut head = [0u8; 32];
    let n = read_up_to(&mut f, &mut head).unwrap_or(0);
    archive_format_bytes(&head[..n])
}

pub fn is_freearc(path: &Path) -> bool {
    archive_format(path) == "freearc"
}

pub fn is_expandable_container(path: &Path) -> bool {
    if is_container_ext(path) {
        return true;
    }
    let ext = lower_ext(path);
    if is_doc_ext(&ext) || is_asset_ext(&ext) || ext == ".jar" || ext == ".apk" {
        return ext == ".jar";
    }
    !archive_format(path).is_empty()
}

/// Classify a file using an already-loaded byte slice (zero disk I/O).
pub fn classify_with_bytes(path: &Path, data: &[u8]) -> Kind {
    if has_valid_pe_header_bytes(data) {
        return Kind::PE;
    }
    let ext = lower_ext(path);
    if is_asset_ext(&ext) {
        return Kind::Asset;
    }
    if is_doc_ext(&ext) {
        return Kind::Doc;
    }
    if matches!(ext.as_str(), ".lnk" | ".url" | ".pif") {
        return Kind::Shortcut;
    }
    if is_script_ext(&ext) {
        return Kind::Script;
    }
    if is_text_ext(&ext) {
        return Kind::Text;
    }
    if is_container_ext_str(&ext) || ext == ".torrent" {
        return Kind::Archive;
    }
    classify_magic_tail(&ext, data)
}

/// Classify a file on disk using a SINGLE file open.
pub fn classify(path: &Path) -> Kind {
    let ext = lower_ext(path);
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => {
            if matches!(
                ext.as_str(),
                ".exe" | ".dll" | ".sys" | ".scr" | ".cpl" | ".ocx"
            ) {
                return Kind::PE;
            }
            return Kind::Unknown;
        }
    };

    let mut hdr = [0u8; 64];
    let n = read_up_to(&mut f, &mut hdr).unwrap_or(0);
    if n >= 64 && hdr[0] == b'M' && hdr[1] == b'Z' {
        let lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as u64;
        if (0x40..=(16 << 20)).contains(&lfanew) && f.seek(SeekFrom::Start(lfanew)).is_ok() {
            let mut sig = [0u8; 4];
            if read_up_to(&mut f, &mut sig).unwrap_or(0) == 4 && &sig == b"PE\0\0" {
                return Kind::PE;
            }
        }
    }

    if is_asset_ext(&ext) {
        return Kind::Asset;
    }
    if is_doc_ext(&ext) {
        return Kind::Doc;
    }
    if matches!(ext.as_str(), ".lnk" | ".url" | ".pif") {
        return Kind::Shortcut;
    }
    if is_script_ext(&ext) {
        return Kind::Script;
    }
    if is_text_ext(&ext) {
        return Kind::Text;
    }
    if is_container_ext_str(&ext) || ext == ".torrent" {
        return Kind::Archive;
    }

    classify_magic_tail(&ext, &hdr[..n])
}

fn classify_magic_tail(ext: &str, head: &[u8]) -> Kind {
    if head.len() >= 2 {
        if &head[..2] == b"MZ" {
            return Kind::PE;
        }
        if &head[..2] == b"PK" {
            return Kind::Archive;
        }
    }
    if head.len() >= 4 && &head[..4] == [0xD0, 0xCF, 0x11, 0xE0] {
        return Kind::Doc;
    }
    if !archive_format_bytes(head).is_empty() {
        return Kind::Archive;
    }
    if matches!(ext, ".exe" | ".dll" | ".sys" | ".scr" | ".cpl" | ".ocx") {
        return Kind::PE;
    }
    Kind::Unknown
}

fn read_up_to(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
        }
    }
    Ok(total)
}

fn trim_ascii_left(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disguised_pe_beats_txt_extension() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("readme.txt");
        let mut fake_pe = vec![0u8; 0x100];
        fake_pe[0] = b'M';
        fake_pe[1] = b'Z';
        fake_pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        fake_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        std::fs::write(&p, &fake_pe).unwrap();

        assert_eq!(classify(&p), Kind::PE);
        assert!(is_disguised_pe(&p));
    }

    #[test]
    fn plain_text_starting_with_mz_is_still_text() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("note.txt");
        std::fs::write(&p, b"MZ is just initials in a note").unwrap();
        assert_eq!(classify(&p), Kind::Text);
        assert!(!is_disguised_pe(&p));
    }

    #[test]
    fn multivolume_detection() {
        assert!(!is_secondary_multi_volume(Path::new("game.part1.rar")));
        assert!(!is_secondary_multi_volume(Path::new("game.part01.rar")));
        assert!(is_secondary_multi_volume(Path::new("game.part2.rar")));
        assert!(is_secondary_multi_volume(Path::new("game.r00")));
        assert!(is_secondary_multi_volume(Path::new("game.z01")));
        assert!(!is_secondary_multi_volume(Path::new("game.7z.001")));
        assert!(is_secondary_multi_volume(Path::new("game.7z.002")));
    }
}
