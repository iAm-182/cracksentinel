//! Pure-Rust AutoIt v3 (`AU3!EA06` / `AU3!EA05` / script GUID) and Inno Setup header detector.

use memchr::memmem;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const AUTOIT_EA06: &[u8] = b"AU3!EA06";
const AUTOIT_EA05: &[u8] = b"AU3!EA05";
const AUTOIT_GUID: &[u8] = &[
    0xA3, 0x48, 0x4B, 0xBE, 0x98, 0x6C, 0x4A, 0xA9, 0x99, 0x4C, 0x53, 0x0A, 0x86, 0xD6, 0x48, 0x7D,
];
const INNO_HDRS: &[&[u8]] = &[b"Inno Setup Setup Data (", b"Inno Setup Messages ("];

#[derive(Debug, Clone, Default)]
pub struct ScriptWrapperInfo {
    pub has_autoit: bool,
    pub autoit_variant: String,
    pub autoit_offset: i64,
    pub has_inno_setup: bool,
    pub inno_version_hdr: String,
}

pub fn detect_script_wrapper_bytes(buf: &[u8], base_offset: i64, out: &mut ScriptWrapperInfo) {
    if buf.len() < 16 {
        return;
    }
    if !out.has_autoit {
        if let Some(idx) = memmem::find(buf, AUTOIT_EA06) {
            out.has_autoit = true;
            out.autoit_variant = "AU3!EA06".into();
            out.autoit_offset = base_offset + idx as i64;
        } else if let Some(idx) = memmem::find(buf, AUTOIT_EA05) {
            out.has_autoit = true;
            out.autoit_variant = "AU3!EA05".into();
            out.autoit_offset = base_offset + idx as i64;
        } else if let Some(idx) = memmem::find(buf, AUTOIT_GUID) {
            out.has_autoit = true;
            out.autoit_variant = "AU3-Script-GUID".into();
            out.autoit_offset = base_offset + idx as i64;
        }
    }
    if !out.has_inno_setup {
        for &hdr in INNO_HDRS {
            if let Some(idx) = memmem::find(buf, hdr) {
                out.has_inno_setup = true;
                let end = (idx + 64).min(buf.len());
                let slice = &buf[idx..end];
                let z = slice
                    .iter()
                    .position(|&b| matches!(b, 0 | b'\r' | b'\n'))
                    .unwrap_or(slice.len());
                out.inno_version_hdr = String::from_utf8_lossy(&slice[..z]).into_owned();
                break;
            }
        }
    }
}

pub fn detect_script_wrapper(path: &Path) -> ScriptWrapperInfo {
    let mut out = ScriptWrapperInfo::default();
    let Ok(mut f) = File::open(path) else {
        return out;
    };
    let Ok(meta) = f.metadata() else {
        return out;
    };
    let sz = meta.len();
    if sz < 32 {
        return out;
    }

    let mut scan_win = |offset: u64, length: u64| {
        if length == 0 || offset >= sz {
            return;
        }
        let len = length.min(sz - offset) as usize;
        if f.seek(SeekFrom::Start(offset)).is_err() {
            return;
        }
        let mut buf = vec![0u8; len];
        let n = f.read(&mut buf).unwrap_or(0);
        detect_script_wrapper_bytes(&buf[..n], offset as i64, &mut out);
    };

    const WIN: u64 = 4 << 20;
    if sz <= WIN * 2 {
        scan_win(0, sz);
    } else {
        scan_win(0, WIN);
        scan_win(sz - WIN, WIN);
    }
    out
}
