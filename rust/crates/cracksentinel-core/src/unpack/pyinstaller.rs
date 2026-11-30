//! Pure-Rust PyInstaller CArchive (`MEI\x0c\x0b\x0a\x0b\x0e`) in-memory script/module extractor.

use crate::unpack::extract_printable_strings;
use flate2::read::ZlibDecoder;
use memchr::memmem;
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const PYINST_COOKIE: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
const PY_COOKIE_20_SIZE: u64 = 24;
const PY_COOKIE_21_SIZE: u64 = 88;

pub fn extract_pyinstaller_strings(
    path: &Path,
    max_total_bytes: u64,
) -> Option<(Vec<String>, Vec<String>)> {
    let mut f = File::open(path).ok()?;
    let file_size = f.metadata().ok()?.len();
    if file_size < 64 {
        return None;
    }
    let search_len = file_size.min(64 * 1024);
    let mut tail = vec![0u8; search_len as usize];
    f.seek(SeekFrom::Start(file_size - search_len)).ok()?;
    let n = f.read(&mut tail).ok()?;
    if n == 0 {
        return None;
    }
    tail.truncate(n);

    let idx = memmem::rfind(&tail, PYINST_COOKIE)?;
    let cookie_abs = (file_size - n as u64) + idx as u64;
    let rem = &tail[idx..];
    if rem.len() < PY_COOKIE_20_SIZE as usize {
        return None;
    }

    let pkg_len = u32::from_be_bytes([rem[8], rem[9], rem[10], rem[11]]) as u64;
    let toc_off = i32::from_be_bytes([rem[12], rem[13], rem[14], rem[15]]);
    let toc_len = i32::from_be_bytes([rem[16], rem[17], rem[18], rem[19]]);

    let mut cookie_size = PY_COOKIE_21_SIZE;
    if cookie_abs + PY_COOKIE_21_SIZE > file_size {
        cookie_size = PY_COOKIE_20_SIZE;
    } else {
        let end21 = cookie_abs + PY_COOKIE_21_SIZE;
        if pkg_len == 0 || end21 < pkg_len {
            cookie_size = PY_COOKIE_20_SIZE;
        } else {
            let lib_field = &rem[24..rem.len().min(88)];
            if !looks_like_pylib_field(lib_field) && cookie_abs + PY_COOKIE_20_SIZE >= pkg_len {
                cookie_size = PY_COOKIE_20_SIZE;
            }
        }
    }

    let overlay_end = cookie_abs + cookie_size;
    if overlay_end > file_size || pkg_len == 0 || pkg_len > overlay_end {
        return None;
    }
    let overlay_pos = overlay_end - pkg_len;
    if toc_off < 0 || toc_len <= 0 || toc_len > (16 << 20) {
        return None;
    }
    let toc_abs = overlay_pos.checked_add(toc_off as u64)?;
    if toc_abs.checked_add(toc_len as u64)? > file_size {
        return None;
    }

    let mut toc_buf = vec![0u8; toc_len as usize];
    f.seek(SeekFrom::Start(toc_abs)).ok()?;
    f.read_exact(&mut toc_buf).ok()?;

    let max_bytes = if max_total_bytes == 0 {
        24 << 20
    } else {
        max_total_bytes
    };
    let mut unpacked_bytes = 0u64;
    let mut script_names = Vec::new();
    let mut extracted = Vec::new();
    let mut seen_str = HashSet::new();

    let mut pos = 0usize;
    let mut entries_parsed = 0usize;
    while pos + 18 <= toc_buf.len() && entries_parsed < 4000 {
        let entry_sz = i32::from_be_bytes([
            toc_buf[pos],
            toc_buf[pos + 1],
            toc_buf[pos + 2],
            toc_buf[pos + 3],
        ]);
        if entry_sz < 18 || pos + entry_sz as usize > toc_buf.len() {
            break;
        }
        let e_pos = u32::from_be_bytes([
            toc_buf[pos + 4],
            toc_buf[pos + 5],
            toc_buf[pos + 6],
            toc_buf[pos + 7],
        ]) as u64;
        let c_size = u32::from_be_bytes([
            toc_buf[pos + 8],
            toc_buf[pos + 9],
            toc_buf[pos + 10],
            toc_buf[pos + 11],
        ]) as u64;
        let u_size = u32::from_be_bytes([
            toc_buf[pos + 12],
            toc_buf[pos + 13],
            toc_buf[pos + 14],
            toc_buf[pos + 15],
        ]) as u64;
        let c_flag = toc_buf[pos + 16];
        let type_code = toc_buf[pos + 17];
        let raw_name = &toc_buf[pos + 18..pos + entry_sz as usize];
        let name_end = memchr::memchr(0, raw_name).unwrap_or(raw_name.len());
        let name = String::from_utf8_lossy(&raw_name[..name_end])
            .trim()
            .to_string();
        pos += entry_sz as usize;
        entries_parsed += 1;

        if name.is_empty() {
            continue;
        }
        let is_user_script =
            type_code == b's' && !name.starts_with("pyiboot") && !name.starts_with("pyi_rth_");
        if is_user_script {
            script_names.push(name.clone());
            if seen_str.insert(name.clone()) {
                extracted.push(name.clone());
            }
        }
        let inspect = is_user_script
            || (matches!(type_code, b'm' | b'M')
                && script_names.len() < 32
                && !is_common_stdlib(&name));
        if !inspect || c_size == 0 || c_size > (4 << 20) || u_size > (8 << 20) {
            continue;
        }
        let Some(data_abs) = overlay_pos.checked_add(e_pos) else {
            continue;
        };
        if data_abs.saturating_add(c_size) > file_size || unpacked_bytes >= max_bytes {
            continue;
        }
        let mut comp = vec![0u8; c_size as usize];
        if f.seek(SeekFrom::Start(data_abs)).is_err() || f.read_exact(&mut comp).is_err() {
            continue;
        }
        let plain = if c_flag == 1 {
            let mut dec = Vec::new();
            if ZlibDecoder::new(&comp[..])
                .take(4 << 20)
                .read_to_end(&mut dec)
                .is_ok()
                && !dec.is_empty()
            {
                dec
            } else {
                comp
            }
        } else {
            comp
        };
        unpacked_bytes = unpacked_bytes.saturating_add(plain.len() as u64);
        for s in extract_printable_strings(&plain, 6) {
            if extracted.len() < 15_000 && seen_str.insert(s.clone()) {
                extracted.push(s);
            }
        }
    }

    if entries_parsed > 0 {
        Some((script_names, extracted))
    } else {
        None
    }
}

fn looks_like_pylib_field(b: &[u8]) -> bool {
    if b.len() < 6 {
        return false;
    }
    let low = String::from_utf8_lossy(b).to_ascii_lowercase();
    low.contains("python") || low.contains("libpython")
}

fn is_common_stdlib(name: &str) -> bool {
    matches!(
        name,
        "struct"
            | "pyimod01_archive"
            | "pyimod02_importers"
            | "pyimod03_ctypes"
            | "pyimod04_pywin32"
            | "codecs"
            | "encodings"
            | "abc"
            | "io"
            | "os"
            | "stat"
            | "ntpath"
            | "genericpath"
            | "_collections_abc"
    ) || name.starts_with("encodings.")
        || name.starts_with("pyimod")
}
