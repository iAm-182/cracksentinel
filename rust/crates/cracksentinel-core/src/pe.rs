//! Bounded zero-copy PE32/PE32+ analyzer, DosX structural heuristics,
//! Go `.gopclntab` & Rust crate recovery, and SIMD `memmem` PE carving.
//!
//! Improvements over Go:
//! 1. Parses headers, sections, imports, exports, TLS callbacks, overlays, and
//!    Go/Rust metadata directly from an in-memory slice (eliminating 4,000+
//!    per-thunk `ReadAt` syscalls and redundant `pe.Open` + `os.Open`).
//! 2. Strictly bounds every offset/size with checked arithmetic so crafted PE
//!    headers (`SizeOfRawData = 0xFFFFFFFF`) cannot trigger OOM panics.
//! 3. Uses SIMD `memchr::memmem` for PE carving and deduplicates offsets across
//!    4 KB chunk overlap boundaries.

use md5::{Digest, Md5};
use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;
const PYINSTALLER_MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
const GO_BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";
const RUST_PANIC_MARKER: &[u8] = b"/rustc/";
const RUST_CARGO_MARKER_WIN: &[u8] = b"cargo\\registry\\src\\";
const RUST_CARGO_MARKER_UNIX: &[u8] = b"cargo/registry/src/";

const PACKER_NAMES: &[&str] = &[
    "UPX!", "MPRESS", "ASPack", "PEC2", "pec2", "Themida", "VMProtect", ".enigma", "pepack",
    "PEtite", "FSG!", "nspack", "UPX0", "UPX1",
];

fn is_standard_section(name: &str) -> bool {
    matches!(
        name,
        ".text"
            | ".rdata"
            | ".data"
            | ".pdata"
            | ".rsrc"
            | ".reloc"
            | ".bss"
            | ".idata"
            | ".edata"
            | ".tls"
            | ".CRT"
            | ".gfids"
            | ".00cfg"
            | ".retplne"
            | "_RDATA"
            | ".didat"
            | ".textbss"
            | ".pdata2"
            | ".xdata"
            | ".voltbl"
    )
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x14c => "i386".to_string(),
        0x8664 => "amd64".to_string(),
        0xaa64 => "arm64".to_string(),
        0x1c0 => "arm".to_string(),
        0x1c4 => "armnt".to_string(),
        0x200 => "ia64".to_string(),
        0x166 => "mips".to_string(),
        other => format!("0x{:x}", other),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub entropy: f64,
    pub size: u32,
    pub archived: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RawSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DataDir {
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedHeaders {
    pub machine: u16,
    pub characteristics: u16,
    pub is64: bool,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub data_dirs: [DataDir; 16],
    pub sections: Vec<RawSection>,
}

#[derive(Debug, Clone, Default)]
pub struct Info {
    pub sections: Vec<Section>,
    pub imphash: String,
    pub imports: BTreeMap<String, Vec<String>>,
    pub import_n: usize,
    pub packer: String,
    pub signed: bool,
    pub dotnet: bool,
    pub machine: String,
    pub parse_error: String,
    pub no_raw_sections: usize,
    pub odd_sections: Vec<String>,
    pub encrypted_size: i64,
    pub file_size: i64,
    pub is_dll: bool,
    pub rwx_sections: Vec<String>,
    pub abnormal_ep_section: String,
    pub tls_callbacks: usize,
    pub tls_suspicious: bool,
    pub export_count: usize,
    pub forwarded_exports: usize,
    pub forward_targets: Vec<String>,
    pub overlay_size: i64,
    pub overlay_entropy: f64,
    pub overlay_format: String,
    pub has_pyinstaller: bool,
    pub direct_syscall_stubs: usize,
    pub peb_ldr_walk: bool,
    pub is_go_binary: bool,
    pub is_rust_binary: bool,
    pub recovered_symbols: Vec<String>,
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    let sl = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([sl[0], sl[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    let sl = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    let sl = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
    ]))
}

pub(crate) fn parse_headers(data: &[u8]) -> Result<ParsedHeaders, String> {
    if data.len() < 0x40 || data[0] != b'M' || data[1] != b'Z' {
        return Err("not a valid DOS/MZ image".into());
    }
    let lfanew = read_u32(data, 0x3C).ok_or("missing e_lfanew")? as usize;
    if lfanew < 0x40 || lfanew.checked_add(24).map_or(true, |e| e > data.len()) {
        return Err("e_lfanew out of bounds".into());
    }
    if &data[lfanew..lfanew + 4] != b"PE\0\0" {
        return Err("missing PE signature".into());
    }
    let coff = lfanew + 4;
    let machine = read_u16(data, coff).ok_or("truncated COFF header")?;
    let num_sections = read_u16(data, coff + 2).ok_or("truncated COFF header")? as usize;
    let opt_size = read_u16(data, coff + 16).ok_or("truncated COFF header")? as usize;
    let characteristics = read_u16(data, coff + 18).ok_or("truncated COFF header")?;

    if num_sections > 192 {
        return Err(format!("implausible section count {}", num_sections));
    }

    let opt_off = coff + 20;
    let sec_off = opt_off
        .checked_add(opt_size)
        .ok_or("optional header overflow")?;
    if sec_off > data.len() {
        return Err("optional header truncated".into());
    }

    let magic = read_u16(data, opt_off).unwrap_or(0);
    let (is64, ep_rva, image_base, dd_off, num_rva) = match magic {
        0x10b if opt_size >= 96 => {
            let ep = read_u32(data, opt_off + 16).unwrap_or(0);
            let base = read_u32(data, opt_off + 28).unwrap_or(0) as u64;
            let nrva = read_u32(data, opt_off + 92).unwrap_or(0).min(16) as usize;
            (false, ep, base, opt_off + 96, nrva)
        }
        0x20b if opt_size >= 112 => {
            let ep = read_u32(data, opt_off + 16).unwrap_or(0);
            let base = read_u64(data, opt_off + 24).unwrap_or(0);
            let nrva = read_u32(data, opt_off + 108).unwrap_or(0).min(16) as usize;
            (true, ep, base, opt_off + 112, nrva)
        }
        _ => return Err(format!("unsupported optional header magic 0x{:x}", magic)),
    };

    let mut data_dirs = [DataDir::default(); 16];
    for i in 0..num_rva {
        let off = dd_off + i * 8;
        if off + 8 <= opt_off + opt_size && off + 8 <= data.len() {
            data_dirs[i] = DataDir {
                rva: read_u32(data, off).unwrap_or(0),
                size: read_u32(data, off + 4).unwrap_or(0),
            };
        }
    }

    let mut sections = Vec::with_capacity(num_sections.min(64));
    for i in 0..num_sections {
        let off = match sec_off.checked_add(i * 40) {
            Some(o) if o + 40 <= data.len() => o,
            _ => break,
        };
        let raw_name = &data[off..off + 8];
        let trimmed = raw_name
            .iter()
            .position(|&b| b == 0)
            .map_or(raw_name, |z| &raw_name[..z]);
        let name = String::from_utf8_lossy(trimmed).into_owned();
        sections.push(RawSection {
            name,
            virtual_size: read_u32(data, off + 8).unwrap_or(0),
            virtual_address: read_u32(data, off + 12).unwrap_or(0),
            raw_size: read_u32(data, off + 16).unwrap_or(0),
            raw_offset: read_u32(data, off + 20).unwrap_or(0),
            characteristics: read_u32(data, off + 36).unwrap_or(0),
        });
    }

    Ok(ParsedHeaders {
        machine,
        characteristics,
        is64,
        entry_point_rva: ep_rva,
        image_base,
        data_dirs,
        sections,
    })
}

pub(crate) fn rva_to_offset(sections: &[RawSection], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            return (s.raw_offset as usize).checked_add(delta as usize);
        }
    }
    None
}

fn section_for_rva(sections: &[RawSection], rva: u32) -> Option<&RawSection> {
    sections.iter().find(|s| {
        let span = s.virtual_size.max(s.raw_size);
        rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span)
    })
}

fn cstring_at(data: &[u8], sections: &[RawSection], rva: u32) -> String {
    let Some(off) = rva_to_offset(sections, rva) else {
        return String::new();
    };
    let Some(sl) = data.get(off..) else {
        return String::new();
    };
    let cap = sl.len().min(256);
    let end = memchr::memchr(0, &sl[..cap]).unwrap_or(cap);
    String::from_utf8_lossy(&sl[..end]).into_owned()
}

/// Analyze a PE binary from disk (bounded read up to 64 MB for in-memory parsing).
pub fn analyze(path: &Path) -> Result<Info, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let actual_size = f.metadata().map(|m| m.len()).unwrap_or(0) as i64;
    let cap = (actual_size.max(0) as u64).min(64 << 20);
    let mut data = Vec::with_capacity(cap.min(4 << 20) as usize);
    std::io::Read::by_ref(&mut f)
        .take(cap)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    let tail = if actual_size > data.len() as i64 {
        let tlen = (actual_size as u64).min(64 * 1024);
        let mut t = vec![0u8; tlen as usize];
        if f.seek(SeekFrom::Start(actual_size as u64 - tlen)).is_ok() {
            let n = f.read(&mut t).unwrap_or(0);
            t.truncate(n);
            Some(t)
        } else {
            None
        }
    } else {
        None
    };
    analyze_bytes(&data, actual_size, tail.as_deref())
}

/// Analyze a PE binary from an already-loaded byte slice (`actual_size` is the
/// full on-disk size, and `tail` is the optional last 64 KB when `data` is truncated).
pub fn analyze_bytes(data: &[u8], actual_size: i64, tail: Option<&[u8]>) -> Result<Info, String> {
    let hdr = parse_headers(data)?;
    let mut info = Info {
        machine: machine_name(hdr.machine),
        dotnet: hdr.data_dirs[14].size > 0,
        signed: hdr.data_dirs[4].size > 0,
        is_dll: (hdr.characteristics & 0x2000) != 0,
        ..Default::default()
    };

    for s in &hdr.sections {
        let start = s.raw_offset as usize;
        let max_len = (s.raw_size as usize).min(32 << 20);
        let slice = if start < data.len() {
            let end = start.saturating_add(max_len).min(data.len());
            &data[start..end]
        } else {
            &[]
        };
        let ent = shannon_entropy(slice);
        info.sections.push(Section {
            name: s.name.clone(),
            entropy: round2(ent),
            size: s.raw_size,
            archived: ent > 7.2,
        });
        if info.packer.is_empty() {
            for &p in PACKER_NAMES {
                if s.name.contains(p) {
                    info.packer = p.to_string();
                    break;
                }
            }
        }
        if s.raw_size == 0 && s.virtual_size > 0x1000 {
            info.no_raw_sections += 1;
        }
        if !is_standard_section(&s.name) {
            info.odd_sections.push(s.name.clone());
        }
        if ent > 7.2 {
            info.encrypted_size = info.encrypted_size.saturating_add(s.raw_size as i64);
        }
        let end = (s.raw_offset as i64).saturating_add(s.raw_size as i64);
        if end > info.file_size {
            info.file_size = end;
        }
    }

    let (imports, import_n) = parse_imports(&hdr, data);
    info.imphash = imp_hash(&imports);
    info.imports = imports;
    info.import_n = import_n;

    if info.packer.is_empty() {
        let high = info.sections.iter().filter(|s| s.entropy > 7.2).count();
        if high >= 2 && info.import_n < 8 {
            info.packer = "unknown(entropy)".to_string();
        }
    }
    if info.packer.is_empty() && info.no_raw_sections >= 2 {
        info.packer = "crypter(sections without raw data)".to_string();
    }

    analyze_heuristics(&hdr, data, actual_size, tail, &mut info);
    Ok(info)
}

fn parse_imports(hdr: &ParsedHeaders, data: &[u8]) -> (BTreeMap<String, Vec<String>>, usize) {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let imp_dir = hdr.data_dirs[1];
    if imp_dir.rva == 0 {
        return (out, 0);
    }
    let Some(base) = rva_to_offset(&hdr.sections, imp_dir.rva) else {
        return (out, 0);
    };
    let mut total = 0usize;
    for i in 0..512usize {
        let desc = match base.checked_add(i * 20) {
            Some(o) if o + 20 <= data.len() => o,
            _ => break,
        };
        let oft = read_u32(data, desc).unwrap_or(0);
        let name_rva = read_u32(data, desc + 12).unwrap_or(0);
        let ft = read_u32(data, desc + 16).unwrap_or(0);
        if name_rva == 0 && ft == 0 {
            break;
        }
        let dll = cstring_at(data, &hdr.sections, name_rva).to_ascii_lowercase();
        if dll.is_empty() {
            continue;
        }
        let thunk_rva = if oft != 0 { oft } else { ft };
        let Some(thunk_base) = rva_to_offset(&hdr.sections, thunk_rva) else {
            continue;
        };
        let mut funcs = Vec::new();
        let step = if hdr.is64 { 8 } else { 4 };
        for j in 0..4096usize {
            let toff = match thunk_base.checked_add(j * step) {
                Some(o) if o + step <= data.len() => o,
                _ => break,
            };
            let val = if hdr.is64 {
                read_u64(data, toff).unwrap_or(0)
            } else {
                read_u32(data, toff).unwrap_or(0) as u64
            };
            if val == 0 {
                break;
            }
            let is_ordinal = if hdr.is64 {
                (val & 0x8000_0000_0000_0000) != 0
            } else {
                (val & 0x8000_0000) != 0
            };
            if is_ordinal {
                funcs.push(format!("ord{}", val & 0xFFFF));
                continue;
            }
            if let Some(hint_off) = rva_to_offset(&hdr.sections, val as u32) {
                if let Some(name_slice) = data.get(hint_off + 2..) {
                    let cap = name_slice.len().min(128);
                    let end = memchr::memchr(0, &name_slice[..cap]).unwrap_or(cap.min(64));
                    if end > 0 {
                        funcs.push(String::from_utf8_lossy(&name_slice[..end]).into_owned());
                    }
                }
            }
        }
        if !funcs.is_empty() {
            total += funcs.len();
            out.entry(dll).or_default().extend(funcs);
        }
    }
    (out, total)
}

fn imp_hash(imports: &BTreeMap<String, Vec<String>>) -> String {
    let mut parts = Vec::new();
    for (dll, funcs) in imports {
        let mut d = dll.as_str();
        for ext in [".dll", ".ocx", ".sys"] {
            if let Some(stripped) = d.strip_suffix(ext) {
                d = stripped;
                break;
            }
        }
        for f in funcs {
            parts.push(format!("{}.{}", d, f.to_ascii_lowercase()));
        }
    }
    let mut hasher = Md5::new();
    hasher.update(parts.join(",").as_bytes());
    hex::encode(hasher.finalize())
}

fn analyze_heuristics(
    hdr: &ParsedHeaders,
    data: &[u8],
    actual_size: i64,
    tail: Option<&[u8]>,
    info: &mut Info,
) {
    let mut ep_sec: Option<&RawSection> = None;
    for s in &hdr.sections {
        let up = s.name.to_ascii_uppercase();
        let is_upx = up.starts_with("UPX");
        if (s.characteristics & SCN_MEM_EXECUTE) != 0
            && (s.characteristics & SCN_MEM_WRITE) != 0
            && !is_upx
        {
            info.rwx_sections.push(s.name.clone());
        }
        let span = s.virtual_size.max(s.raw_size);
        if hdr.entry_point_rva != 0
            && hdr.entry_point_rva >= s.virtual_address
            && hdr.entry_point_rva < s.virtual_address.saturating_add(span)
        {
            ep_sec = Some(s);
        }
        if (s.characteristics & SCN_MEM_EXECUTE) != 0 && s.raw_size > 0 {
            let start = s.raw_offset as usize;
            if start < data.len() {
                let end = start
                    .saturating_add((s.raw_size as usize).min(8 << 20))
                    .min(data.len());
                let code = &data[start..end];
                if code.len() > 16 {
                    if hdr.is64 {
                        info.direct_syscall_stubs += count_syscall_stubs_64(code);
                        if has_peb_ldr_walk_64(code) {
                            info.peb_ldr_walk = true;
                        }
                    } else if has_peb_ldr_walk_32(code) {
                        info.peb_ldr_walk = true;
                    }
                }
            }
        }
    }

    if let Some(sec) = ep_sec {
        let low = sec.name.to_ascii_lowercase();
        if !sec.name.to_ascii_uppercase().starts_with("UPX")
            && !matches!(low.as_str(), ".text" | "code" | ".code" | ".init" | "text")
        {
            info.abnormal_ep_section = sec.name.clone();
        }
    }

    // TLS Callbacks (DataDirectory[9])
    if hdr.data_dirs[9].rva != 0 && hdr.data_dirs[9].size >= 16 {
        let (cnt, susp) = inspect_tls_callbacks(hdr, data, hdr.data_dirs[9].rva);
        info.tls_callbacks = cnt;
        info.tls_suspicious = susp;
    }

    // Export Table & AheadLib Proxy Forwarding (DataDirectory[0])
    if hdr.data_dirs[0].rva != 0 && hdr.data_dirs[0].size > 0 {
        let (tot, fwd, targets) = inspect_exports(hdr, data, hdr.data_dirs[0]);
        info.export_count = tot;
        info.forwarded_exports = fwd;
        info.forward_targets = targets;
    }

    // Overlay inspection (excluding Authenticode cert table at dd[4])
    let end_of_sec = info.file_size;
    if actual_size > end_of_sec && end_of_sec > 0 {
        let ov_start = end_of_sec;
        let mut ov_end = actual_size;
        let cert_off = hdr.data_dirs[4].rva as i64;
        let cert_sz = hdr.data_dirs[4].size as i64;
        if cert_off >= ov_start && cert_sz > 0 && cert_off < ov_end {
            if cert_off == ov_start && cert_off + cert_sz >= ov_end - 16 {
                ov_end = ov_start;
            } else if cert_off > ov_start {
                ov_end = cert_off;
            }
        }
        if ov_end > ov_start {
            info.overlay_size = ov_end - ov_start;
            let start_u = ov_start as usize;
            if start_u < data.len() {
                let sample_end = start_u.saturating_add(256 * 1024).min(data.len());
                let ov_buf = &data[start_u..sample_end];
                if !ov_buf.is_empty() {
                    info.overlay_entropy = round2(shannon_entropy(ov_buf));
                    info.overlay_format = detect_overlay_magic(ov_buf).to_string();
                }
            }
        }
    }

    // PyInstaller tail cookie check
    let tail_slice = if let Some(t) = tail {
        t
    } else {
        let start = data.len().saturating_sub(64 * 1024);
        &data[start..]
    };
    if memmem::find(tail_slice, PYINSTALLER_MAGIC).is_some() {
        info.has_pyinstaller = true;
        if info.overlay_format.is_empty() {
            info.overlay_format = "pyinstaller".to_string();
        }
    }

    analyze_go_and_rust(hdr, data, info);
}

fn detect_overlay_magic(b: &[u8]) -> &'static str {
    if b.len() < 8 {
        return "";
    }
    if b[0] == b'P' && b[1] == b'K' && b[2] == 3 && b[3] == 4 {
        return "zip";
    }
    if &b[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return "7z";
    }
    if &b[..6] == b"Rar!\x1A\x07" {
        return "rar";
    }
    if &b[..4] == b"MSCF" {
        return "cab";
    }
    let head = &b[..b.len().min(4096)];
    if memmem::find(head, b"NullsoftInst").is_some() {
        return "nsis";
    }
    if memmem::find(head, b"Inno Setup").is_some() {
        return "innosetup";
    }
    ""
}

fn inspect_tls_callbacks(hdr: &ParsedHeaders, data: &[u8], tls_rva: u32) -> (usize, bool) {
    let Some(off) = rva_to_offset(&hdr.sections, tls_rva) else {
        return (0, false);
    };
    let cb_va = if hdr.is64 {
        read_u64(data, off + 24).unwrap_or(0)
    } else {
        read_u32(data, off + 12).unwrap_or(0) as u64
    };
    if cb_va <= hdr.image_base {
        return (0, false);
    }
    let delta = cb_va - hdr.image_base;
    if delta > u32::MAX as u64 {
        return (0, false);
    }
    let Some(arr_off) = rva_to_offset(&hdr.sections, delta as u32) else {
        return (0, false);
    };
    let ptr_sz = if hdr.is64 { 8 } else { 4 };
    let mut count = 0usize;
    let mut suspicious = false;

    for i in 0..32usize {
        let pos = match arr_off.checked_add(i * ptr_sz) {
            Some(p) if p + ptr_sz <= data.len() => p,
            _ => break,
        };
        let fn_va = if hdr.is64 {
            read_u64(data, pos).unwrap_or(0)
        } else {
            read_u32(data, pos).unwrap_or(0) as u64
        };
        if fn_va == 0 {
            break;
        }
        count += 1;
        if fn_va > hdr.image_base && (fn_va - hdr.image_base) <= u32::MAX as u64 {
            let fn_rva = (fn_va - hdr.image_base) as u32;
            match section_for_rva(&hdr.sections, fn_rva) {
                None => suspicious = true,
                Some(sec) => {
                    let nm = sec.name.to_ascii_lowercase();
                    if (sec.characteristics & SCN_MEM_WRITE) != 0
                        || !matches!(nm.as_str(), ".text" | "code" | ".code")
                    {
                        suspicious = true;
                    }
                }
            }
        }
    }
    (count, suspicious)
}

fn inspect_exports(hdr: &ParsedHeaders, data: &[u8], exp_dir: DataDir) -> (usize, usize, Vec<String>) {
    let Some(off) = rva_to_offset(&hdr.sections, exp_dir.rva) else {
        return (0, 0, Vec::new());
    };
    if off + 40 > data.len() {
        return (0, 0, Vec::new());
    }
    let num_funcs = read_u32(data, off + 20).unwrap_or(0).min(4096) as usize;
    let addr_of_funcs = read_u32(data, off + 28).unwrap_or(0);
    if num_funcs == 0 || addr_of_funcs == 0 {
        return (0, 0, Vec::new());
    }
    let Some(fn_table_off) = rva_to_offset(&hdr.sections, addr_of_funcs) else {
        return (0, 0, Vec::new());
    };

    let dir_start = exp_dir.rva;
    let dir_end = exp_dir.rva.saturating_add(exp_dir.size);
    let mut total = 0usize;
    let mut forwarded = 0usize;
    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    for i in 0..num_funcs {
        let Some(fn_rva) = read_u32(data, fn_table_off + i * 4) else {
            break;
        };
        if fn_rva == 0 {
            continue;
        }
        total += 1;
        if fn_rva >= dir_start && fn_rva < dir_end {
            forwarded += 1;
            let fwd = cstring_at(data, &hdr.sections, fn_rva);
            if let Some(dot) = fwd.rfind('.') {
                let module = fwd[..dot].trim().to_ascii_lowercase();
                if !module.is_empty() && targets.len() < 8 && seen.insert(module.clone()) {
                    targets.push(module);
                }
            }
        }
    }
    (total, forwarded, targets)
}

pub fn count_syscall_stubs_64(code: &[u8]) -> usize {
    let mut hits = 0usize;
    let mut i = 0usize;
    while i + 11 <= code.len() {
        if code[i] == 0x4C && code[i + 1] == 0x8B && code[i + 2] == 0xD1 && code[i + 3] == 0xB8 {
            if code[i + 6] == 0x00 && code[i + 7] == 0x00 {
                if code[i + 8] == 0x0F && code[i + 9] == 0x05 && code[i + 10] == 0xC3 {
                    hits += 1;
                    i += 11;
                    continue;
                }
                if i + 14 <= code.len()
                    && code[i + 8] == 0x49
                    && code[i + 9] == 0x89
                    && code[i + 10] == 0xCA
                    && code[i + 11] == 0x0F
                    && code[i + 12] == 0x05
                    && code[i + 13] == 0xC3
                {
                    hits += 1;
                    i += 14;
                    continue;
                }
            }
        }
        i += 1;
    }
    hits
}

pub fn has_peb_ldr_walk_64(code: &[u8]) -> bool {
    for i in 0..code.len().saturating_sub(23) {
        if code[i] != 0x65 || code[i + 1] != 0x48 || code[i + 2] != 0x8B {
            continue;
        }
        let found60 = (3..=7).any(|k| code.get(i + k) == Some(&0x60));
        if !found60 {
            continue;
        }
        let end = (i + 42).min(code.len());
        let win = &code[i + 4..end];
        let mut has_ldr = false;
        let mut has_list = false;
        for j in 0..win.len().saturating_sub(3) {
            if win[j] == 0x48 && win[j + 1] == 0x8B {
                let disp = win[j + 3];
                if disp == 0x18 {
                    has_ldr = true;
                } else if has_ldr && matches!(disp, 0x20 | 0x10 | 0x30) {
                    has_list = true;
                }
            }
        }
        if has_ldr && has_list {
            return true;
        }
    }
    false
}

pub fn has_peb_ldr_walk_32(code: &[u8]) -> bool {
    for i in 0..code.len().saturating_sub(17) {
        let matched = (code[i] == 0x64
            && code[i + 1] == 0xA1
            && code[i + 2] == 0x30
            && code[i + 3] == 0x00
            && code[i + 4] == 0x00
            && code[i + 5] == 0x00)
            || (code[i] == 0x64
                && code[i + 1] == 0x8B
                && (code[i + 3] == 0x30 || code.get(i + 4) == Some(&0x30)));
        if !matched {
            continue;
        }
        let end = (i + 32).min(code.len());
        let win = &code[i + 3..end];
        let mut has_ldr = false;
        let mut has_list = false;
        for j in 0..win.len().saturating_sub(2) {
            if win[j] == 0x8B {
                let d = win[j + 2];
                if d == 0x0C {
                    has_ldr = true;
                } else if has_ldr && matches!(d, 0x14 | 0x1C | 0x0C) {
                    has_list = true;
                }
            }
        }
        if has_ldr && has_list {
            return true;
        }
    }
    false
}

fn analyze_go_and_rust(hdr: &ParsedHeaders, data: &[u8], info: &mut Info) {
    let mut seen = HashSet::new();
    let mut add_sym = |s: String| {
        let trimmed = s.trim();
        if (5..=240).contains(&trimmed.len())
            && info.recovered_symbols.len() < 300
            && seen.insert(trimmed.to_string())
        {
            info.recovered_symbols.push(trimmed.to_string());
        }
    };

    for s in &hdr.sections {
        if s.raw_size == 0 {
            continue;
        }
        let low = s.name.to_ascii_lowercase();
        if low != ".rdata"
            && low != ".data"
            && low != ".text"
            && !low.contains("gopcln")
            && !low.contains("buildin")
        {
            continue;
        }
        let start = s.raw_offset as usize;
        if start >= data.len() {
            continue;
        }
        let end = start
            .saturating_add((s.raw_size as usize).min(6 << 20))
            .min(data.len());
        let buf = &data[start..end];
        if buf.len() < 32 {
            continue;
        }
        if memmem::find(buf, GO_BUILDINFO_MAGIC).is_some() {
            info.is_go_binary = true;
        }
        if let Some(off) = find_go_pclntab(buf) {
            info.is_go_binary = true;
            for fn_name in extract_go_pclntab_func_names(&buf[off..]) {
                add_sym(fn_name);
            }
        }
        if memmem::find(buf, RUST_PANIC_MARKER).is_some()
            || memmem::find(buf, RUST_CARGO_MARKER_WIN).is_some()
            || memmem::find(buf, RUST_CARGO_MARKER_UNIX).is_some()
        {
            info.is_rust_binary = true;
            for crate_name in extract_rust_crates(buf) {
                add_sym(format!("rust_crate:{}", crate_name));
            }
        }
    }
}

pub fn find_go_pclntab(b: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 64 <= b.len() {
        let b0 = b[i];
        if matches!(b0, 0xF1 | 0xF0 | 0xFA)
            && b[i + 1] == 0xFF
            && b[i + 2] == 0xFF
            && b[i + 3] == 0xFF
            && b[i + 4] == 0
            && b[i + 5] == 0
        {
            let min_lc = b[i + 6];
            let ptr_sz = b[i + 7];
            if matches!(min_lc, 1 | 2 | 4) && matches!(ptr_sz, 4 | 8) {
                return Some(i);
            }
        }
        i += 4;
    }
    None
}

pub fn extract_go_pclntab_func_names(pcln: &[u8]) -> Vec<String> {
    if pcln.len() < 64 {
        return Vec::new();
    }
    let magic = pcln[0];
    let ptr_sz = pcln[7] as usize;
    let read_ptr = |off: usize| -> u64 {
        if ptr_sz == 8 {
            read_u64(pcln, off).unwrap_or(0)
        } else {
            read_u32(pcln, off).unwrap_or(0) as u64
        }
    };
    let nfunc = read_ptr(8);
    if nfunc == 0 || nfunc > 200_000 {
        return Vec::new();
    }
    let funcname_off = if magic == 0xFA {
        read_ptr(8 + 2 * ptr_sz)
    } else {
        read_ptr(8 + 3 * ptr_sz)
    } as usize;
    if funcname_off == 0 || funcname_off >= pcln.len() {
        return Vec::new();
    }
    let tab = &pcln[funcname_off..];
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, &ch) in tab.iter().enumerate() {
        if out.len() >= 250 {
            break;
        }
        if ch == 0 {
            let len = i - start;
            if (6..=200).contains(&len) {
                if let Ok(s) = std::str::from_utf8(&tab[start..i]) {
                    if is_user_go_symbol(s) {
                        out.push(s.to_string());
                    }
                }
            }
            start = i + 1;
        }
    }
    out
}

fn is_user_go_symbol(name: &str) -> bool {
    const STD_PREFIXES: &[&str] = &[
        "runtime.", "internal/", "reflect.", "syscall.", "sync.", "os.", "io.", "fmt.", "net.",
        "crypto/", "encoding/", "math.", "strings.", "bytes.", "time.", "sort.", "strconv.",
        "unicode", "path/", "bufio.", "compress/", "type:.", "go:itab.",
    ];
    if STD_PREFIXES.iter().any(|&p| name.starts_with(p)) {
        return false;
    }
    if !name.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return false;
    }
    name.contains('.') || name.contains('/')
}

fn extract_rust_crates(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for marker in [RUST_CARGO_MARKER_WIN, RUST_CARGO_MARKER_UNIX] {
        let mut search = b;
        while out.len() < 40 {
            let Some(idx) = memmem::find(search, marker) else {
                break;
            };
            let after = &search[idx + marker.len()..];
            search = after;
            let end = after
                .iter()
                .take(140)
                .position(|&c| !(0x20..=0x7E).contains(&c))
                .unwrap_or_else(|| after.len().min(140));
            let seg = String::from_utf8_lossy(&after[..end]).replace('\\', "/");
            let mut parts = seg.split('/');
            let _registry = parts.next();
            if let Some(crate_dir) = parts.next() {
                if !crate_dir.is_empty() && seen.insert(crate_dir.to_string()) {
                    out.push(crate_dir.to_string());
                }
            }
        }
    }
    out
}

pub fn shannon_entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &x in b {
        freq[x as usize] += 1;
    }
    let n = b.len() as f64;
    let mut e = 0.0;
    for c in freq {
        if c > 0 {
            let p = c as f64 / n;
            e -= p * p.log2();
        }
    }
    e
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Minimal header fallback for mangled/UPX binaries whose full PE parse fails.
pub fn detect_packer_sections(path: &Path) -> String {
    let Ok(mut f) = File::open(path) else {
        return String::new();
    };
    let mut hdr = vec![0u8; 8192];
    let n = f.read(&mut hdr).unwrap_or(0);
    detect_packer_sections_bytes(&hdr[..n])
}

pub fn detect_packer_sections_bytes(hdr: &[u8]) -> String {
    if hdr.len() < 0x40 || hdr[0] != b'M' || hdr[1] != b'Z' {
        return String::new();
    }
    let lfanew = read_u32(hdr, 0x3C).unwrap_or(0) as usize;
    if lfanew + 24 > hdr.len() || &hdr[lfanew..lfanew + 2] != b"PE" {
        return String::new();
    }
    let coff = lfanew + 4;
    let num_sec = read_u16(hdr, coff + 2).unwrap_or(0) as usize;
    let opt_sz = read_u16(hdr, coff + 16).unwrap_or(0) as usize;
    let tab = coff + 20 + opt_sz;
    for i in 0..num_sec {
        let off = tab + i * 40;
        if off + 8 > hdr.len() {
            return String::new();
        }
        let raw = &hdr[off..off + 8];
        let trimmed = raw
            .iter()
            .position(|&b| b == 0)
            .map_or(raw, |z| &raw[..z]);
        let name = String::from_utf8_lossy(trimmed);
        for &p in PACKER_NAMES {
            if name.contains(p) {
                return p.to_string();
            }
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// SIMD PE Carving (finding executables hidden inside oversized game data blobs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carved {
    pub offset: i64,
    pub size: i64,
    pub machine: String,
}

impl Carved {
    pub fn describe(&self) -> String {
        let m = if self.machine.is_empty() {
            "unknown"
        } else {
            &self.machine
        };
        format!(
            "an executable is embedded at offset {} ({}, about {:.1} KB)",
            self.offset,
            m,
            self.size as f64 / 1024.0
        )
    }
}

const CARVE_CHUNK: usize = 4 << 20;
const CARVE_OVERLAP: usize = 4096;

/// Scan a large data file for embedded PE images using SIMD `memmem` for `"MZ"`,
/// deduplicating hits across chunk overlap windows.
pub fn carve_pes(path: &Path, max_count: usize) -> std::io::Result<Vec<Carved>> {
    let max_count = if max_count == 0 { 32 } else { max_count };
    let mut f = File::open(path)?;
    let mut out = Vec::new();
    let mut seen_offsets = HashSet::new();
    let mut offset: i64 = 0;
    let mut tail: Vec<u8> = Vec::with_capacity(CARVE_OVERLAP);
    let mut buf = vec![0u8; CARVE_CHUNK];
    let mut chunk: Vec<u8> = Vec::with_capacity(CARVE_CHUNK + CARVE_OVERLAP);
    let finder = memmem::Finder::new(b"MZ");

    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        chunk.clear();
        chunk.extend_from_slice(&tail);
        chunk.extend_from_slice(&buf[..n]);
        let base = offset - tail.len() as i64;

        let mut search_from = 0usize;
        while search_from + 64 <= chunk.len() {
            let Some(rel) = finder.find(&chunk[search_from..]) else {
                break;
            };
            let i = search_from + rel;
            search_from = i + 2;
            if i + 64 > chunk.len() {
                break;
            }
            let abs = base + i as i64;
            if abs <= 0 || !seen_offsets.insert(abs) {
                continue;
            }
            if let Some(mut c) = validate_pe_header(&chunk[i..]) {
                c.offset = abs;
                if let Some(sz) = image_size_at(&chunk[i..]) {
                    c.size = sz;
                }
                out.push(c);
                if out.len() >= max_count {
                    return Ok(out);
                }
            }
        }

        let keep = CARVE_OVERLAP.min(chunk.len());
        tail.clear();
        tail.extend_from_slice(&chunk[chunk.len() - keep..]);
        offset += n as i64;
    }
    Ok(out)
}

fn validate_pe_header(b: &[u8]) -> Option<Carved> {
    if b.len() < 0x40 || b[0] != b'M' || b[1] != b'Z' {
        return None;
    }
    let pe_off = read_u32(b, 0x3C)? as usize;
    if pe_off < 0x40 || pe_off.checked_add(24)? > b.len() {
        return None;
    }
    if &b[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let machine_code = read_u16(b, pe_off + 4)?;
    let machine = match machine_code {
        0x14c => "x86",
        0x8664 => "x64",
        0xaa64 => "arm64",
        _ => return None, // require a real PE CPU architecture to eliminate false positives in game blobs
    };
    Some(Carved {
        offset: 0,
        size: (pe_off + 24) as i64,
        machine: machine.to_string(),
    })
}

fn image_size_at(data: &[u8]) -> Option<i64> {
    if data.len() < 0x40 {
        return None;
    }
    let pe_off = read_u32(data, 0x3C)? as usize;
    if pe_off < 0x40 || pe_off.checked_add(24)? > data.len() {
        return None;
    }
    if &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sec = read_u16(data, pe_off + 6)? as usize;
    let opt_sz = read_u16(data, pe_off + 20)? as usize;
    let sec_tab = pe_off.checked_add(24)?.checked_add(opt_sz)?;
    if num_sec == 0 || num_sec > 96 || sec_tab.checked_add(40)? > data.len() {
        return None;
    }
    let mut end = (pe_off + 24) as i64;
    for i in 0..num_sec {
        let s = sec_tab + i * 40;
        if s + 40 > data.len() {
            break;
        }
        let raw_size = read_u32(data, s + 16).unwrap_or(0) as i64;
        let raw_off = read_u32(data, s + 20).unwrap_or(0) as i64;
        if raw_size > 0 && raw_off.saturating_add(raw_size) > end {
            end = raw_off.saturating_add(raw_size);
        }
    }
    Some(end)
}

pub fn extract_embedded(src: &Path, off: i64, size: i64, dest: &Path) -> Result<(), String> {
    const CAP64: u64 = 64 << 20;
    let limit = if size <= 0 || (size as u64) > CAP64 {
        CAP64
    } else {
        size as u64
    };
    let mut f = File::open(src).map_err(|e| e.to_string())?;
    f.seek(SeekFrom::Start(off.max(0) as u64))
        .map_err(|e| e.to_string())?;
    let mut out = File::create(dest).map_err(|e| e.to_string())?;
    let copied = std::io::copy(&mut f.take(limit), &mut out).map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;
    if copied == 0 {
        return Err(format!("nothing extracted at offset {}", off));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_and_peb_walk_heuristics() {
        let stub: Vec<u8> = vec![
            0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
            0x4C, 0x8B, 0xD1, 0xB8, 0x50, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
        ];
        assert_eq!(count_syscall_stubs_64(&stub), 2);

        let peb64: Vec<u8> = vec![
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00, // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x18, // mov rax, [rax+0x18]
            0x48, 0x8B, 0x70, 0x20, // mov rsi, [rax+0x20]
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        ];
        assert!(has_peb_ldr_walk_64(&peb64));
    }

    #[test]
    fn carve_deduplicates_across_chunk_overlap() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("blob.dat");
        let mut blob = vec![0u8; CARVE_CHUNK - 1024]; // falls inside 4KB overlap!
        let mut mini = vec![0u8; 256];
        mini[0] = b'M';
        mini[1] = b'Z';
        mini[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        mini[0x80..0x84].copy_from_slice(b"PE\0\0");
        mini[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        blob.extend_from_slice(&mini);
        blob.extend_from_slice(&vec![0u8; 8192]);
        std::fs::write(&p, &blob).unwrap();

        let hits = carve_pes(&p, 8).unwrap();
        assert_eq!(hits.len(), 1, "overlap PE must only be reported once");
        assert_eq!(hits[0].offset, (CARVE_CHUNK - 1024) as i64);
        assert_eq!(hits[0].machine, "x64");
    }
}
