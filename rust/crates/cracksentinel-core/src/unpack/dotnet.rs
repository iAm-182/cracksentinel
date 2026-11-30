//! Pure-Rust ECMA-335 CLI metadata (`BSJB`, `#US`, `#Strings`, `#~` ManifestResource)
//! and Costura.Fody embedded compressed assembly unpacker with checked arithmetic.

use crate::pe::{parse_headers, rva_to_offset};
use crate::unpack::decode_utf16le_string;
use flate2::read::DeflateDecoder;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct DotnetReport {
    pub is_dotnet: bool,
    pub user_strings: Vec<String>,
    pub metadata_strings: Vec<String>,
    pub resource_names: Vec<String>,
    pub costura_dlls: Vec<String>,
    pub extracted_files: Vec<String>,
    pub is_game_mod_plugin: bool,
}

fn u16_le(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64_le(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub fn inspect_dotnet(
    path: &Path,
    dest_dir: Option<&Path>,
    max_decomp_bytes: u64,
) -> Result<DotnetReport, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    inspect_dotnet_bytes(&data, dest_dir, max_decomp_bytes)
}

pub fn inspect_dotnet_bytes(
    data: &[u8],
    dest_dir: Option<&Path>,
    max_decomp_bytes: u64,
) -> Result<DotnetReport, String> {
    let hdr = parse_headers(data)?;
    let clr_dir = hdr.data_dirs[14];
    if clr_dir.rva == 0 || clr_dir.size < 72 {
        return Ok(DotnetReport::default());
    }
    let Some(clr_off) = rva_to_offset(&hdr.sections, clr_dir.rva) else {
        return Ok(DotnetReport::default());
    };
    if clr_off + 72 > data.len() {
        return Ok(DotnetReport::default());
    }

    let meta_rva = u32_le(data, clr_off + 8).unwrap_or(0);
    let meta_size = u32_le(data, clr_off + 12).unwrap_or(0) as usize;
    let res_rva = u32_le(data, clr_off + 24).unwrap_or(0);
    let res_size = u32_le(data, clr_off + 28).unwrap_or(0) as usize;
    if meta_rva == 0 || !(32..=(32 << 20)).contains(&meta_size) {
        return Ok(DotnetReport::default());
    }
    let Some(meta_off) = rva_to_offset(&hdr.sections, meta_rva) else {
        return Ok(DotnetReport::default());
    };
    let Some(meta) = data.get(meta_off..meta_off.saturating_add(meta_size)) else {
        return Ok(DotnetReport::default());
    };
    if meta.len() < 20 || &meta[0..4] != b"BSJB" {
        return Ok(DotnetReport::default());
    }

    let ver_len = u32_le(meta, 12).unwrap_or(0) as usize;
    let ver_aligned = (ver_len.saturating_add(3)) & !3;
    let mut pos = 16usize.saturating_add(ver_aligned);
    if pos + 4 > meta.len() {
        return Ok(DotnetReport {
            is_dotnet: true,
            ..Default::default()
        });
    }
    let num_streams = u16_le(meta, pos + 2).unwrap_or(0) as usize;
    pos += 4;

    let mut rep = DotnetReport {
        is_dotnet: true,
        ..Default::default()
    };

    let mut streams: HashMap<String, (usize, usize)> = HashMap::new();
    for _ in 0..num_streams.min(16) {
        if pos + 8 > meta.len() {
            break;
        }
        let s_off = u32_le(meta, pos).unwrap_or(0) as usize;
        let s_size = u32_le(meta, pos + 4).unwrap_or(0) as usize;
        pos += 8;
        let name_start = pos;
        while pos < meta.len() && meta[pos] != 0 && pos - name_start < 32 {
            pos += 1;
        }
        let s_name = String::from_utf8_lossy(&meta[name_start..pos]).into_owned();
        pos = pos.saturating_add(1);
        pos = (pos.saturating_add(3)) & !3;
        if s_off.checked_add(s_size).is_some_and(|e| e <= meta.len()) {
            streams.insert(s_name, (s_off, s_size));
        }
    }

    if let Some(&(off, sz)) = streams.get("#US") {
        if sz > 1 {
            rep.user_strings = parse_dotnet_user_strings(&meta[off..off + sz], 8000);
        }
    }
    if let Some(&(off, sz)) = streams.get("#Strings") {
        if sz > 1 {
            rep.metadata_strings = parse_dotnet_strings_heap(&meta[off..off + sz], 8000);
            for s in &rep.metadata_strings {
                let low = s.to_ascii_lowercase();
                if low.starts_with("costura.")
                    && (low.ends_with(".dll.compressed") || low.ends_with(".exe.compressed"))
                {
                    rep.costura_dlls.push(s.clone());
                }
                if matches!(
                    low.as_str(),
                    "bepinex" | "melonloader" | "harmonylib" | "0harmony" | "unityengine"
                ) {
                    rep.is_game_mod_plugin = true;
                }
            }
        }
    }

    if let Some(dest) = dest_dir {
        if res_rva != 0 && res_size > 16 && !rep.costura_dlls.is_empty() {
            if let Some(res_off) = rva_to_offset(&hdr.sections, res_rva) {
                if res_off.checked_add(res_size).is_some_and(|e| e <= data.len()) {
                    let cap = if max_decomp_bytes == 0 {
                        32 << 20
                    } else {
                        max_decomp_bytes
                    };
                    let tilde = streams.get("#~").or_else(|| streams.get("#-")).copied();
                    let str_heap = streams.get("#Strings").copied();
                    if let (Some((to, ts)), Some((so, ss))) = (tilde, str_heap) {
                        let entries =
                            parse_manifest_resources(&meta[to..to + ts], &meta[so..so + ss]);
                        let mut total_written = 0u64;
                        for (idx, re) in entries.into_iter().enumerate() {
                            if !re.name.to_ascii_lowercase().ends_with(".compressed") {
                                continue;
                            }
                            rep.resource_names.push(re.name.clone());
                            let Some(entry_pos) = res_off.checked_add(re.offset as usize) else {
                                continue;
                            };
                            if entry_pos + 8 > res_off + res_size {
                                continue;
                            }
                            let blob_len = u32_le(data, entry_pos).unwrap_or(0) as usize;
                            if blob_len <= 32
                                || blob_len > (16 << 20)
                                || entry_pos.saturating_add(4 + blob_len) > res_off + res_size
                            {
                                continue;
                            }
                            if total_written >= cap || idx >= 24 {
                                break;
                            }
                            let comp = &data[entry_pos + 4..entry_pos + 4 + blob_len];
                            let mut decomp = Vec::new();
                            let _ = DeflateDecoder::new(comp)
                                .take(16 << 20)
                                .read_to_end(&mut decomp);
                            if decomp.len() >= 64 && decomp[0] == b'M' && decomp[1] == b'Z' {
                                let clean = sanitize_costura_name(&re.name);
                                let out_path = dest.join(clean);
                                if std::fs::create_dir_all(dest).is_ok()
                                    && std::fs::write(&out_path, &decomp).is_ok()
                                {
                                    rep.extracted_files
                                        .push(out_path.to_string_lossy().into_owned());
                                    total_written = total_written.saturating_add(decomp.len() as u64);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(rep)
}

struct ManifestResEntry {
    offset: u32,
    name: String,
}

fn parse_manifest_resources(tilde: &[u8], strings_heap: &[u8]) -> Vec<ManifestResEntry> {
    if tilde.len() < 24 {
        return Vec::new();
    }
    let heap_sizes = tilde[6];
    let str_idx_sz: usize = if (heap_sizes & 0x01) != 0 { 4 } else { 2 };
    let guid_idx_sz: usize = if (heap_sizes & 0x02) != 0 { 4 } else { 2 };
    let blob_idx_sz: usize = if (heap_sizes & 0x04) != 0 { 4 } else { 2 };
    let valid = u64_le(tilde, 8).unwrap_or(0);
    let mut pos = 24usize;
    let mut rows = [0u32; 64];
    for (t, slot) in rows.iter_mut().enumerate() {
        if (valid & (1u64 << t)) != 0 {
            let Some(v) = u32_le(tilde, pos) else {
                return Vec::new();
            };
            *slot = v;
            pos += 4;
        }
    }
    if rows[0x28] == 0 {
        return Vec::new();
    }

    let simple_sz = |table: usize| -> usize {
        if rows[table] > 0xFFFF {
            4
        } else {
            2
        }
    };
    let coded_sz = |tag_bits: u32, tables: &[i32]| -> usize {
        let limit = 1u32 << (16 - tag_bits);
        for &tb in tables {
            if tb >= 0 && rows[tb as usize] >= limit {
                return 4;
            }
        }
        2
    };

    let td_or_ref = coded_sz(2, &[0x02, 0x01, 0x1B]);
    let has_const = coded_sz(2, &[0x04, 0x08, 0x17]);
    let has_custom_attr = coded_sz(
        5,
        &[
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
            0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
        ],
    );
    let custom_attr_type = coded_sz(3, &[-1, -1, 0x06, 0x0A, -1]);
    let has_decl_sec = coded_sz(2, &[0x02, 0x06, 0x20]);
    let mem_ref_parent = coded_sz(3, &[0x02, 0x01, 0x1A, 0x06, 0x1B]);
    let has_semantics = coded_sz(1, &[0x14, 0x17]);
    let method_def_or_ref = coded_sz(1, &[0x06, 0x0A]);
    let member_forwarded = coded_sz(1, &[0x04, 0x06]);
    let implementation = coded_sz(2, &[0x26, 0x23, 0x27]);
    let res_scope = coded_sz(2, &[0x00, 0x1A, 0x23, 0x01]);
    let field_marshal = coded_sz(1, &[0x04, 0x08]);

    for t in 0..0x28usize {
        if rows[t] == 0 {
            continue;
        }
        let rsz = match t {
            0x00 => 2 + str_idx_sz + 3 * guid_idx_sz,
            0x01 => res_scope + 2 * str_idx_sz,
            0x02 => 4 + 2 * str_idx_sz + td_or_ref + simple_sz(0x04) + simple_sz(0x06),
            0x03 => simple_sz(0x04),
            0x04 => 2 + str_idx_sz + blob_idx_sz,
            0x05 => simple_sz(0x06),
            0x06 => 4 + 2 + 2 + str_idx_sz + blob_idx_sz + simple_sz(0x08),
            0x07 => simple_sz(0x08),
            0x08 => 2 + 2 + str_idx_sz,
            0x09 => simple_sz(0x02) + td_or_ref,
            0x0A => mem_ref_parent + str_idx_sz + blob_idx_sz,
            0x0B => 2 + has_const + blob_idx_sz,
            0x0C => has_custom_attr + custom_attr_type + blob_idx_sz,
            0x0D => field_marshal + blob_idx_sz,
            0x0E => 2 + has_decl_sec + blob_idx_sz,
            0x0F => 2 + 4 + simple_sz(0x02),
            0x10 => 4 + simple_sz(0x04),
            0x11 => blob_idx_sz,
            0x12 => simple_sz(0x02) + simple_sz(0x14),
            0x13 => simple_sz(0x14),
            0x14 => 2 + str_idx_sz + td_or_ref,
            0x15 => simple_sz(0x02) + simple_sz(0x17),
            0x16 => simple_sz(0x17),
            0x17 => 2 + str_idx_sz + blob_idx_sz,
            0x18 => 2 + simple_sz(0x06) + has_semantics,
            0x19 => simple_sz(0x02) + 2 * method_def_or_ref,
            0x1A => str_idx_sz,
            0x1B => blob_idx_sz,
            0x1C => 2 + member_forwarded + str_idx_sz + simple_sz(0x1A),
            0x1D => 4 + simple_sz(0x04),
            0x1E | 0x1F => 8,
            0x20 => 4 + 8 + 4 + blob_idx_sz + 2 * str_idx_sz,
            0x21 => 4,
            0x22 => 12,
            0x23 => 8 + 4 + 2 * blob_idx_sz + 2 * str_idx_sz,
            0x24 => 4 + simple_sz(0x23),
            0x25 => 12 + simple_sz(0x23),
            0x26 => 4 + str_idx_sz + blob_idx_sz,
            0x27 => 4 + 4 + 2 * str_idx_sz + implementation,
            _ => return Vec::new(),
        };
        let Some(delta) = (rows[t] as usize).checked_mul(rsz) else {
            return Vec::new();
        };
        let Some(next) = pos.checked_add(delta) else {
            return Vec::new();
        };
        if next > tilde.len() {
            return Vec::new();
        }
        pos = next;
    }

    let mr_row_sz = 4 + 4 + str_idx_sz + implementation;
    let count = (rows[0x28] as usize).min(512);
    let mut out = Vec::new();
    for _ in 0..count {
        if pos + mr_row_sz > tilde.len() {
            break;
        }
        let off = u32_le(tilde, pos).unwrap_or(0);
        let name_idx = if str_idx_sz == 4 {
            u32_le(tilde, pos + 8).unwrap_or(0) as usize
        } else {
            u16_le(tilde, pos + 8).unwrap_or(0) as usize
        };
        pos += mr_row_sz;
        if name_idx < strings_heap.len() {
            let cap = (strings_heap.len() - name_idx).min(260);
            let slice = &strings_heap[name_idx..name_idx + cap];
            let end = memchr::memchr(0, slice).unwrap_or(slice.len());
            let nm = String::from_utf8_lossy(&slice[..end]).into_owned();
            if !nm.is_empty() {
                out.push(ManifestResEntry {
                    offset: off,
                    name: nm,
                });
            }
        }
    }
    out
}

fn parse_dotnet_user_strings(us: &[u8], max_count: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < us.len() && out.len() < max_count {
        let b0 = us[i];
        let (blob_len, hdr) = if (b0 & 0x80) == 0 {
            (b0 as usize, 1usize)
        } else if (b0 & 0xC0) == 0x80 {
            if i + 1 >= us.len() {
                break;
            }
            ((((b0 & 0x3F) as usize) << 8) | (us[i + 1] as usize), 2)
        } else if (b0 & 0xE0) == 0xC0 {
            if i + 3 >= us.len() {
                break;
            }
            (
                (((b0 & 0x1F) as usize) << 24)
                    | ((us[i + 1] as usize) << 16)
                    | ((us[i + 2] as usize) << 8)
                    | (us[i + 3] as usize),
                4,
            )
        } else {
            i += 1;
            continue;
        };
        i += hdr;
        if blob_len <= 1 || i.checked_add(blob_len).map_or(true, |e| e > us.len()) {
            i = i.saturating_add(blob_len.max(1));
            continue;
        }
        let body = &us[i..i + blob_len - 1];
        i += blob_len;
        if (8..=4096).contains(&body.len()) {
            let s = decode_utf16le_string(body);
            if s.len() >= 4 {
                out.push(s);
            }
        }
    }
    out
}

fn parse_dotnet_strings_heap(heap: &[u8], max_count: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 1usize;
    for (i, &c) in heap.iter().enumerate().skip(1) {
        if out.len() >= max_count {
            break;
        }
        if c == 0 {
            let len = i - start;
            if (4..=512).contains(&len) {
                out.push(String::from_utf8_lossy(&heap[start..i]).into_owned());
            }
            start = i + 1;
        }
    }
    out
}

fn sanitize_costura_name(name: &str) -> String {
    let low = name.to_ascii_lowercase();
    let stripped = low.strip_suffix(".compressed").unwrap_or(&low);
    let stripped = stripped.strip_prefix("costura.").unwrap_or(stripped);
    let clean: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "costura_embedded.dll".into()
    } else {
        clean
    }
}
