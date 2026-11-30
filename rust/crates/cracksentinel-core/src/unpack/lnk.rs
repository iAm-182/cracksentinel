//! Pure-Rust binary Windows Shell Link (`.lnk` / `[MS-SHLLINK]`) parser +
//! file-size inflation detector (>1 MB padded shortcut masquerading as an installer).

use crate::unpack::decode_utf16le_string;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const LNK_HEADER_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

#[derive(Debug, Clone, Default)]
pub struct LnkInfo {
    pub valid: bool,
    pub file_size: i64,
    pub zero_padded: bool,
    pub show_command: u32,
    pub is_minimized_hidden: bool,
    pub local_base_path: String,
    pub relative_path: String,
    pub working_dir: String,
    pub arguments: String,
    pub icon_location: String,
    pub name_desc: String,
    pub machine_id: String,
    pub extracted_strings: Vec<String>,
}

fn u16_le(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn parse_lnk(path: &Path) -> LnkInfo {
    let mut info = LnkInfo::default();
    let Ok(mut f) = File::open(path) else {
        return info;
    };
    let Ok(meta) = f.metadata() else {
        return info;
    };
    let sz = meta.len();
    if sz < 76 {
        return info;
    }
    info.file_size = sz as i64;

    let read_len = sz.min(256 * 1024) as usize;
    let mut buf = vec![0u8; read_len];
    let n = f.read(&mut buf).unwrap_or(0);
    if n < 76 {
        return info;
    }
    buf.truncate(n);

    if u32_le(&buf, 0) != Some(0x4C) || buf[4..20] != LNK_HEADER_CLSID {
        return info;
    }
    info.valid = true;
    let link_flags = u32_le(&buf, 20).unwrap_or(0);
    info.show_command = u32_le(&buf, 60).unwrap_or(0);
    if matches!(info.show_command, 0 | 2 | 7) {
        info.is_minimized_hidden = true;
    }

    if sz >= (1 << 20) && f.seek(SeekFrom::Start(sz - 4096)).is_ok() {
        let mut tail = vec![0u8; 4096];
        let tn = f.read(&mut tail).unwrap_or(0);
        if tn >= 512 {
            let b0 = tail[0];
            let same = tail[..tn].iter().filter(|&&b| b == b0).count();
            if same * 10 >= tn * 9 {
                info.zero_padded = true;
            }
        }
    }

    let mut pos = 76usize;
    if (link_flags & 0x01) != 0 {
        let Some(id_sz) = u16_le(&buf, pos) else {
            return info;
        };
        pos += 2;
        if pos + id_sz as usize > buf.len() {
            return info;
        }
        pos += id_sz as usize;
    }

    if (link_flags & 0x02) != 0 {
        let Some(li_sz_u32) = u32_le(&buf, pos) else {
            return info;
        };
        let li_sz = li_sz_u32 as usize;
        if li_sz >= 28 && pos.checked_add(li_sz).is_some_and(|e| e <= buf.len()) {
            let li = &buf[pos..pos + li_sz];
            let li_hdr_sz = u32_le(li, 4).unwrap_or(0) as usize;
            let li_flags = u32_le(li, 8).unwrap_or(0);
            if (li_flags & 0x01) != 0 {
                let lb_off = u32_le(li, 16).unwrap_or(0) as usize;
                if li_hdr_sz >= 0x24 && li.len() >= 32 {
                    let lb_uni = u32_le(li, 28).unwrap_or(0) as usize;
                    if lb_uni > 0 && lb_uni < li.len() {
                        info.local_base_path = read_utf16z(&li[lb_uni..]);
                    }
                }
                if info.local_base_path.is_empty() && lb_off > 0 && lb_off < li.len() {
                    info.local_base_path = read_asciiz(&li[lb_off..]);
                }
            }
        }
        if li_sz > 0 && pos.checked_add(li_sz).is_some_and(|e| e <= buf.len()) {
            pos += li_sz;
        }
    }

    let is_unicode = (link_flags & 0x80) != 0;
    let read_str_data = |p: &mut usize| -> String {
        let Some(cnt) = u16_le(&buf, *p) else {
            return String::new();
        };
        *p += 2;
        let char_count = cnt as usize;
        if char_count == 0 {
            return String::new();
        }
        if is_unicode {
            let blen = char_count * 2;
            if blen > 32768 || *p + blen > buf.len() {
                *p = buf.len();
                return String::new();
            }
            let s = decode_utf16le_string(&buf[*p..*p + blen]);
            *p += blen;
            return s;
        }
        if char_count > 32768 || *p + char_count > buf.len() {
            *p = buf.len();
            return String::new();
        }
        let s = String::from_utf8_lossy(&buf[*p..*p + char_count])
            .trim()
            .to_string();
        *p += char_count;
        s
    };

    if (link_flags & 0x04) != 0 {
        info.name_desc = read_str_data(&mut pos);
    }
    if (link_flags & 0x08) != 0 {
        info.relative_path = read_str_data(&mut pos);
    }
    if (link_flags & 0x10) != 0 {
        info.working_dir = read_str_data(&mut pos);
    }
    if (link_flags & 0x20) != 0 {
        info.arguments = read_str_data(&mut pos);
    }
    if (link_flags & 0x40) != 0 {
        info.icon_location = read_str_data(&mut pos);
    }

    while pos + 8 <= buf.len() {
        let blk_sz = u32_le(&buf, pos).unwrap_or(0) as usize;
        if blk_sz < 4 || pos.checked_add(blk_sz).map_or(true, |e| e > buf.len()) {
            break;
        }
        let sig = u32_le(&buf, pos + 4).unwrap_or(0);
        let blk = &buf[pos..pos + blk_sz];
        match sig {
            0xA000_0001 => {
                if blk.len() >= 268 {
                    let t = read_asciiz(&blk[8..268]);
                    if !t.is_empty() {
                        info.extracted_strings.push(t);
                    }
                }
                if blk.len() >= 788 {
                    let t = read_utf16z(&blk[268..788]);
                    if !t.is_empty() {
                        info.extracted_strings.push(t);
                    }
                }
            }
            0xA000_0003 => {
                if blk.len() >= 32 {
                    info.machine_id = read_asciiz(&blk[16..32]);
                }
            }
            _ => {}
        }
        pos += blk_sz;
    }

    for s in [
        &info.local_base_path,
        &info.relative_path,
        &info.working_dir,
        &info.arguments,
        &info.icon_location,
        &info.name_desc,
    ] {
        if !s.trim().is_empty() {
            info.extracted_strings.push(s.clone());
        }
    }
    if !info.local_base_path.is_empty() && !info.arguments.is_empty() {
        info.extracted_strings
            .push(format!("{} {}", info.local_base_path, info.arguments));
    }
    info
}

fn read_asciiz(b: &[u8]) -> String {
    let end = memchr::memchr(0, b).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

fn read_utf16z(b: &[u8]) -> String {
    let mut units = Vec::new();
    for chunk in b.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units).trim().to_string()
}
