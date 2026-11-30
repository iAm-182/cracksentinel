//! Static script deobfuscation (BatCloak UTF-16 BOM smuggling, Batch caret &
//! `%var:~off,len%` slicing, PowerShell backtick/concat/`[char]`/nested Base64+Deflate+GZip)
//! plus x86/x64 stack-built strings (1-byte AND 4-byte dword moves) and 1-byte XOR C2 crib decoding.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::read::{DeflateDecoder, GzDecoder};
use once_cell::sync::Lazy;
use regex::{Captures, Regex};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct DeobfResult {
    pub lines: Vec<String>,
    pub techniques: Vec<String>,
    pub layers_found: usize,
}

static RE_BATCH_SET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)^\s*(?:@?\s*)?set\s+(?:"([^"=]+)=([^"]*)"|([A-Za-z0-9_#@$]+)=([^\r\n&|]*))"#)
        .unwrap()
});
static RE_BATCH_VAR_SLICE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"%([A-Za-z0-9_#@$]+):~(-?\d+)(?:,(-?\d+))?%").unwrap());
static RE_BATCH_SIMPLE_V: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"%([A-Za-z0-9_#@$]{1,32})%").unwrap());
static RE_PS_CHAR_CAST: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\[char\]\s*(0x[0-9a-f]+|\d+)").unwrap());
static RE_FROM_BASE64: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:frombase64string\s*\(\s*['"]([A-Za-z0-9+/=\s]{24,})['"]\s*\)|-(?:e|enc|encodedcommand)\s+['"]?([A-Za-z0-9+/=]{24,})['"]?)"#).unwrap()
});
static RE_PS_CONCAT: Lazy<Regex> = Lazy::new(|| Regex::new(r#"['"]\s*\+\s*['"]"#).unwrap());

pub fn can_deobfuscate_ext(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{}", s.to_ascii_lowercase()))
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        ".bat" | ".cmd" | ".ps1" | ".psm1" | ".vbs" | ".vbe" | ".js" | ".jse" | ".wsf" | ".hta"
    )
}

pub fn deobfuscate_script(ext: &str, raw: &[u8]) -> DeobfResult {
    let mut res = DeobfResult::default();
    if raw.is_empty() {
        return res;
    }
    let raw = &raw[..raw.len().min(2 << 20)];
    let ext_low = ext.to_ascii_lowercase();
    let mut tech_seen = HashSet::new();
    let mut add_tech = |t: &str| {
        if tech_seen.insert(t.to_string()) {
            res.techniques.push(t.to_string());
        }
    };

    let mut text = normalize_script_encoding(&ext_low, raw, &mut add_tech);
    if text.is_empty() {
        return res;
    }

    let mut seen_lines = HashSet::new();
    let mut push_line = |s: &str| {
        let trimmed = s.trim();
        if trimmed.len() >= 6 && res.lines.len() < 2000 && seen_lines.insert(trimmed.to_string()) {
            res.lines.push(trimmed.to_string());
        }
    };

    if ext_low == ".bat" || ext_low == ".cmd" {
        let (unwrapped, used_sub) = deobfuscate_batch(&text);
        if used_sub {
            add_tech("batch_var_obfuscation");
            res.layers_found += 1;
        }
        for ln in unwrapped.split('\n') {
            push_line(ln);
        }
        text.push('\n');
        text.push_str(&unwrapped);
    }

    let mut cur = text;
    for layer in 0..3 {
        let (norm, changed) = deobfuscate_ps_layer(&cur);
        if changed {
            if layer == 0 {
                add_tech("ps_syntax_obfuscation");
            }
            for ln in norm.split('\n') {
                push_line(ln);
            }
        }
        let decoded = extract_base64_payloads(&norm);
        if decoded.is_empty() {
            break;
        }
        add_tech("base64_compressed_layer");
        res.layers_found += 1;
        let mut next_buf = String::new();
        for dl in &decoded {
            for ln in dl.split('\n') {
                push_line(ln);
            }
            next_buf.push_str(dl);
            next_buf.push('\n');
        }
        cur = next_buf;
    }

    res
}

fn normalize_script_encoding(ext: &str, raw: &[u8], add_tech: &mut dyn FnMut(&str)) -> String {
    if raw.len() >= 6
        && ((raw[0] == 0xFF && raw[1] == 0xFE) || (raw[0] == 0xFE && raw[1] == 0xFF))
    {
        let body = &raw[2..];
        let sample = &body[..body.len().min(256)];
        let null_count = sample.iter().filter(|&&b| b == 0).count();
        if null_count < sample.len() / 6 {
            if matches!(ext, ".bat" | ".cmd" | ".ps1") {
                add_tech("utf16_bom_smuggling");
            }
            let stripped: Vec<u8> = body.iter().copied().filter(|&b| b != 0).collect();
            return String::from_utf8_lossy(&stripped).into_owned();
        }
        let le = raw[0] == 0xFF;
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .filter(|&u| u != 0)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn expand_var_slice(
    line: &str,
    env: &HashMap<String, String>,
    slice_used: &mut usize,
    keep_unknown: bool,
) -> String {
    RE_BATCH_VAR_SLICE
        .replace_all(line, |caps: &Captures| {
            let full = caps.get(0).map_or("", |m| m.as_str());
            let key = caps.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
            let Some(val) = env.get(&key) else {
                return if keep_unknown {
                    full.to_string()
                } else {
                    String::new()
                };
            };
            *slice_used += 1;
            let chars: Vec<char> = val.chars().collect();
            let vlen = chars.len() as isize;
            let mut off: isize = caps
                .get(2)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(0);
            if off < 0 {
                off += vlen;
            }
            if off < 0 || off >= vlen {
                return String::new();
            }
            let off_u = off as usize;
            let Some(len_m) = caps.get(3) else {
                return chars[off_u..].iter().collect();
            };
            let ln: isize = len_m.as_str().parse().unwrap_or(0);
            if ln < 0 {
                let end = vlen + ln;
                if end <= off || end > vlen {
                    return String::new();
                }
                return chars[off_u..end as usize].iter().collect();
            }
            let end = (off_u + ln as usize).min(chars.len());
            chars[off_u..end].iter().collect()
        })
        .into_owned()
}

fn deobfuscate_batch(src: &str) -> (String, bool) {
    let caret_count = src.bytes().filter(|&b| b == b'^').count();
    let cleaned = strip_batch_carets(src);

    let mut env: HashMap<String, String> = HashMap::from([
        ("public".into(), r"C:\Users\Public".into()),
        ("appdata".into(), r"C:\Users\User\AppData\Roaming".into()),
        ("temp".into(), r"C:\Users\User\AppData\Local\Temp".into()),
        ("tmp".into(), r"C:\Users\User\AppData\Local\Temp".into()),
        ("comspec".into(), r"C:\Windows\System32\cmd.exe".into()),
        ("windir".into(), r"C:\Windows".into()),
    ]);

    let mut slice_used = 0usize;
    let mut out_lines = Vec::new();
    for raw_line in cleaned.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let expanded = expand_var_slice(line, &env, &mut slice_used, false);
        let expanded = RE_BATCH_SIMPLE_V
            .replace_all(&expanded, |caps: &Captures| {
                let full = caps.get(0).map_or("", |m| m.as_str());
                let name = caps.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
                if let Some(v) = env.get(&name) {
                    slice_used += 1;
                    v.clone()
                } else {
                    full.to_string()
                }
            })
            .into_owned();

        for stmt in split_batch_statements(&expanded) {
            if let Some(sm) = RE_BATCH_SET.captures(&stmt) {
                let (k, v) = if let Some(k1) = sm.get(1) {
                    (k1.as_str(), sm.get(2).map_or("", |m| m.as_str()))
                } else {
                    (
                        sm.get(3).map_or("", |m| m.as_str()),
                        sm.get(4).map_or("", |m| m.as_str()),
                    )
                };
                let k = k.trim().to_ascii_lowercase();
                if !k.is_empty() && env.len() < 512 && v.len() <= 4096 {
                    env.insert(k, v.to_string());
                }
            }
            out_lines.push(stmt);
        }
    }

    for ln in &mut out_lines {
        let ln2 = expand_var_slice(ln, &env, &mut slice_used, true);
        *ln = RE_BATCH_SIMPLE_V
            .replace_all(&ln2, |caps: &Captures| {
                let full = caps.get(0).map_or("", |m| m.as_str());
                let name = caps.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
                env.get(&name).cloned().unwrap_or_else(|| full.to_string())
            })
            .into_owned();
    }

    (out_lines.join("\n"), slice_used >= 3 || caret_count >= 8)
}

fn strip_batch_carets(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'"' {
            in_quotes = !in_quotes;
            out.push(c);
            i += 1;
            continue;
        }
        if c == b'^' && !in_quotes && i + 1 < bytes.len() {
            if bytes[i + 1] == b'\r' || bytes[i + 1] == b'\n' {
                i += 2;
                if bytes.get(i - 1) == Some(&b'\r') && bytes.get(i) == Some(&b'\n') {
                    i += 1;
                }
                continue;
            }
            out.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_batch_statements(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut in_q = false;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_q = !in_q;
        } else if !in_q && bytes[i] == b'&' {
            let seg = line[start..i].trim();
            if !seg.is_empty() {
                out.push(seg.to_string());
            }
            if bytes.get(i + 1) == Some(&b'&') {
                i += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn deobfuscate_ps_layer(src: &str) -> (String, bool) {
    let mut changed = false;
    let mut cur = src.to_string();

    if cur.bytes().filter(|&b| b == b'`').count() >= 4 {
        let bytes = cur.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'`' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if !matches!(next, b'n' | b'r' | b't' | b'0' | b'`') {
                    changed = true;
                    i += 1;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        cur = String::from_utf8_lossy(&out).into_owned();
    }

    if RE_PS_CONCAT.is_match(&cur) {
        let collapsed = RE_PS_CONCAT.replace_all(&cur, "").into_owned();
        if collapsed != cur {
            cur = collapsed;
            changed = true;
        }
    }

    let char_matches: Vec<_> = RE_PS_CHAR_CAST.captures_iter(&cur).take(512).collect();
    if char_matches.len() >= 4 {
        let mut chars = String::new();
        for m in char_matches {
            if let Some(v) = m.get(1) {
                let s = v.as_str();
                let code = if let Some(hex_s) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
                {
                    u32::from_str_radix(hex_s, 16).unwrap_or(0)
                } else {
                    s.parse::<u32>().unwrap_or(0)
                };
                if (0x20..=0x7E).contains(&code) {
                    chars.push(code as u8 as char);
                }
            }
        }
        if chars.len() >= 6 {
            cur.push('\n');
            cur.push_str(&chars);
            changed = true;
        }
    }

    (cur, changed)
}

fn extract_base64_payloads(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for m in RE_FROM_BASE64.captures_iter(src).take(12) {
        let b64_raw = m
            .get(1)
            .or_else(|| m.get(2))
            .map_or("", |x| x.as_str());
        let cleaned: String = b64_raw
            .chars()
            .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
            .collect();
        let Ok(raw) = STANDARD.decode(cleaned.as_bytes()) else {
            continue;
        };
        if raw.len() < 8 {
            continue;
        }
        // Try GZip
        if raw.len() >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
            let mut dec = Vec::new();
            if GzDecoder::new(&raw[..])
                .take(512 << 10)
                .read_to_end(&mut dec)
                .is_ok()
                && !dec.is_empty()
            {
                out.push(decode_payload_bytes(&dec));
                continue;
            }
        }
        // Try raw Deflate
        let mut dec = Vec::new();
        if DeflateDecoder::new(&raw[..])
            .take(512 << 10)
            .read_to_end(&mut dec)
            .is_ok()
            && dec.len() >= 12
            && is_mostly_printable(&dec)
        {
            out.push(decode_payload_bytes(&dec));
            continue;
        }
        out.push(decode_payload_bytes(&raw));
    }
    out
}

fn decode_payload_bytes(b: &[u8]) -> String {
    let mut null_even = 0usize;
    let mut i = 1usize;
    while i < b.len() && i < 128 {
        if b[i] == 0 {
            null_even += 1;
        }
        i += 2;
    }
    if b.len() >= 8 && null_even >= (b.len() / 4).min(16) {
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .filter(|&u| u != 0)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(b).into_owned()
}

fn is_mostly_printable(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let sample = &b[..b.len().min(256)];
    let p = sample
        .iter()
        .filter(|&&c| (0x20..=0x7E).contains(&c) || matches!(c, b'\r' | b'\n' | b'\t' | 0))
        .count();
    p * 10 >= sample.len() * 8
}

/// Scans executable bytes for x86/x64 stack-built strings (1-byte `C6 45`/`C6 44 24`/`C6 85`
/// AND 4-byte dword `C7 45`/`C7 44 24` moves emitted by modern MSVC/Clang) and single-byte
/// XOR-obfuscated C2/stealer strings via O(N) differential crib matching.
pub fn extract_stack_and_xor_strings(code: &[u8]) -> (Vec<String>, Vec<String>) {
    if code.len() < 16 {
        return (Vec::new(), Vec::new());
    }
    let code = &code[..code.len().min(2 << 20)];
    let mut stack_strs = Vec::new();
    let mut cur = Vec::<u8>::with_capacity(64);

    let flush = |cur: &mut Vec<u8>, out: &mut Vec<String>| {
        if cur.len() >= 7 {
            if let Ok(s) = std::str::from_utf8(cur) {
                out.push(s.to_string());
            }
        }
        cur.clear();
    };

    let mut i = 0usize;
    while i < code.len() && stack_strs.len() < 256 {
        // C6 45 <disp8> <imm8>  (mov byte ptr [rbp+disp8], imm8)
        if i + 4 <= code.len() && code[i] == 0xC6 && code[i + 1] == 0x45 {
            if is_print_ascii(code[i + 3]) {
                cur.push(code[i + 3]);
                i += 4;
                continue;
            } else if code[i + 3] == 0x00 {
                flush(&mut cur, &mut stack_strs);
                i += 4;
                continue;
            }
        }
        // C6 44 24 <disp8> <imm8> (mov byte ptr [rsp+disp8], imm8)
        if i + 5 <= code.len()
            && code[i] == 0xC6
            && code[i + 1] == 0x44
            && code[i + 2] == 0x24
            && is_print_ascii(code[i + 4])
        {
            cur.push(code[i + 4]);
            i += 5;
            continue;
        }
        // C6 85 <disp32> <imm8> (mov byte ptr [rbp+disp32], imm8)
        if i + 7 <= code.len()
            && code[i] == 0xC6
            && code[i + 1] == 0x85
            && is_print_ascii(code[i + 6])
        {
            cur.push(code[i + 6]);
            i += 7;
            continue;
        }
        // C7 45 <disp8> <imm32> (mov dword ptr [rbp+disp8], imm32) — MSVC/Clang optimized stack strings
        if i + 7 <= code.len()
            && code[i] == 0xC7
            && code[i + 1] == 0x45
            && code[i + 3..i + 7].iter().all(|&b| is_print_ascii(b))
        {
            cur.extend_from_slice(&code[i + 3..i + 7]);
            i += 7;
            continue;
        }
        // C7 44 24 <disp8> <imm32> (mov dword ptr [rsp+disp8], imm32)
        if i + 8 <= code.len()
            && code[i] == 0xC7
            && code[i + 1] == 0x44
            && code[i + 2] == 0x24
            && code[i + 4..i + 8].iter().all(|&b| is_print_ascii(b))
        {
            cur.extend_from_slice(&code[i + 4..i + 8]);
            i += 8;
            continue;
        }
        flush(&mut cur, &mut stack_strs);
        i += 1;
    }
    flush(&mut cur, &mut stack_strs);

    let cribs: &[&[u8]] = &[
        b"https://discord.com/api/webhooks/",
        b"https://discordapp.com/api/webhooks/",
        b"https://api.telegram.org/bot",
        b"app_bound_encrypted_key",
    ];
    let mut xor_strs = Vec::new();
    for &crib in cribs {
        if code.len() < crib.len() {
            continue;
        }
        let limit = code.len() - crib.len();
        let mut idx = 0usize;
        while idx <= limit && xor_strs.len() < 32 {
            let key = code[idx] ^ crib[0];
            if key != 0 {
                let mut ok = true;
                for j in 1..crib.len() {
                    if (code[idx + j] ^ key) != crib[j] {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    let mut dec = Vec::with_capacity(64);
                    for &b in &code[idx..(idx + 160).min(code.len())] {
                        let ch = b ^ key;
                        if is_print_ascii(ch) {
                            dec.push(ch);
                        } else {
                            break;
                        }
                    }
                    if dec.len() >= crib.len() {
                        if let Ok(s) = String::from_utf8(dec.clone()) {
                            xor_strs.push(s);
                        }
                        idx += dec.len();
                        continue;
                    }
                }
            }
            idx += 1;
        }
    }

    (stack_strs, xor_strs)
}

fn is_print_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_batcloak_and_batch_slicing() {
        let mut payload = vec![0xFFu8, 0xFE];
        payload.extend_from_slice(
            b"\r\n@echo off\r\nset a=powershell\r\n%a:~0,5%%a:~5,5% -enc ZQBjAGgAbwAgAGgAaQA=\r\n",
        );
        let res = deobfuscate_script(".bat", &payload);
        assert!(res.techniques.contains(&"utf16_bom_smuggling".to_string()));
        assert!(res.lines.iter().any(|l| l.contains("powershell")));
    }

    #[test]
    fn recovers_dword_stack_and_xor_c2() {
        let mut code = Vec::new();
        // mov dword ptr [rbp-8], "http"; mov dword ptr [rbp-4], "s://"
        code.extend_from_slice(&[0xC7, 0x45, 0xF8, b'h', b't', b't', b'p']);
        code.extend_from_slice(&[0xC7, 0x45, 0xFC, b's', b':', b'/', b'/']);
        code.push(0x90);
        // 1-byte XOR with 0x33 (including NUL terminator XORed with 0x33)
        for &b in b"https://discord.com/api/webhooks/12345/abc\0" {
            code.push(b ^ 0x33);
        }

        let (stack, xors) = extract_stack_and_xor_strings(&code);
        assert!(stack.iter().any(|s| s == "https://"));
        assert!(xors
            .iter()
            .any(|s| s == "https://discord.com/api/webhooks/12345/abc"));
    }
}
