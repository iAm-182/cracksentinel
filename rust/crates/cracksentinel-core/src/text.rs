//! Streaming printable ASCII & UTF-16LE string extraction.
//!
//! Improvements over the Go implementation:
//! 1. Carries in-progress runs across chunk boundaries so IOCs straddling
//!    256 KB read boundaries are never silently split in half.
//! 2. Extracts printable UTF-16LE runs at BOTH even and odd alignments without
//!    producing giant binary-garbage Unicode strings or duplicating the entire
//!    input buffer into a `Vec<u16>`.

use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_RUN_LEN: usize = 4096;

/// Extract printable ASCII strings from a byte slice.
pub fn extract_ascii_bytes(data: &[u8], min_len: usize) -> Vec<String> {
    let min_len = min_len.max(1);
    let mut out = Vec::new();
    let mut start: Option<usize> = None;

    for (i, &c) in data.iter().enumerate() {
        if (0x20..0x7F).contains(&c) {
            if let Some(s) = start {
                if i - s >= MAX_RUN_LEN {
                    // Flush bounded segment instead of discarding the run completely.
                    if let Ok(text) = std::str::from_utf8(&data[s..i]) {
                        out.push(text.to_string());
                    }
                    start = Some(i);
                }
            } else {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_len {
                if let Ok(text) = std::str::from_utf8(&data[s..i]) {
                    out.push(text.to_string());
                }
            }
        }
    }
    if let Some(s) = start {
        if data.len() - s >= min_len {
            if let Ok(text) = std::str::from_utf8(&data[s..]) {
                out.push(text.to_string());
            }
        }
    }
    out
}

/// Extract printable UTF-16LE strings from a byte slice (checks both even and odd
/// byte alignments so unaligned wide strings in PE `.rdata` / shellcode are caught).
pub fn extract_utf16_bytes(data: &[u8], min_len: usize) -> Vec<String> {
    let min_len = min_len.max(1);
    if data.len() < min_len * 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut run = Vec::<u8>::with_capacity(128);

    for parity in 0..2 {
        let mut i = parity;
        run.clear();
        while i + 1 < data.len() {
            let lo = data[i];
            let hi = data[i + 1];
            i += 2;
            if hi == 0 && (0x20..0x7F).contains(&lo) {
                run.push(lo);
                if run.len() >= MAX_RUN_LEN {
                    if let Ok(s) = std::str::from_utf8(&run) {
                        out.push(s.to_string());
                    }
                    run.clear();
                }
            } else {
                if run.len() >= min_len {
                    if let Ok(s) = std::str::from_utf8(&run) {
                        out.push(s.to_string());
                    }
                }
                run.clear();
            }
        }
        if run.len() >= min_len {
            if let Ok(s) = std::str::from_utf8(&run) {
                out.push(s.to_string());
            }
        }
    }
    out
}

/// Stream printable ASCII strings from disk up to `max_bytes`, preserving runs
/// across 256 KB read chunk boundaries.
pub fn extract_ascii_file(path: &Path, max_bytes: usize, min_len: usize) -> Vec<String> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let min_len = min_len.max(1);
    let mut buf = vec![0u8; 256 * 1024];
    let mut run = Vec::<u8>::with_capacity(256);
    let mut out = Vec::new();
    let mut remaining = max_bytes;

    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = match f.read(&mut buf[..to_read]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        remaining -= n;
        for &c in &buf[..n] {
            if (0x20..0x7F).contains(&c) {
                run.push(c);
                if run.len() >= MAX_RUN_LEN {
                    if let Ok(s) = std::str::from_utf8(&run) {
                        out.push(s.to_string());
                    }
                    run.clear();
                }
            } else {
                if run.len() >= min_len {
                    if let Ok(s) = std::str::from_utf8(&run) {
                        out.push(s.to_string());
                    }
                }
                run.clear();
            }
        }
    }
    if run.len() >= min_len {
        if let Ok(s) = std::str::from_utf8(&run) {
            out.push(s.to_string());
        }
    }
    out
}

/// Stream printable UTF-16LE strings from disk up to `max_bytes`.
pub fn extract_utf16_file(path: &Path, max_bytes: usize, min_len: usize) -> Vec<String> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let cap = max_bytes.min(16 * 1024 * 1024);
    let mut data = Vec::with_capacity(cap.min(1024 * 1024));
    let _ = f.take(cap as u64).read_to_end(&mut data);
    extract_utf16_bytes(&data, min_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_extract_and_utf16_both_alignments() {
        let mut blob = vec![0u8, 0xFF];
        blob.extend_from_slice(b"https://discord.com/api/webhooks/123456789/abcdef");
        blob.push(0);
        // Odd-aligned UTF-16LE string
        if blob.len() % 2 == 0 {
            blob.push(0xAA);
        }
        for b in b"GetAsyncKeyState" {
            blob.push(*b);
            blob.push(0);
        }
        blob.extend_from_slice(&[0, 0]);

        let asc = extract_ascii_bytes(&blob, 6);
        assert!(asc.iter().any(|s| s.contains("discord.com/api/webhooks")));

        let w = extract_utf16_bytes(&blob, 6);
        assert!(w.iter().any(|s| s == "GetAsyncKeyState"));
    }

    #[test]
    fn streaming_ascii_preserves_chunk_boundary_string() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("boundary.bin");
        let mut data = vec![0u8; 256 * 1024 - 10];
        data.extend_from_slice(b"https://discord.com/api/webhooks/999999/secret");
        data.extend_from_slice(&[0u8; 64]);
        std::fs::write(&p, &data).unwrap();

        let strs = extract_ascii_file(&p, 1024 * 1024, 6);
        assert!(
            strs.iter()
                .any(|s| s == "https://discord.com/api/webhooks/999999/secret"),
            "chunk boundary string must not be split"
        );
    }
}
