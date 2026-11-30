//! Pure-Rust PE Authenticode image hash & PKCS#7 X.509 certificate verifier.
//!
//! Improvement over Go:
//! - Streams SHA-1 and SHA-256 directly from disk in 64 KB chunks when verifying
//!   large PE files (never allocates a full 100 MB `Vec<u8>` copy in RAM).
//! - Also provides `verify_bytes` for zero-I/O verification when the scanner
//!   already holds the PE bytes in memory.

use chrono::{Datelike, NaiveDate, Utc};
use memchr::memmem;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Status {
    #[default]
    None,
    Intact,
    Mismatch,
    Unreadable,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::None => "none",
            Status::Intact => "intact",
            Status::Mismatch => "mismatch",
            Status::Unreadable => "unreadable",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct VerifyResult {
    pub status: Status,
    pub signer: String,
    pub issuer: String,
    pub not_after: String,
    pub expired: bool,
    pub self_signed: bool,
    pub chain: usize,
}

impl VerifyResult {
    pub fn signed(&self) -> bool {
        matches!(self.status, Status::Intact | Status::Mismatch)
    }

    pub fn trusted(&self) -> bool {
        self.status == Status::Intact
    }
}

struct PeOffsets {
    sum_offset: u64,
    cert_dir_entry: u64,
    cert_off: u64,
    cert_len: u64,
}

fn parse_pe_offsets_header(hdr: &[u8], file_len: u64) -> Result<PeOffsets, String> {
    if hdr.len() < 0x40 || hdr[0] != b'M' || hdr[1] != b'Z' {
        return Err("not a PE file".into());
    }
    let pe_off = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as usize;
    if pe_off < 0x40 || pe_off + 26 > hdr.len() || &hdr[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err("bad PE header".into());
    }
    let opt = pe_off + 24;
    let magic = u16::from_le_bytes([hdr[opt], hdr[opt + 1]]);
    let dd_start = match magic {
        0x10b => opt + 96,
        0x20b => opt + 112,
        other => return Err(format!("unknown optional header magic 0x{:x}", other)),
    };
    let cert_dir_entry = dd_start + 4 * 8;
    let sum_offset = opt + 64;
    let (cert_off, cert_len) = if cert_dir_entry + 8 <= hdr.len() {
        let off = u32::from_le_bytes([
            hdr[cert_dir_entry],
            hdr[cert_dir_entry + 1],
            hdr[cert_dir_entry + 2],
            hdr[cert_dir_entry + 3],
        ]) as u64;
        let len = u32::from_le_bytes([
            hdr[cert_dir_entry + 4],
            hdr[cert_dir_entry + 5],
            hdr[cert_dir_entry + 6],
            hdr[cert_dir_entry + 7],
        ]) as u64;
        if off > 0 && len > 0 && off.saturating_add(len) <= file_len {
            (off, len)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };
    Ok(PeOffsets {
        sum_offset: sum_offset as u64,
        cert_dir_entry: cert_dir_entry as u64,
        cert_off,
        cert_len,
    })
}

/// Verify Authenticode signature by streaming from disk (zero full-file RAM load).
pub fn verify(path: &Path) -> Result<VerifyResult, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let file_len = f.metadata().map_err(|e| e.to_string())?.len();
    if file_len < 0x80 {
        return Ok(VerifyResult::default());
    }
    let hdr_len = file_len.min(64 * 1024) as usize;
    let mut hdr = vec![0u8; hdr_len];
    f.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let off = match parse_pe_offsets_header(&hdr, file_len) {
        Ok(o) => o,
        Err(_) => return Ok(VerifyResult::default()),
    };
    if off.cert_off == 0 || off.cert_len == 0 {
        return Ok(VerifyResult::default());
    }
    if off.cert_len <= 8 || off.cert_len > 16 << 20 {
        return Ok(VerifyResult {
            status: Status::Unreadable,
            ..Default::default()
        });
    }

    let mut cert_blob = vec![0u8; off.cert_len as usize];
    f.seek(SeekFrom::Start(off.cert_off))
        .map_err(|e| e.to_string())?;
    f.read_exact(&mut cert_blob).map_err(|e| e.to_string())?;

    let (sha1_sum, sha256_sum) = stream_image_hashes(&mut f, &off, file_len)?;
    Ok(finalize_verification(&cert_blob, &sha1_sum, &sha256_sum))
}

/// Verify Authenticode signature from an in-memory complete PE image.
pub fn verify_bytes(data: &[u8]) -> VerifyResult {
    let file_len = data.len() as u64;
    let Ok(off) = parse_pe_offsets_header(data, file_len) else {
        return VerifyResult::default();
    };
    if off.cert_off == 0 || off.cert_len == 0 {
        return VerifyResult::default();
    }
    let start = off.cert_off as usize;
    let end = start.saturating_add(off.cert_len as usize);
    if off.cert_len <= 8 || end > data.len() {
        return VerifyResult {
            status: Status::Unreadable,
            ..Default::default()
        };
    }
    let cert_blob = &data[start..end];
    let (sha1_sum, sha256_sum) = slice_image_hashes(data, &off);
    finalize_verification(cert_blob, &sha1_sum, &sha256_sum)
}

pub fn hash_sha1(data: &[u8]) -> Result<Vec<u8>, String> {
    let off = parse_pe_offsets_header(data, data.len() as u64)?;
    let (s1, _) = slice_image_hashes(data, &off);
    Ok(s1)
}

pub fn hash_sha256(data: &[u8]) -> Result<Vec<u8>, String> {
    let off = parse_pe_offsets_header(data, data.len() as u64)?;
    let (_, s256) = slice_image_hashes(data, &off);
    Ok(s256)
}

fn regions_for(off: &PeOffsets, file_len: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::with_capacity(4);
    let mut add = |s: u64, e: u64| {
        if e > s && e <= file_len {
            out.push((s, e));
        }
    };
    add(0, off.sum_offset);
    add(off.sum_offset + 4, off.cert_dir_entry);
    if off.cert_off > 0 && off.cert_len > 0 {
        add(off.cert_dir_entry + 8, off.cert_off);
        add(off.cert_off.saturating_add(off.cert_len), file_len);
    } else {
        add(off.cert_dir_entry + 8, file_len);
    }
    out
}

fn slice_image_hashes(data: &[u8], off: &PeOffsets) -> (Vec<u8>, Vec<u8>) {
    let mut h1 = Sha1::new();
    let mut h256 = Sha256::new();
    for (s, e) in regions_for(off, data.len() as u64) {
        let sl = &data[s as usize..e as usize];
        h1.update(sl);
        h256.update(sl);
    }
    (h1.finalize().to_vec(), h256.finalize().to_vec())
}

fn stream_image_hashes(
    f: &mut File,
    off: &PeOffsets,
    file_len: u64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut h1 = Sha1::new();
    let mut h256 = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];

    for (s, e) in regions_for(off, file_len) {
        f.seek(SeekFrom::Start(s)).map_err(|err| err.to_string())?;
        let mut rem = (e - s) as usize;
        while rem > 0 {
            let chunk = rem.min(buf.len());
            let n = f.read(&mut buf[..chunk]).map_err(|err| err.to_string())?;
            if n == 0 {
                break;
            }
            h1.update(&buf[..n]);
            h256.update(&buf[..n]);
            rem -= n;
        }
    }
    Ok((h1.finalize().to_vec(), h256.finalize().to_vec()))
}

fn finalize_verification(cert_blob: &[u8], sha1_sum: &[u8], sha256_sum: &[u8]) -> VerifyResult {
    let mut res = VerifyResult {
        status: Status::Unreadable,
        ..Default::default()
    };
    if cert_blob.len() <= 8 {
        return res;
    }
    let pkcs7 = &cert_blob[8..];
    let chain = parse_pkcs7_certs(pkcs7);
    res.chain = chain.len();
    if let Some(leaf) = pick_leaf_cert(&chain) {
        res.signer = leaf.subject_cn.clone();
        res.issuer = leaf.issuer_cn.clone();
        res.not_after = leaf.not_after.clone();
        res.self_signed = leaf.subject_raw == leaf.issuer_raw && !leaf.subject_raw.is_empty();
        if let Ok(dt) = NaiveDate::parse_from_str(&leaf.not_after, "%Y-%m-%d") {
            let today = Utc::now().date_naive();
            res.expired = dt < today;
        }
    }

    if memmem::find(pkcs7, sha1_sum).is_some() || memmem::find(pkcs7, sha256_sum).is_some() {
        res.status = Status::Intact;
    } else {
        res.status = Status::Mismatch;
    }
    res
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust DER / ASN.1 PKCS#7 SignedData + X.509 Chain Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ParsedCert {
    subject_cn: String,
    issuer_cn: String,
    subject_raw: Vec<u8>,
    issuer_raw: Vec<u8>,
    not_after: String,
}

#[derive(Debug, Clone, Copy)]
struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &len_b = input.get(1)?;
    let (len, hdr_len) = if (len_b & 0x80) == 0 {
        (len_b as usize, 2usize)
    } else {
        let num_bytes = (len_b & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            // Indefinite-length BER encoding (0x80) occasionally appears in old PKCS#7 blobs:
            // scan for EOC `00 00` at depth 0 as fallback.
            if num_bytes == 0 {
                let value_start = 2;
                let end = find_eoc(&input[value_start..])?;
                let value = &input[value_start..value_start + end];
                let rest = input.get(value_start + end + 2..).unwrap_or(&[]);
                return Some(DerTlv { tag, value, rest });
            }
            return None;
        }
        let mut l = 0usize;
        for i in 0..num_bytes {
            l = (l << 8) | (*input.get(2 + i)? as usize);
        }
        (l, 2 + num_bytes)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(DerTlv {
        tag,
        value: &input[hdr_len..end],
        rest: &input[end..],
    })
}

fn find_eoc(b: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let mut depth = 0usize;
    while i + 1 < b.len() {
        if b[i] == 0x00 && b[i + 1] == 0x00 {
            if depth == 0 {
                return Some(i);
            }
            depth -= 1;
            i += 2;
            continue;
        }
        let len_b = b[i + 1];
        if len_b == 0x80 {
            depth += 1;
            i += 2;
        } else if (len_b & 0x80) == 0 {
            i = i.checked_add(2 + len_b as usize)?;
        } else {
            let n = (len_b & 0x7F) as usize;
            if n > 4 || i + 2 + n > b.len() {
                return None;
            }
            let mut l = 0usize;
            for k in 0..n {
                l = (l << 8) | (b[i + 2 + k] as usize);
            }
            i = i.checked_add(2 + n + l)?;
        }
    }
    None
}

fn parse_pkcs7_certs(pkcs7: &[u8]) -> Vec<ParsedCert> {
    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let Some(ci) = read_tlv(pkcs7) else {
        return Vec::new();
    };
    if ci.tag != 0x30 {
        return Vec::new();
    }
    let Some(oid) = read_tlv(ci.value) else {
        return Vec::new();
    };
    let Some(content_ctx) = read_tlv(oid.rest) else {
        return Vec::new();
    };
    if content_ctx.tag != 0xA0 {
        return Vec::new();
    }
    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, [0] certificates OPTIONAL, ... }
    let Some(sd) = read_tlv(content_ctx.value) else {
        return Vec::new();
    };
    if sd.tag != 0x30 {
        return Vec::new();
    }
    let Some(ver) = read_tlv(sd.value) else {
        return Vec::new();
    };
    let Some(digests) = read_tlv(ver.rest) else {
        return Vec::new();
    };
    let Some(encap) = read_tlv(digests.rest) else {
        return Vec::new();
    };

    let mut cur = encap.rest;
    while !cur.is_empty() {
        let Some(field) = read_tlv(cur) else {
            break;
        };
        cur = field.rest;
        if field.tag == 0xA0 {
            let mut certs = Vec::new();
            let mut ccur = field.value;
            while !ccur.is_empty() && certs.len() < 32 {
                let Some(cert_tlv) = read_tlv(ccur) else {
                    break;
                };
                ccur = cert_tlv.rest;
                if cert_tlv.tag == 0x30 {
                    if let Some(parsed) = parse_x509_cert(cert_tlv.value) {
                        certs.push(parsed);
                    }
                }
            }
            return certs;
        }
    }
    Vec::new()
}

fn parse_x509_cert(cert_seq_value: &[u8]) -> Option<ParsedCert> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let tbs = read_tlv(cert_seq_value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let cur = tbs.value;
    // Optional [0] EXPLICIT version
    let first = read_tlv(cur)?;
    let serial = if first.tag == 0xA0 {
        read_tlv(first.rest)?
    } else {
        first
    };
    let sig_alg = read_tlv(serial.rest)?;
    let issuer = read_tlv(sig_alg.rest)?;
    let validity = read_tlv(issuer.rest)?;
    let subject = read_tlv(validity.rest)?;

    let issuer_cn = extract_rdn_cn(issuer.value);
    let subject_cn = extract_rdn_cn(subject.value);
    let not_after = parse_validity_not_after(validity.value).unwrap_or_default();

    Some(ParsedCert {
        subject_cn,
        issuer_cn,
        subject_raw: subject.value.to_vec(),
        issuer_raw: issuer.value.to_vec(),
        not_after,
    })
}

fn extract_rdn_cn(name_seq: &[u8]) -> String {
    // OID 2.5.4.3 (CN) = [0x55, 0x04, 0x03], OID 2.5.4.10 (O) = [0x55, 0x04, 0x0A]
    let mut cn = String::new();
    let mut org = String::new();
    let mut cur = name_seq;
    while !cur.is_empty() {
        let Some(rdn_set) = read_tlv(cur) else {
            break;
        };
        cur = rdn_set.rest;
        let mut set_cur = rdn_set.value;
        while !set_cur.is_empty() {
            let Some(atv) = read_tlv(set_cur) else {
                break;
            };
            set_cur = atv.rest;
            if atv.tag != 0x30 {
                continue;
            }
            let Some(oid) = read_tlv(atv.value) else {
                continue;
            };
            let Some(val) = read_tlv(oid.rest) else {
                continue;
            };
            if oid.tag == 0x06 {
                let text = decode_asn1_string(val.tag, val.value);
                if oid.value == [0x55, 0x04, 0x03] && !text.is_empty() {
                    cn = text;
                } else if oid.value == [0x55, 0x04, 0x0A] && org.is_empty() && !text.is_empty() {
                    org = text;
                }
            }
        }
    }
    if !cn.is_empty() {
        cn
    } else {
        org
    }
}

fn decode_asn1_string(tag: u8, b: &[u8]) -> String {
    if tag == 0x1E {
        // BMPString (UTF-16BE)
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units).trim().to_string();
    }
    String::from_utf8_lossy(b).trim().to_string()
}

fn parse_validity_not_after(val_seq: &[u8]) -> Option<String> {
    let not_before = read_tlv(val_seq)?;
    let not_after = read_tlv(not_before.rest)?;
    let s = std::str::from_utf8(not_after.value).ok()?;
    match not_after.tag {
        0x17 if s.len() >= 6 => {
            // UTCTime: YYMMDD...
            let yy: i32 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let mm: u32 = s[2..4].parse().ok()?;
            let dd: u32 = s[4..6].parse().ok()?;
            let d = NaiveDate::from_ymd_opt(year, mm, dd)?;
            Some(format!("{:04}-{:02}-{:02}", d.year(), d.month(), d.day()))
        }
        0x18 if s.len() >= 8 => {
            // GeneralizedTime: YYYYMMDD...
            let year: i32 = s[0..4].parse().ok()?;
            let mm: u32 = s[4..6].parse().ok()?;
            let dd: u32 = s[6..8].parse().ok()?;
            let d = NaiveDate::from_ymd_opt(year, mm, dd)?;
            Some(format!("{:04}-{:02}-{:02}", d.year(), d.month(), d.day()))
        }
        _ => None,
    }
}

fn pick_leaf_cert(certs: &[ParsedCert]) -> Option<&ParsedCert> {
    if certs.is_empty() {
        return None;
    }
    for (i, c) in certs.iter().enumerate() {
        let is_issuer = certs
            .iter()
            .enumerate()
            .any(|(j, other)| i != j && other.issuer_raw == c.subject_raw);
        if !is_issuer {
            return Some(c);
        }
    }
    certs.first()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_pe_returns_status_none() {
        let mut pe = vec![0u8; 0x200];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x98..0x9A].copy_from_slice(&0x20bu16.to_le_bytes());
        let r = verify_bytes(&pe);
        assert_eq!(r.status, Status::None);
        assert!(!r.signed());
    }

    #[test]
    fn verify_real_signed_windows_binary_if_present() {
        let p = Path::new(r"C:\Windows\System32\notepad.exe");
        if p.exists() {
            let r = verify(p).unwrap();
            // notepad.exe on Windows may use catalog signing (Status::None) or embedded sig (Status::Intact)
            assert_ne!(r.status, Status::Mismatch);
        }
    }
}
