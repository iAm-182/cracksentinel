//! Windows NTFS Mark-of-the-Web (`:Zone.Identifier`) reader, download URL risk
//! analyzer, and hardened SSRF-safe HTTP HEAD probe.
//!
//! Improvements over Go:
//! - Hardened SSRF filter blocks IPv4-mapped IPv6 (`::ffff:127.0.0.1`,
//!   `::ffff:169.254.169.254`, `::ffff:100.64.0.1`), IPv6 ULA (`fc00::/7`),
//!   link-local (`fe80::/10`), and CGNAT/Tailscale (`100.64.0.0/10`).
//! - Uses a custom `ureq::Resolver` so every DNS lookup is verified against the
//!   SSRF policy and pinned at connect time (eliminating DNS rebinding).

use crate::model::{DownloadSource, Finding};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

fn zone_name(id: i32) -> &'static str {
    match id {
        0 => "Local Machine",
        1 => "Local Intranet",
        2 => "Trusted Sites",
        3 => "Internet",
        4 => "Restricted Sites",
        _ => "",
    }
}

/// Inspect `<path>:Zone.Identifier` NTFS Alternate Data Stream on Windows.
pub fn read_motw(path: &Path) -> Option<DownloadSource> {
    let ads = format!("{}:Zone.Identifier", path.to_string_lossy());
    let data = std::fs::read_to_string(&ads).ok()?;
    if data.is_empty() {
        return None;
    }
    parse_zone_identifier(&data)
}

pub fn parse_zone_identifier(content: &str) -> Option<DownloadSource> {
    let mut src = DownloadSource {
        zone_id: -1,
        ..Default::default()
    };
    for raw in content.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('[') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "zoneid" => {
                if let Ok(id) = v.parse::<i32>() {
                    src.zone_id = id;
                    src.zone_name = zone_name(id).to_string();
                }
            }
            "hosturl" => {
                src.host_url = v.to_string();
                src.host_domain = extract_domain(v);
            }
            "referrerurl" => {
                src.referrer_url = v.to_string();
            }
            _ => {}
        }
    }
    if src.zone_id < 0 && src.host_url.is_empty() && src.referrer_url.is_empty() {
        return None;
    }
    if src.host_domain.is_empty() && !src.referrer_url.is_empty() {
        src.host_domain = extract_domain(&src.referrer_url);
    }
    Some(src)
}

pub fn extract_domain(raw: &str) -> String {
    let Ok(u) = Url::parse(raw) else {
        return String::new();
    };
    let Some(host) = u.host_str() else {
        return String::new();
    };
    let low = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    low.strip_prefix("www.").unwrap_or(&low).to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UrlAssessment {
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub referrer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub filename: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub final_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub content_length: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    pub score: i32,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

static RE_NUMERIC_SLD: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[0-9]{7,}$").unwrap());
static RE_GIBBERISH: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[a-z0-9]{8,}$").unwrap());
static RE_REPACK_WORDS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(repack|fitgirl|dodi|elamigos|deluxe|edition|multi[0-9]+|goty|crack|full[\s._-]?game)").unwrap()
});

const RISKY_TLDS: &[&str] = &[
    "store", "top", "xyz", "click", "shop", "buzz", "cfd", "sbs", "cyou", "icu", "tk", "ml", "ga",
    "cf", "gq", "vip", "club", "loan", "work", "cam",
];

const TRUSTED_DOMAINS: &[&str] = &[
    "steampowered.com",
    "steamstatic.com",
    "epicgames.com",
    "gog.com",
    "itch.io",
    "microsoft.com",
    "windows.com",
    "github.com",
    "objects.githubusercontent.com",
    "gitlab.com",
    "nexusmods.com",
    "moddb.com",
    "archive.org",
];

fn abused_drop_host(domain: &str) -> Option<&'static str> {
    match domain {
        "cdn.discordapp.com" => Some("Discord CDN (commonly abused to host stealer payloads)"),
        "media.discordapp.net" => Some("Discord media CDN (commonly abused to host payloads)"),
        "api.telegram.org" => Some("Telegram Bot API file host"),
        "pastebin.com" => Some("Pastebin raw payload host"),
        "paste.ee" => Some("Paste.ee raw payload host"),
        "raw.githubusercontent.com" => {
            Some("GitHub raw file (unverified direct binary/script download)")
        }
        _ => None,
    }
}

fn is_high_risk_web_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".hta"
            | ".vbs"
            | ".vbe"
            | ".js"
            | ".jse"
            | ".wsf"
            | ".bat"
            | ".cmd"
            | ".ps1"
            | ".lnk"
            | ".pif"
            | ".scr"
            | ".cpl"
            | ".msi"
    )
}

fn is_doc_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".pdf"
            | ".doc"
            | ".docx"
            | ".xls"
            | ".xlsx"
            | ".jpg"
            | ".jpeg"
            | ".png"
            | ".gif"
            | ".txt"
            | ".mp4"
            | ".mp3"
            | ".zip"
            | ".rar"
            | ".iso"
    )
}

fn is_exec_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".exe"
            | ".scr"
            | ".com"
            | ".pif"
            | ".bat"
            | ".cmd"
            | ".ps1"
            | ".vbs"
            | ".js"
            | ".hta"
            | ".msi"
            | ".lnk"
    )
}

fn ext_of(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| format!(".{}", s.to_ascii_lowercase()))
        .unwrap_or_default()
}

pub fn analyze_url(raw_url: &str, referrer: &str, filename: &str, size_bytes: i64) -> UrlAssessment {
    let mut out = UrlAssessment {
        url: raw_url.to_string(),
        referrer: referrer.to_string(),
        filename: filename.to_string(),
        content_length: size_bytes,
        verdict: "CLEAN".to_string(),
        ..Default::default()
    };

    let parsed = Url::parse(raw_url).ok();
    if let Some(ref u) = parsed {
        if let Some(host) = u.host_str() {
            let clean = host
                .trim_matches(|c| c == '[' || c == ']')
                .to_ascii_lowercase();
            out.domain = clean.strip_prefix("www.").unwrap_or(&clean).to_string();
        }
        if out.filename.is_empty() && !u.path().is_empty() {
            if let Some(seg) = u.path().rsplit('/').next() {
                if !seg.is_empty() && seg != "." {
                    out.filename = seg.to_string();
                }
            }
        }
    }
    let ref_domain = extract_domain(referrer);

    let is_https = parsed
        .as_ref()
        .is_some_and(|u| u.scheme().eq_ignore_ascii_case("https"));
    if is_https && is_trusted_domain(&out.domain) {
        out.findings.push(Finding {
            rule: "url_trusted_host".into(),
            category: "info".into(),
            severity: 0,
            detail: format!("downloaded from known legitimate host: {}", out.domain),
        });
    } else {
        check_host_risk(&mut out.findings, &out.domain, "download host");
    }

    if !ref_domain.is_empty() && ref_domain != out.domain && !is_trusted_domain(&ref_domain) {
        check_host_risk(&mut out.findings, &ref_domain, "referrer");
    }

    if let Some(desc) = abused_drop_host(&out.domain) {
        let ext = ext_of(&out.filename);
        if is_exec_ext(&ext) || matches!(ext.as_str(), ".zip" | ".rar" | ".7z" | "") {
            out.findings.push(Finding {
                rule: "url_abused_host".into(),
                category: "download".into(),
                severity: 25,
                detail: format!("{} ({})", desc, out.domain),
            });
        }
    }

    if parsed
        .as_ref()
        .is_some_and(|u| u.scheme().eq_ignore_ascii_case("http"))
    {
        let ext = ext_of(&out.filename);
        if is_exec_ext(&ext) || matches!(ext.as_str(), ".zip" | ".rar" | ".7z") {
            out.findings.push(Finding {
                rule: "url_insecure_http".into(),
                category: "download".into(),
                severity: 10,
                detail: "executable/archive served over unencrypted HTTP (vulnerable to MITM replacement)".into(),
            });
        }
    }

    if !out.filename.is_empty() {
        let base = out
            .filename
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or(&out.filename)
            .to_ascii_lowercase();
        let ext = ext_of(&base);
        if has_double_ext_name(&base) {
            out.findings.push(Finding {
                rule: "url_double_extension".into(),
                category: "dropper".into(),
                severity: 45,
                detail: format!("double extension in download filename: {}", out.filename),
            });
        }
        if is_high_risk_web_ext(&ext) {
            out.findings.push(Finding {
                rule: "url_high_risk_ext".into(),
                category: "dropper".into(),
                severity: 30,
                detail: format!("high-risk script/launcher downloaded directly from web: {}", ext),
            });
        }
        if size_bytes > 512 * 1024
            && size_bytes < 45 * 1024 * 1024
            && matches!(ext.as_str(), ".zip" | ".rar" | ".7z" | ".exe")
            && RE_REPACK_WORDS.is_match(&base)
        {
            out.findings.push(Finding {
                rule: "url_suspicious_small_repack".into(),
                category: "dropper".into(),
                severity: 20,
                detail: format!(
                    "file claims to be a game repack/edition ({}) but is only {:.1} MB — common web decoy dropper pattern",
                    out.filename,
                    size_bytes as f64 / (1024.0 * 1024.0)
                ),
            });
        }
        if base.contains("pass")
            && (base.contains("123") || base.contains("pw"))
            && matches!(ext.as_str(), ".zip" | ".rar" | ".7z")
        {
            out.findings.push(Finding {
                rule: "url_password_hint_archive".into(),
                category: "evasion".into(),
                severity: 25,
                detail: "archive filename hints at a password — common web malware trick to evade antivirus".into(),
            });
        }
    }

    let score: i32 = out.findings.iter().map(|f| f.severity).sum::<i32>().min(100);
    out.score = score;
    out.verdict = if score >= 70 {
        "MALICIOUS".into()
    } else if score >= 30 {
        "SUSPICIOUS".into()
    } else {
        "CLEAN".into()
    };
    out
}

fn check_host_risk(findings: &mut Vec<Finding>, domain: &str, role: &str) {
    if domain.is_empty() {
        return;
    }
    if domain.parse::<IpAddr>().is_ok() {
        findings.push(Finding {
            rule: "url_raw_ip_host".into(),
            category: "download".into(),
            severity: 35,
            detail: format!("{} is a raw IP address ({}) instead of a domain", role, domain),
        });
        return;
    }
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() < 2 {
        return;
    }
    let tld = parts[parts.len() - 1];
    let sld = parts[parts.len() - 2];

    if RE_NUMERIC_SLD.is_match(sld) {
        findings.push(Finding {
            rule: "url_numeric_decoy_domain".into(),
            category: "download".into(),
            severity: 40,
            detail: format!(
                "{} uses a numeric IP-lookalike domain ({}) — classic malware redirect chain",
                role, domain
            ),
        });
        return;
    }
    if RISKY_TLDS.contains(&tld) {
        if looks_random_label(sld) {
            findings.push(Finding {
                rule: "url_random_risky_domain".into(),
                category: "download".into(),
                severity: 30,
                detail: format!(
                    "{} uses a random-looking domain on high-abuse TLD .{} ({})",
                    role, tld, domain
                ),
            });
        } else {
            findings.push(Finding {
                rule: "url_risky_tld".into(),
                category: "download".into(),
                severity: 12,
                detail: format!("{} uses high-abuse TLD .{} ({})", role, tld, domain),
            });
        }
    }
}

fn looks_random_label(s: &str) -> bool {
    if !RE_GIBBERISH.is_match(s) {
        return false;
    }
    let digits = s.bytes().filter(|b| b.is_ascii_digit()).count();
    let vowels = s
        .bytes()
        .filter(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        .count();
    if digits >= 2 && vowels <= s.len() / 4 {
        return true;
    }
    s.len() >= 9 && vowels <= 1
}

fn is_trusted_domain(domain: &str) -> bool {
    TRUSTED_DOMAINS
        .iter()
        .any(|&td| domain == td || domain.ends_with(&format!(".{}", td)))
}

fn has_double_ext_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let prev = format!(".{}", parts[parts.len() - 2]);
    let last = format!(".{}", parts[parts.len() - 1]);
    is_doc_ext(&prev) && is_exec_ext(&last)
}

/// Hardened SSRF IP check: blocks loopback, RFC1918 private, link-local,
/// multicast, unspecified, 0.0.0.0/8, CGNAT/Tailscale 100.64.0.0/10, IPv6 ULA
/// fc00::/7, IPv6 link-local fe80::/10, and IPv4-mapped IPv6 (`::ffff:...`).
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_v4(v4);
    }
    let seg = ip.segments();
    ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || (seg[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
        || (seg[0] & 0xFFC0) == 0xFE80 // link-local fe80::/10
}

struct SsrfResolver {
    blocked_err: Arc<Mutex<Option<String>>>,
}

impl ureq::Resolver for SsrfResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no IP resolved for {}", netloc),
            ));
        }
        for sa in &addrs {
            if is_blocked_ssrf_ip(sa.ip()) {
                let msg = format!("blocked private/internal IP {}", sa.ip());
                if let Ok(mut g) = self.blocked_err.lock() {
                    *g = Some(msg.clone());
                }
                return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg));
            }
        }
        Ok(vec![addrs[0]])
    }
}

/// Perform a safe, non-executing HTTP HEAD probe tracing up to 10 redirects with
/// SSRF protection at every hop.
pub fn probe_url(raw_url: &str, referrer: &str) -> UrlAssessment {
    let parsed = Url::parse(raw_url);
    if parsed
        .as_ref()
        .map_or(true, |u| !matches!(u.scheme(), "http" | "https"))
    {
        let mut a = analyze_url(raw_url, referrer, "", 0);
        a.findings.push(Finding {
            rule: "url_invalid".into(),
            category: "info".into(),
            severity: 0,
            detail: "only http:// and https:// URLs can be probed".into(),
        });
        return a;
    }

    let blocked_err = Arc::new(Mutex::new(None::<String>));
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .resolver(SsrfResolver {
            blocked_err: Arc::clone(&blocked_err),
        })
        .build();

    let mut chain = vec![raw_url.to_string()];
    let mut cur_url = raw_url.to_string();
    let mut content_len: i64 = 0;
    let mut content_type = String::new();
    let mut cd_filename = String::new();

    for _hop in 0..10 {
        let mut req = agent
            .head(&cur_url)
            .set(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CrackSentinel-PreCheck/1.0",
            );
        if !referrer.is_empty() {
            req = req.set("Referer", referrer);
        }
        match req.call() {
            Ok(resp) => {
                let status = resp.status();
                if (300..400).contains(&status) {
                    if let Some(loc) = resp.header("Location") {
                        if let Ok(base) = Url::parse(&cur_url) {
                            if let Ok(next) = base.join(loc) {
                                if matches!(next.scheme(), "http" | "https") {
                                    cur_url = next.to_string();
                                    chain.push(cur_url.clone());
                                    continue;
                                }
                            }
                        }
                    }
                }
                if let Some(cl) = resp.header("Content-Length") {
                    content_len = cl.parse::<i64>().unwrap_or(0);
                }
                if let Some(ct) = resp.header("Content-Type") {
                    content_type = ct.to_string();
                }
                if let Some(cd) = resp.header("Content-Disposition") {
                    cd_filename = parse_content_disposition_filename(cd);
                }
                break;
            }
            Err(_) => break,
        }
    }

    let mut a = analyze_url(&cur_url, referrer, &cd_filename, content_len);
    a.url = raw_url.to_string();
    a.final_url = cur_url;
    a.redirect_chain = chain.clone();
    a.content_type = content_type;

    if let Ok(g) = blocked_err.lock() {
        if let Some(ref msg) = *g {
            a.findings.push(Finding {
                rule: "url_probe_blocked_private".into(),
                category: "info".into(),
                severity: 0,
                detail: format!("HEAD probe blocked for safety: {}", msg),
            });
        }
    }

    let unique_domains: HashSet<String> = chain
        .iter()
        .map(|h| extract_domain(h))
        .filter(|d| !d.is_empty())
        .collect();
    if chain.len() >= 4 && unique_domains.len() >= 3 {
        a.findings.push(Finding {
            rule: "url_deep_redirect_chain".into(),
            category: "download".into(),
            severity: 25,
            detail: format!(
                "download bounced across {} hops ({} distinct domains) — typical malware/ad-network dropper chain",
                chain.len(),
                unique_domains.len()
            ),
        });
        a.score = (a.score + 25).min(100);
        if a.score >= 70 {
            a.verdict = "MALICIOUS".into();
        } else if a.score >= 30 {
            a.verdict = "SUSPICIOUS".into();
        }
    }
    a
}

fn parse_content_disposition_filename(cd: &str) -> String {
    for part in cd.split(';') {
        let p = part.trim();
        let low = p.to_ascii_lowercase();
        if low.starts_with("filename=") {
            let v = p["filename=".len()..].trim();
            return v.trim_matches(|c| c == '"' || c == '\'').to_string();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_ipv4_and_mapped_ipv6_private_ranges() {
        assert!(is_blocked_ssrf_ip("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("100.64.1.2".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("169.254.169.254".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("::ffff:169.254.169.254".parse().unwrap()));
        assert!(is_blocked_ssrf_ip("fc00::1".parse().unwrap()));
        assert!(!is_blocked_ssrf_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_blocked_ssrf_ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn analyzes_decoy_mirror_url() {
        let res = analyze_url(
            "http://192169531.com/FarCry_Repack.pdf.exe",
            "https://mroat0j0w.store/go",
            "",
            15 * 1024 * 1024,
        );
        assert_eq!(res.verdict, "MALICIOUS");
        assert!(res.findings.iter().any(|f| f.rule == "url_numeric_decoy_domain"));
        assert!(res.findings.iter().any(|f| f.rule == "url_double_extension"));
    }
}
