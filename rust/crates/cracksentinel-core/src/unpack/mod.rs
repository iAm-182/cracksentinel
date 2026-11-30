pub mod asar;
pub mod autoit;
pub mod dotnet;
pub mod javamod;
pub mod lnk;
pub mod pyinstaller;
pub mod torrent;

pub use asar::{extract_asar, is_asar, list_asar, AsarEntry};
pub use autoit::{detect_script_wrapper, ScriptWrapperInfo};
pub use dotnet::{inspect_dotnet, DotnetReport};
pub use javamod::{inspect_jar_or_mod_zip, inspect_rpyc, JavaJarReport};
pub use lnk::{parse_lnk, LnkInfo};
pub use pyinstaller::extract_pyinstaller_strings;
pub use torrent::{inspect_torrent, TorrentFileEntry, TorrentFinding, TorrentReport};

pub(crate) fn extract_printable_strings(b: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &c) in b.iter().enumerate() {
        if (0x20..=0x7E).contains(&c) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            let len = i - s;
            if len >= min_len && len <= 2048 {
                if let Ok(text) = std::str::from_utf8(&b[s..i]) {
                    out.push(text.to_string());
                }
            }
        }
    }
    if let Some(s) = start {
        let len = b.len() - s;
        if len >= min_len && len <= 2048 {
            if let Ok(text) = std::str::from_utf8(&b[s..]) {
                out.push(text.to_string());
            }
        }
    }
    out
}

pub(crate) fn decode_utf16le_string(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .filter(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units).trim().to_string()
}
