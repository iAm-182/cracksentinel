//! XOR + Base64 indicator decoder.
//!
//! Keeps detection patterns (Windows hooking APIs, stealer target strings,
//! webhook URLs, EICAR) out of plaintext inside compiled binaries so host AV
//! ML classifiers do not false-positive on the scanner executable itself.

use base64::{engine::general_purpose::STANDARD, Engine as _};

pub const KEY: u8 = 0x5A;

/// Decode a base64(XOR(plaintext, 0x5A)) string literal at runtime.
pub fn s(encoded: &str) -> String {
    match STANDARD.decode(encoded.as_bytes()) {
        Ok(mut raw) => {
            for b in &mut raw {
                *b ^= KEY;
            }
            String::from_utf8(raw).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
        }
        Err(_) => encoded.to_string(),
    }
}

/// Encode a plaintext indicator into the base64(XOR(plaintext, 0x5A)) representation.
pub fn encode(plain: &str) -> String {
    let raw: Vec<u8> = plain.as_bytes().iter().map(|&b| b ^ KEY).collect();
    STANDARD.encode(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_compat_with_go() {
        assert_eq!(s("MT8jNjU9PT8o"), "keylogger");
        assert_eq!(s("MzQqLy4="), "input");
        let enc = encode("GetAsyncKeyState");
        assert_eq!(enc, "HT8uGykjNDkRPyMJLjsuPw==");
        assert_eq!(s(&enc), "GetAsyncKeyState");
    }
}
