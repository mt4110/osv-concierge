//! Canonical artifact IDs and bare SHA-256 checksums.
use alloc::{format, string::String};
use sha2::{Digest, Sha256};

pub fn valid_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(valid_checksum)
}

pub(crate) fn valid_checksum(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub(crate) fn hex(hash: &[u8; 32]) -> String {
    use core::fmt::Write;
    let mut out = String::with_capacity(64);
    for byte in hash {
        write!(&mut out, "{byte:02x}").expect("writing to a string cannot fail");
    }
    out
}

pub fn artifact_id(hash: &[u8; 32]) -> String {
    format!("sha256:{}", hex(hash))
}

pub fn digest(bytes: &[u8]) -> String {
    artifact_id(&Sha256::digest(bytes).into())
}
