//! Check the reference and decode exactly the bytes that were hashed.
use super::FileRef;
use crate::{digest::valid_checksum, strict_json};
use alloc::{format, string::String, vec::Vec};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

pub(super) struct Input<F>(pub(super) F);

impl<F: FnMut(&str) -> Result<Vec<u8>, String>> Input<F> {
    pub(super) fn evidence<T: DeserializeOwned>(
        &mut self,
        reference: &FileRef,
        role: &str,
    ) -> Result<T, String> {
        if !valid_checksum(&reference.sha256) {
            return Err(format!("{role}: invalid SHA-256 field"));
        }
        self.read_json(&reference.file, role, Some(&reference.sha256))
    }

    pub(super) fn read_json<T: DeserializeOwned>(
        &mut self,
        name: &str,
        role: &str,
        checksum: Option<&str>,
    ) -> Result<T, String> {
        if !valid_filename(name) {
            return Err(format!("{role}: invalid file name"));
        }
        let bytes = (self.0)(name).map_err(|e| format!("{role}: {e}"))?;
        if let Some(checksum) = checksum {
            let matches = crate::digest::hex(&Sha256::digest(&bytes).into()) == checksum;
            if !matches {
                return Err(format!("{role}: SHA-256 mismatch"));
            }
        }
        strict_json::decode(&bytes).map_err(|e| format!("{role}: {e}"))
    }
}
fn valid_filename(name: &str) -> bool {
    name.len() <= 255
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}
