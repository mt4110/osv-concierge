//! Detached Ed25519 signature over a domain tag and the unmodified proof file.
//! The public key is always supplied by the caller, never by the evidence.
use super::{Bundle, store};
use crate::files::{open_regular, read_file};
use concierge_core::digest::digest;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::{
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"osv-concierge/build-proof/v1\0";
const SECRET: &[u8; 8] = b"OC-SEC01";
const PUBLIC: &[u8; 8] = b"OC-PUB01";

fn message(bytes: &[u8]) -> Vec<u8> {
    [DOMAIN, bytes].concat()
}

pub fn keygen(dir: &Path) -> Result<String, String> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|_| "keygen needs a new, private directory")?;
    let out = Bundle::open(dir).map_err(|_| "cannot open key directory")?;
    let mut raw = Zeroizing::new([0u8; 40]);
    raw[..8].copy_from_slice(SECRET);
    getrandom::fill(&mut raw[8..]).map_err(|_| "OS randomness unavailable")?;
    let key = SigningKey::from_bytes(raw[8..].try_into().expect("seed length"));
    let public = key.verifying_key();
    store(&out, "signing.key", raw.as_slice()).map_err(|_| "cannot store secret key")?;
    store(
        &out,
        "verify.pub",
        [PUBLIC.as_slice(), public.as_bytes()].concat().as_slice(),
    )
    .map_err(|_| "cannot store public key")?;
    Ok(digest(public.as_bytes()))
}

fn key_file(path: &Path) -> Result<(Bundle, &str), String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid key path")?;
    Ok((
        Bundle::open(dir).map_err(|_| "cannot open key directory")?,
        name,
    ))
}

pub(crate) fn load(path: &Path, input: &Path) -> Result<SigningKey, String> {
    let real = path
        .canonicalize()
        .map_err(|_| "cannot locate signing key")?;
    if real.starts_with(input.canonicalize().map_err(|_| "cannot locate inputs")?) {
        return Err("signing key must be outside the input bundle".into());
    }
    let (dir, name) = key_file(path)?;
    let (mut file, _) =
        open_regular(&dir.0, name, 40, "oversized key").map_err(|_| "invalid secret key file")?;
    let meta = file.metadata().map_err(|_| "invalid key metadata")?;
    if meta.mode() & 0o077 != 0 || meta.len() != 40 {
        return Err("secret key must be private and exactly 40 bytes".into());
    }
    let mut raw = Zeroizing::new([0u8; 40]);
    file.read_exact(raw.as_mut())
        .map_err(|_| "cannot read secret key")?;
    if &raw[..8] != SECRET {
        return Err("invalid secret key format".into());
    }
    Ok(SigningKey::from_bytes(
        raw[8..].try_into().expect("seed length"),
    ))
}

pub(super) fn issue(dir: &Bundle, key: &SigningKey, bytes: &[u8]) -> Result<(), String> {
    let msg = message(bytes);
    let sig = key.sign(&msg);
    key.verifying_key()
        .verify_strict(&msg, &sig)
        .map_err(|_| "signature self-check failed")?;
    store(dir, "proof.sig", sig.to_bytes().as_slice()).map_err(|_| "cannot store signature".into())
}

pub(super) fn authenticate(dir: &Bundle, path: &Path, bytes: &[u8]) -> Result<String, String> {
    let key = trusted(path)?;
    verify(dir, "proof.sig", &key, &message(bytes))?;
    Ok(digest(key.as_bytes()))
}
pub(super) fn trusted(path: &Path) -> Result<VerifyingKey, String> {
    let (key_dir, name) = key_file(path)?;
    let raw = read_file(&key_dir.0, name, 40, "key length")
        .map_err(|_| "cannot read trusted public key")?;
    let public = raw
        .bytes
        .strip_prefix(PUBLIC)
        .ok_or("invalid public key format")?;
    let key = VerifyingKey::from_bytes(public.try_into().map_err(|_| "invalid public key length")?)
        .map_err(|_| "invalid public key")?;
    if key.is_weak() {
        return Err("weak public key".into());
    }
    Ok(key)
}

pub(super) fn verify(
    dir: &Bundle,
    name: &str,
    key: &VerifyingKey,
    msg: &[u8],
) -> Result<Vec<u8>, String> {
    let raw = read_file(&dir.0, name, 64, "signature length")
        .map_err(|_| "missing or invalid signature")?;
    let signature = Signature::from_slice(&raw.bytes).map_err(|_| "invalid signature length")?;
    key.verify_strict(msg, &signature)
        .map_err(|_| "signature verification failed")?;
    Ok(raw.bytes)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verify_exact_bytes_and_reject_untrusted_signer() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("builder");
        let signer = keygen(&dir).unwrap();
        let proof = Bundle::open(t.path()).unwrap();
        let key = load(&dir.join("signing.key"), &dir.join("verify.pub")).unwrap();
        let bytes = br#"{"schema":1}"#;
        issue(&proof, &key, bytes).unwrap();
        let public = dir.join("verify.pub");
        assert_eq!(authenticate(&proof, &public, bytes).unwrap(), signer);
        assert!(authenticate(&proof, &public, br#"{ "schema":1}"#).is_err());
        let other = t.path().join("other");
        keygen(&other).unwrap();
        assert!(authenticate(&proof, &other.join("verify.pub"), bytes).is_err());
        let mut fake = key.sign(bytes).to_bytes();
        let sig = t.path().join("proof.sig");
        std::fs::write(&sig, fake).unwrap();
        assert!(authenticate(&proof, &public, bytes).is_err());
        fake.fill(0);
        std::fs::write(&sig, fake).unwrap();
        assert!(authenticate(&proof, &public, bytes).is_err());
    }
}
