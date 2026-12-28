//! An operator-approved collector signs identity, time and exact ledger bytes.
use super::{Issue, Result, dpkg::Ledger};
use crate::{
    files::read_file,
    guard::{store, trust, write_input},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use concierge_core::{
    digest::{digest, valid_digest},
    guard::guest::Identity,
    read_json,
};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde_json::{Value, json};
use std::{io::Read, path::Path};
use zeroize::Zeroizing;

const BAD: Issue = Issue::Error("guest_capture_invalid");
const SIGNATURE: Issue = Issue::Error("guest_capture_signature");
const DOMAIN: &[u8] = b"osv-concierge/guest-capture/v1\0";
const GUEST_DOMAIN: &[u8] = b"osv-concierge/guest-machine-id/v1\0";
const META_LIMIT: u64 = 4096;
const STATUS_LIMIT: u64 = 16 * 1024 * 1024;
pub(super) const CAPTURE_LIMIT: u64 = 24 * 1024 * 1024;

pub(super) struct Contents {
    pub os_release: Vec<u8>,
    pub debian_version: Vec<u8>,
    pub status: Zeroizing<Vec<u8>>,
}

pub(super) struct Capture {
    pub identity: Identity,
    pub files: Contents,
}

pub(super) fn read(mut source: impl Read, guest: &str, signer: &str) -> Result<Capture> {
    let mut raw = Zeroizing::new(Vec::new());
    source.read_to_end(&mut raw).map_err(|_| BAD)?;
    let value = read_json(&raw).map_err(|_| BAD)?;
    let body = &value["record"];
    if body["schema"] != 1 {
        return Err(BAD);
    }
    let key_bytes = decode(&value["key"], 32).map_err(|_| SIGNATURE)?;
    let key = VerifyingKey::from_bytes(key_bytes.as_slice().try_into().map_err(|_| SIGNATURE)?)
        .map_err(|_| SIGNATURE)?;
    if key.is_weak() || !valid_digest(signer) || digest(key.as_bytes()) != signer {
        return Err(SIGNATURE);
    }
    let signature = decode(&value["signature"], 64).map_err(|_| SIGNATURE)?;
    key.verify_strict(
        &message(body),
        &Signature::from_slice(&signature).map_err(|_| SIGNATURE)?,
    )
    .map_err(|_| SIGNATURE)?;
    let id = body["guest_id"]
        .as_str()
        .filter(|id| valid_digest(id))
        .ok_or(BAD)?;
    if id != guest {
        return Err(Issue::Missing("guest_identity_mismatch"));
    }
    let files = Contents {
        os_release: member(&value, body, "os_release", META_LIMIT)?,
        debian_version: member(&value, body, "debian_version", 128)?,
        status: Zeroizing::new(member(&value, body, "status", STATUS_LIMIT)?),
    };
    let release = release(&files)?;
    Ok(Capture {
        identity: Identity {
            guest_id: id.to_owned(),
            signer_sha256: signer.to_owned(),
            captured_at: body["captured_at"]
                .as_u64()
                .filter(|at| *at != 0)
                .ok_or(BAD)?,
            architecture: architecture(body["architecture"].as_str().ok_or(BAD)?)?,
            debian_release: release.to_owned(),
        },
        files,
    })
}

fn message(body: &Value) -> Vec<u8> {
    [DOMAIN, body.to_string().as_bytes()].concat()
}

fn member(value: &Value, body: &Value, name: &str, cap: u64) -> Result<Vec<u8>> {
    let bytes = decode(&value["files"][name], cap)?;
    if body["digests"][name].as_str() != Some(digest(&bytes).as_str()) {
        return Err(SIGNATURE);
    }
    Ok(bytes)
}

fn decode(value: &Value, cap: u64) -> Result<Vec<u8>> {
    let text = value.as_str().ok_or(BAD)?;
    if text.len() as u64 > cap.div_ceil(3) * 4 {
        return Err(BAD);
    }
    let bytes = STANDARD.decode(text).map_err(|_| BAD)?;
    if bytes.is_empty() || bytes.len() as u64 > cap {
        return Err(BAD);
    }
    Ok(bytes)
}

fn architecture(raw: &str) -> Result<&'static str> {
    match raw.trim_end_matches('\n') {
        "arm64" => Ok("arm64"),
        "amd64" => Ok("amd64"),
        _ => Err(Issue::Missing("guest_unsupported_architecture")),
    }
}

fn release(files: &Contents) -> Result<&str> {
    let info = std::str::from_utf8(&files.os_release).map_err(|_| BAD)?;
    let mut identity = [None; 3];
    for line in info.lines() {
        if let Some((key, value)) = line.split_once('=')
            && let Some(slot) = ["ID", "VERSION_ID", "VERSION_CODENAME"]
                .iter()
                .position(|name| *name == key)
            && identity[slot].replace(value.trim_matches('"')).is_some()
        {
            return Err(BAD);
        }
    }
    let codename = match identity {
        [Some("debian"), Some("12"), Some("bookworm")] => "12",
        [Some("debian"), Some("13"), Some("trixie")] => "13",
        _ => return Err(Issue::Missing("guest_unsupported_os")),
    };
    let version = std::str::from_utf8(&files.debian_version)
        .map_err(|_| BAD)?
        .trim_end_matches('\n');
    let mut components = version.split('.');
    if components.next() != Some(codename)
        || version.len() > 32
        || components.any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(BAD);
    }
    Ok(version)
}

fn guest_id(bytes: &[u8], instance: &str) -> Result<String> {
    let id = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if id.len() != 32
        || !id
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || id.iter().all(|b| *b == b'0')
    {
        return Err(BAD);
    }
    let instance = instance.trim_end_matches('\n');
    if !valid_digest(instance) {
        return Err(BAD);
    }
    Ok(digest(&[GUEST_DOMAIN, id, instance.as_bytes()].concat()))
}

/// Seal an observation prepared over an authenticated, operator-selected guest channel.
pub fn seal(
    input: &Path,
    key_path: &Path,
    output: &Path,
) -> std::result::Result<Value, &'static str> {
    let seal = || -> Result<Value> {
        let key = crate::update::load_signing_key(key_path, input).map_err(|_| SIGNATURE)?;
        let dir = store::bundle(input).map_err(|_| BAD)?;
        let read = |name, limit| {
            read_file(&dir, name, limit, "guest capture member")
                .map(|file| file.bytes)
                .map_err(|_| BAD)
        };
        let machine = Zeroizing::new(read("machine-id", 64)?);
        let instance = read("instance-id", 80)?;
        let guest = guest_id(&machine, std::str::from_utf8(&instance).map_err(|_| BAD)?)?;
        let time = read("captured-at", 32)?;
        let captured_at = std::str::from_utf8(&time)
            .map_err(|_| BAD)?
            .trim_end_matches('\n')
            .parse::<u64>()
            .map_err(|_| BAD)?;
        if captured_at == 0 || captured_at > trust::now()? {
            return Err(Issue::Missing("guest_capture_clock_error"));
        }
        let arch = read("architecture", 16)?;
        let arch = architecture(std::str::from_utf8(&arch).map_err(|_| BAD)?)?;
        let files = Contents {
            os_release: read("os-release", META_LIMIT)?,
            debian_version: read("debian_version", 128)?,
            status: Zeroizing::new(read("status", STATUS_LIMIT)?),
        };
        release(&files)?;
        Ledger::read(&files.status)?;
        let body = json!({
            "schema": 1, "guest_id": guest, "captured_at": captured_at,
            "architecture": arch,
            "digests": {"os_release":digest(&files.os_release),
                "debian_version":digest(&files.debian_version), "status":digest(&files.status)},
        });
        let public = key.verifying_key();
        let blob = Zeroizing::new(json!({
            "record": body, "key": STANDARD.encode(public.as_bytes()),
            "signature": STANDARD.encode(key.sign(&message(&body)).to_bytes()),
            "files": {"os_release":STANDARD.encode(&files.os_release),
                "debian_version":STANDARD.encode(&files.debian_version), "status":STANDARD.encode(&*files.status)},
        }).to_string());
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = output
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(BAD)?;
        write_input(parent, name, blob.as_bytes())
            .map_err(|_| Issue::Error("temp_write_failed"))?;
        Ok(
            json!({"guest_id":guest, "signer_sha256":digest(public.as_bytes()),
            "capture_sha256":digest(blob.as_bytes()), "captured_at":captured_at}),
        )
    };
    seal().map_err(|issue| match issue {
        Issue::Error(code) | Issue::Missing(code) => code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloned_machine_ids_still_bind_to_their_hypervisor_instances() {
        let machine = b"8271a098b06a0d7dd48bca5501234567\n";
        let one = digest(b"trusted instance A");
        let two = digest(b"trusted instance B");
        assert_ne!(
            guest_id(machine, &one).unwrap(),
            guest_id(machine, &two).unwrap()
        );
        assert!(guest_id(machine, "unverified instance").is_err());
    }
}
