//! Explicit signed acceptance of the runtime and the three official CVD files.
//! The caller pins each approval out of band. There is no active-generation switch.
use super::{Issue, Result};
use crate::{
    files::read_file,
    guard::{snapshot::Frozen, store, trust, write_input},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use concierge_core::{
    digest::{digest, valid_digest},
    guard::artifact::Definitions,
    read_json,
};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Read, os::unix::fs::PermissionsExt, path::Path};

// Upstream Cisco macOS universal package 1.4.7. The executable's sole
// preparation is the relative loader path plus its reproducible ad-hoc sign.
const PLATFORM: &str = if crate::guard::LINUX {
    "linux-x86_64"
} else {
    "macos-arm64"
};
// Cisco 1.4.7 x86_64 deb, unmodified files at their SONAMEs.
const RUNTIME: &[(&str, &str)] = if crate::guard::LINUX {
    &[
        (
            "clamscan",
            "sha256:253b2a36e9283fc6bb279c943b0c01454f44d632641419a5ca8c694304a4d800",
        ),
        (
            "libclamav.so.12",
            "sha256:1a488d105726c6461c16360e04278e425287b738cae6748fa35ce3bf6118eb5b",
        ),
        (
            "libclammspack.so.0",
            "sha256:215371cfd585f8a8ce166352b3b64d6f212a675c66229a152688c552becb9f91",
        ),
        (
            "libclamunrar.so.12",
            "sha256:70e373601ff8ab467a032285876d37e79ca29064a38390b737c230a3b88acb3d",
        ),
        (
            "libclamunrar_iface.so.12",
            "sha256:6fbd76ee865b9d5ffc34393d329f762f61c2f8e89db355e2bb4b1d68c69baf74",
        ),
    ]
} else {
    &[
        (
            "clamscan",
            "sha256:43a63ac291add3169c58f047fdea7eef17cb2677a9274aba47f855760d131f8d",
        ),
        (
            "libclamav.12.dylib",
            "sha256:f773ab2eaedbf894709bc4aa5727db78c1a29d9013ec967608ba7379c5f317ae",
        ),
        (
            "libclammspack.0.dylib",
            "sha256:5b0230ca01969d351cc361e42926dc235383ae7e7aa014a2cc13954940046e18",
        ),
        (
            "libclamunrar.12.dylib",
            "sha256:aedaa95a0b30038bbae4edccb31c7a815c2d75d5bc4c227b6e75578b37734b8a",
        ),
        (
            "libclamunrar_iface.12.dylib",
            "sha256:f098f23dcc7fa467850048f3c087223410f43b0a845beeee5677ac76bbb45774",
        ),
    ]
};
const CVDS: &[&str] = &["main.cvd", "daily.cvd", "bytecode.cvd"];
const DOMAIN: &[u8] = b"osv-concierge/clamav-approval/v1\0";
const APPROVAL: &str = "approval.json";
const VERSION: &str = "1.4.7";
const DAY: u64 = 86_400;
const LTS_END: u64 = 1_818_288_000; // 2027-08-15 UTC, per the ClamAV support matrix.
const BAD: Issue = Issue::Error("artifact_clamav_approval_invalid");
const CHANGED: Issue = Issue::Error("artifact_clamav_input_changed");
const WRITE: Issue = Issue::Error("temp_write_failed");

pub(super) struct Ready {
    copies: Vec<Frozen>,
    pub evidence: Definitions,
    engine_expires: u64,
}

impl Ready {
    pub fn recheck(&self, bundle: &Path) -> Result<()> {
        let dir = store::bundle(bundle).map_err(|_| CHANGED)?;
        let bytes = read_file(&dir, APPROVAL, 8192, "ClamAV approval size")
            .map_err(|_| CHANGED)?
            .bytes;
        if digest(&bytes) != self.evidence.approval_sha256 {
            return Err(CHANGED);
        }
        for copy in &self.copies {
            copy.recheck().map_err(|_| CHANGED)?;
        }
        Ok(())
    }

    pub fn gap(&self, now: u64) -> Option<&'static str> {
        if now >= self.engine_expires {
            Some("artifact_clamav_expired")
        } else if now >= self.evidence.expires_at {
            Some("artifact_definitions_stale")
        } else {
            None
        }
    }
}

fn message(body: &Value) -> Vec<u8> {
    [DOMAIN, body.to_string().as_bytes()].concat()
}

fn raw<const N: usize>(value: &Value) -> Result<[u8; N]> {
    STANDARD
        .decode(value.as_str().ok_or(BAD)?)
        .map_err(|_| BAD)?
        .try_into()
        .map_err(|_| BAD)
}

fn read_approval(bundle: &Path, pin: &str, now: u64) -> Result<(Value, u64, u64)> {
    if !valid_digest(pin) {
        return Err(BAD);
    }
    let directory = store::bundle(bundle).map_err(|_| BAD)?;
    let bytes = read_file(&directory, APPROVAL, 8192, "ClamAV approval size")
        .map_err(|_| BAD)?
        .bytes;
    if digest(&bytes) != pin {
        return Err(BAD);
    }
    let envelope = read_json(&bytes).map_err(|_| BAD)?;
    let body = &envelope["body"];
    let key = VerifyingKey::from_bytes(&raw(&envelope["key"])?).map_err(|_| BAD)?;
    if key.is_weak() {
        return Err(BAD);
    }
    let signature = Signature::from_bytes(&raw(&envelope["signature"])?);
    key.verify_strict(&message(body), &signature)
        .map_err(|_| BAD)?;
    let issued = body["checked_at"].as_u64().ok_or(BAD)?;
    let engine_expires = issued.checked_add(30 * DAY).ok_or(BAD)?.min(LTS_END);
    if body["schema"] != 1
        || body["version"] != VERSION
        || body["platform"] != PLATFORM
        || issued > now
    {
        return Err(BAD);
    }
    if now >= engine_expires {
        return Err(Issue::Missing("artifact_clamav_expired"));
    }
    let files = body["files"].as_object().ok_or(BAD)?;
    if files.len() != RUNTIME.len() + CVDS.len()
        || RUNTIME
            .iter()
            .any(|(name, pin)| files[*name].as_str() != Some(*pin))
        || CVDS
            .iter()
            .any(|name| !files[*name].as_str().is_some_and(valid_digest))
    {
        return Err(BAD);
    }
    Ok((body["files"].clone(), issued, engine_expires))
}

pub(super) fn prepare(
    bundle: &Path,
    pin: &str,
    runtime: &Path,
    db: &Path,
    now: u64,
) -> Result<Ready> {
    let (files, checked_at, engine_expires) = read_approval(bundle, pin, now)?;
    let mut copies = Vec::new();
    let mut daily = None;
    for (name, dest) in RUNTIME
        .iter()
        .map(|(name, _)| (*name, runtime))
        .chain(CVDS.iter().map(|name| (*name, db)))
    {
        let copy = Frozen::artifact(&bundle.join(name), dest.join(name), max(name))
            .map_err(|_| CHANGED)?;
        if copy.digest() != files[name].as_str().ok_or(BAD)? {
            return Err(CHANGED);
        }
        if name.ends_with(".cvd") {
            let (version, issued) = cvd(copy.read().map_err(|_| CHANGED)?)?;
            if issued > now || issued > checked_at {
                return Err(BAD);
            }
            if name == "daily.cvd" {
                daily = Some((version, issued));
            }
        }
        if name == "clamscan" {
            std::fs::set_permissions(&copy.copy, std::fs::Permissions::from_mode(0o500))
                .map_err(|_| WRITE)?;
        }
        copies.push(copy);
    }
    let (daily_version, daily_issued_at) = daily.ok_or(BAD)?;
    Ok(Ready {
        copies,
        engine_expires,
        evidence: Definitions {
            approval_sha256: pin.into(),
            daily_version,
            daily_issued_at,
            expires_at: deadline(daily_issued_at, checked_at)?,
        },
    })
}

fn deadline(daily: u64, checked: u64) -> Result<u64> {
    daily.min(checked).checked_add(DAY).ok_or(BAD)
}

fn cvd(mut source: impl Read) -> Result<(u64, u64)> {
    let mut header = [0u8; 512];
    source.read_exact(&mut header).map_err(|_| BAD)?;
    let line = std::str::from_utf8(&header)
        .map_err(|_| BAD)?
        .trim_end_matches([' ', '\0']);
    let fields = line.split(':').collect::<Vec<_>>();
    if fields.len() != 9 || fields[0] != "ClamAV-VDB" || fields[6].len() < 16 {
        return Err(BAD);
    }
    let parse = |n: usize| fields[n].parse::<u64>().ok().filter(|v| *v != 0).ok_or(BAD);
    parse(3)?;
    Ok((parse(2)?, parse(8)?))
}

fn max(name: &str) -> u64 {
    if name.ends_with(".cvd") {
        256 * 1024 * 1024
    } else {
        64 * 1024 * 1024
    }
}

/// Supply-side approval. The operator verifies the upstream publisher before
/// signing. Only the separately communicated envelope digest admits this set.
pub fn approve(bundle: &Path, key_file: &Path) -> std::result::Result<String, &'static str> {
    let issue = || -> Result<String> {
        let key = crate::update::load_signing_key(key_file, bundle).map_err(|_| BAD)?;
        let checked = trust::now()?;
        if checked >= LTS_END {
            return Err(Issue::Missing("artifact_clamav_expired"));
        }
        let dir = store::bundle(bundle).map_err(|_| BAD)?;
        let mut files = serde_json::Map::new();
        for (name, expected) in RUNTIME
            .iter()
            .map(|(name, pin)| (*name, Some(*pin)))
            .chain(CVDS.iter().map(|name| (*name, None)))
        {
            let (mut file, _) =
                crate::files::open_regular(&dir, name, max(name), "ClamAV bundle member")
                    .map_err(|_| BAD)?;
            let size = file.metadata().map_err(|_| BAD)?.len();
            if name.ends_with(".cvd") {
                let (_, issued) = cvd(&mut file)?;
                if issued > checked {
                    return Err(BAD);
                }
                use std::io::Seek;
                file.rewind().map_err(|_| BAD)?;
            }
            let mut hash = Sha256::new();
            let mut reader = file.take(max(name) + 1);
            let mut length = 0;
            let mut buffer = [0u8; 32 * 1024];
            loop {
                let size = reader.read(&mut buffer).map_err(|_| BAD)?;
                if size == 0 {
                    break;
                }
                length += size as u64;
                hash.update(&buffer[..size]);
            }
            if length == 0 || length != size {
                return Err(BAD);
            }
            let value = concierge_core::digest::artifact_id(&hash.finalize().into());
            if expected.is_some_and(|expected| expected != value) {
                return Err(BAD);
            }
            files.insert(name.into(), value.into());
        }
        let body = json!({
            "schema": 1, "version": VERSION, "platform": PLATFORM,
            "checked_at": checked, "files": files
        });
        let bytes = json!({
            "body": body, "key": STANDARD.encode(key.verifying_key().as_bytes()),
            "signature": STANDARD.encode(key.sign(&message(&body)).to_bytes())
        })
        .to_string();
        write_input(bundle, APPROVAL, bytes.as_bytes()).map_err(|_| WRITE)?;
        Ok(digest(bytes.as_bytes()))
    };
    issue().map_err(|issue| match issue {
        Issue::Error(code) | Issue::Missing(code) => code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reviewing_again_does_not_extend_daily_freshness() {
        assert_eq!(deadline(100, 200).unwrap(), 100 + DAY);
        assert_eq!(deadline(200, 100).unwrap(), 100 + DAY);
    }
}
