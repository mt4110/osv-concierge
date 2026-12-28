//! A bundle carries a bounded suffix of earlier signed envelopes, never the
//! earlier executables. Intermediate approvals may be expired. Only the final
//! generation is a candidate for setup's freshness checks and probes.
use super::{Issue, record::Record, store};
use concierge_core::{digest::digest, read_json};
use rustix::fd::OwnedFd;
use serde_json::Value;

type Result<T> = std::result::Result<T, Issue>;
const ROLLBACK: Issue = Issue::Error("approval_rollback");
const INVALID: Issue = Issue::Error("invalid_bundle");
const KEEP: usize = 256;
pub(super) const MAX_BYTES: usize = 4 * 1024 * 1024;

fn parse(bytes: &[u8]) -> Result<Vec<Value>> {
    if bytes.len() > MAX_BYTES {
        return Err(INVALID);
    }
    let Value::Array(entries) = read_json(bytes).map_err(|_| INVALID)? else {
        return Err(INVALID);
    };
    if entries.len() > KEEP {
        return Err(INVALID);
    }
    Ok(entries)
}

fn load(dir: &OwnedFd, end: &Record) -> Result<Vec<Value>> {
    match crate::files::read_file(dir, "chain.json", MAX_BYTES as u64, "size") {
        Ok(input) => parse(&input.bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if end.seq == 1 {
                Ok(Vec::new())
            } else {
                Err(ROLLBACK)
            }
        }
        Err(_) => Err(INVALID),
    }
}

fn encode(entries: &[Value]) -> Result<Vec<u8>> {
    serde_json::to_vec(entries).map_err(|_| INVALID)
}

fn walk(entries: &[Value], old: Option<&Record>, next: &Record, now: u64) -> Result<()> {
    let mut previous = old.cloned();
    for envelope in entries {
        let record = Record::decode(envelope.to_string().as_bytes(), now)?;
        if let Some(prior) = &previous {
            record.follow(prior)?;
        }
        previous = Some(record);
    }
    match previous {
        Some(last) => next.follow(&last),
        None if next.seq == 1 => Ok(()),
        None => Err(ROLLBACK),
    }
}

/// Validate the retained suffix before propagating it. Earlier entries can
/// age out, so the first retained member is not necessarily sequence one.
pub(super) fn extend(dir: &OwnedFd, old: &Record, now: u64) -> Result<Vec<u8>> {
    let mut entries = load(dir, old)?;
    walk(&entries, None, old, now)?;
    let bytes = store::envelope(dir)?;
    if digest(&bytes) != old.id {
        return Err(Issue::Error("approval_changed"));
    }
    entries.push(read_json(&bytes).map_err(|_| INVALID)?);
    encode(&entries[entries.len().saturating_sub(KEEP)..])
}

/// A new machine can start from a full successor after the release kit has
/// expired. Only the pinned envelope and signed successors establish trust.
pub(super) fn bootstrap(dir: &OwnedFd, pin: &str, next: &Record, now: u64) -> Result<()> {
    let mismatch = Issue::Error("guard_trust_mismatch");
    if next.action() != "all" {
        return Err(mismatch);
    }
    if next.id == pin {
        return Ok(());
    }
    let entries = load(dir, next)?;
    let index = entries
        .iter()
        .position(|entry| digest(entry.to_string().as_bytes()) == pin)
        .ok_or(mismatch)?;
    let first = Record::decode(entries[index].to_string().as_bytes(), now)?;
    if first.action() != "all" {
        return Err(mismatch);
    }
    walk(&entries[index + 1..], Some(&first), next, now)
}

/// Retain only the links between the locally pinned head and the new record.
/// A direct successor has no dependency on the optional transfer history.
pub(super) fn check(dir: &OwnedFd, old: &Record, next: &Record, now: u64) -> Result<Vec<u8>> {
    let gap = missing(old, next)?;
    if gap == 0 {
        next.follow(old)?;
        return Ok(Vec::new());
    }
    let entries = load(dir, next)?;
    let start = entries.len().checked_sub(gap).ok_or(ROLLBACK)?;
    if start > 0 && digest(entries[start - 1].to_string().as_bytes()) != old.id {
        return Err(ROLLBACK);
    }
    let suffix = &entries[start..];
    walk(suffix, Some(old), next, now)?;
    encode(suffix)
}

fn missing(old: &Record, next: &Record) -> Result<usize> {
    match next.seq.checked_sub(old.seq) {
        Some(distance) if distance > 0 && distance <= KEEP as u64 + 1 => Ok(distance as usize - 1),
        _ => Err(ROLLBACK),
    }
}

/// Revalidate the exact local bridge after a crash. Do not read the supplier
/// directory here; the user may have disconnected the removable medium.
pub(super) fn verify(bytes: &[u8], old: &Record, next: &Record, now: u64) -> Result<()> {
    if bytes.is_empty() {
        return next.follow(old);
    }
    let entries = parse(bytes)?;
    if entries.is_empty() || entries.len() != missing(old, next)? {
        return Err(ROLLBACK);
    }
    walk(&entries, Some(old), next, now)
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests {
    use super::*;
    use crate::guard::{Tool, record::issue};
    use ed25519_dalek::SigningKey;
    use std::fs;
    use tempfile::TempDir;

    const NOW: u64 = 1_798_416_000;
    const LATER: u64 = NOW + 31 * 86_400;

    struct Bundle {
        dir: TempDir,
        record: Record,
    }

    impl Bundle {
        fn open(&self) -> OwnedFd {
            store::bundle(self.dir.path()).unwrap()
        }
        fn new(old: Option<&Self>, now: u64, action: &str) -> Self {
            let key = SigningKey::from_bytes(&[0x12; 32]);
            let dir = tempfile::tempdir().unwrap();
            let bytes = issue(&key, old.map(|b| &b.record), now, action).unwrap();
            fs::write(dir.path().join("record.json"), &bytes).unwrap();
            if let Some(prior) = old {
                let bytes = extend(&prior.open(), &prior.record, now).unwrap();
                fs::write(dir.path().join("chain.json"), bytes).unwrap();
            }
            Self {
                dir,
                record: Record::decode(&bytes, now).unwrap(),
            }
        }
    }

    #[test]
    fn catch_up_after_expiry_and_recheck_without_the_supplier() {
        let a = Bundle::new(None, NOW, "all");
        let b = Bundle::new(Some(&a), NOW + 1, "gitleaks");
        let c = Bundle::new(Some(&b), NOW + 2, "trivy");
        let d = Bundle::new(Some(&c), LATER, "all");
        assert!(c.record.check(Tool::Secret, LATER).is_err());
        assert_eq!(d.record.check(Tool::Secret, LATER), Ok(()));
        bootstrap(&d.open(), &a.record.id, &d.record, LATER).unwrap();
        assert!(bootstrap(&d.open(), &b.record.id, &d.record, LATER).is_err());
        assert!(bootstrap(&c.open(), &a.record.id, &c.record, LATER).is_err());
        assert!(bootstrap(&a.open(), &a.record.id, &d.record, LATER).is_err());
        let direct = check(&d.open(), &c.record, &d.record, LATER).unwrap();
        assert!(direct.is_empty());
        verify(&direct, &c.record, &d.record, LATER).unwrap();
        let suffix = check(&d.open(), &b.record, &d.record, LATER).unwrap();
        assert_eq!(parse(&suffix).unwrap().len(), 1);
        verify(&suffix, &b.record, &d.record, LATER).unwrap();
        let full = check(&d.open(), &a.record, &d.record, LATER).unwrap();
        assert_eq!(parse(&full).unwrap().len(), 2);
        verify(&full, &a.record, &d.record, LATER).unwrap();
        assert_eq!(verify(&suffix, &a.record, &d.record, LATER), Err(ROLLBACK));
        assert_eq!(verify(&full, &b.record, &d.record, LATER), Err(ROLLBACK));
        assert_eq!(verify(&[], &a.record, &d.record, LATER), Err(ROLLBACK));
        assert_eq!(check(&d.open(), &d.record, &a.record, LATER), Err(ROLLBACK));
        let mut damaged = parse(&full).unwrap();
        damaged[0]["payload"]["issued_at"] = NOW.into();
        assert_eq!(
            verify(&encode(&damaged).unwrap(), &a.record, &d.record, LATER),
            Err(Issue::Error("approval_signature"))
        );
    }

    #[test]
    fn reject_missing_history_and_forks_and_preserve_revocation() {
        let a = Bundle::new(None, NOW, "all");
        let b = Bundle::new(Some(&a), NOW + 1, "revoke-gitleaks");
        let fork = Bundle::new(Some(&a), NOW + 1, "trivy");
        let c = Bundle::new(Some(&b), LATER, "all");
        let d = Bundle::new(Some(&c), LATER + 1, "revoke-key");
        assert_eq!(check(&a.open(), &a.record, &c.record, LATER), Err(ROLLBACK));
        assert_eq!(
            check(&d.open(), &fork.record, &d.record, LATER + 1),
            Err(ROLLBACK)
        );
        let links = check(&c.open(), &a.record, &c.record, LATER).unwrap();
        verify(&links, &a.record, &c.record, LATER).unwrap();
        assert_eq!(
            c.record.check(Tool::Secret, LATER),
            Err(Issue::Missing("tool_revoked"))
        );
        let links = check(&d.open(), &a.record, &d.record, LATER + 1).unwrap();
        verify(&links, &a.record, &d.record, LATER + 1).unwrap();
        assert_eq!(
            d.record.check(Tool::Docker, LATER + 1),
            Err(Issue::Missing("key_revoked"))
        );
        assert_eq!(
            extend(&fork.open(), &b.record, LATER),
            Err(Issue::Error("approval_changed"))
        );
    }

    #[test]
    fn bound_transfer_sizes_and_distances() {
        let a = Bundle::new(None, NOW, "all");
        let mut end = a.record.clone();
        end.seq += KEEP as u64 + 1;
        assert_eq!(missing(&a.record, &end), Ok(KEEP));
        end.seq += 1;
        assert_eq!(missing(&a.record, &end), Err(ROLLBACK));
        assert_eq!(parse(&vec![0; MAX_BYTES + 1]), Err(INVALID));
        assert_eq!(
            parse(&encode(&vec![Value::Null; KEEP + 1]).unwrap()),
            Err(INVALID)
        );
        assert_eq!(parse(br#"[{"a":1,"a":2}]"#), Err(INVALID));
    }
}
