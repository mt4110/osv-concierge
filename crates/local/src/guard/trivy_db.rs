//! Verify the official schema-2 OCI DB layer before allowing Trivy to read it.
use super::{Issue, Tool, admission::Admission, snapshot::Frozen, trust, utc::timestamp};
use concierge_core::{digest::valid_digest, guard::image::Database, read_json};
use flate2::bufread::GzDecoder;
use std::{
    fs::{self, OpenOptions},
    io::{self, BufReader, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const INVALID: Issue = Issue::Error("image_db_invalid");
type Result<T> = std::result::Result<T, Issue>;
const DAY: u64 = 86400;
const MAX_DB: u64 = 3 * 1024 * 1024 * 1024;
pub(super) const MAX_PACKED: u64 = 512 * 1024 * 1024;
const MAX_METADATA: u64 = 4096;

/// Keep the source pin alive through sibling checks, including image layers.
pub(super) struct Bound {
    pub metadata: Database,
    source: Frozen,
    started: u64,
}

impl Bound {
    pub fn open(input: &Path, file: &Path, pin: &str) -> Result<Self> {
        let started = trust::now()?;
        let source = Frozen::create(
            file,
            input.join("feed.tar.gz"),
            MAX_PACKED,
            "image_db_invalid",
        )?;
        let metadata = prepare(&source, pin, &input.join("cache"))?;
        if started < metadata.updated_at {
            return Err(Issue::Missing("image_db_clock_error"));
        }
        Ok(Self {
            metadata,
            source,
            started,
        })
    }

    pub fn finish(&self, root: &Path, admission: &Admission) -> Result<Option<&'static str>> {
        self.source.recheck()?;
        let approval = admission.recheck(&Admission::read(root), Tool::Docker);
        verdict(&self.metadata, self.started, trust::now()?, approval)
    }
}

fn verdict(
    db: &Database,
    started: u64,
    now: u64,
    approval: Result<()>,
) -> Result<Option<&'static str>> {
    if now < started {
        return Err(Issue::Error("clock_error"));
    }
    match approval {
        Ok(()) => Ok(gap(db, now)),
        Err(Issue::Missing("approval_expired")) => Ok(Some("approval_expired")),
        Err(issue) => Err(issue),
    }
}

fn prepare(pack: &Frozen, pin: &str, cache: &Path) -> Result<Database> {
    if !valid_digest(pin) || pack.digest() != pin {
        return Err(Issue::Error("image_db_digest_mismatch"));
    }
    let path = cache.join("db");
    fs::create_dir_all(&path).map_err(|_| Issue::Error("temp_write_failed"))?;
    let decoder = GzDecoder::new(BufReader::new(pack.read()?));
    let mut archive = tar::Archive::new(decoder);
    let mut got_db = false;
    let mut metadata = None;
    for member in archive.entries().map_err(|_| INVALID)?.raw(true) {
        let mut member = member.map_err(|_| INVALID)?;
        if !member.header().entry_type().is_file() || member.size() == 0 {
            return Err(INVALID);
        }
        let size = member.size();
        let filename = match member.path_bytes().as_ref() {
            b"metadata.json" if size <= MAX_METADATA && metadata.is_none() => "metadata.json",
            b"trivy.db" if size <= MAX_DB && !got_db => "trivy.db",
            _ => return Err(INVALID),
        };
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o400)
            .open(path.join(filename))
            .map_err(|_| Issue::Error("temp_write_failed"))?;
        if filename == "metadata.json" {
            let mut bytes = Vec::new();
            if member.read_to_end(&mut bytes).map_err(|_| INVALID)? as u64 != size {
                return Err(INVALID);
            }
            metadata = Some(parse_metadata(&bytes, pin)?);
            io::copy(&mut bytes.as_slice(), &mut out)
                .map_err(|_| Issue::Error("temp_write_failed"))?;
        } else {
            if io::copy(&mut member, &mut out).map_err(|_| INVALID)? != size {
                return Err(INVALID);
            }
            got_db = true;
        }
    }
    // Read through the gzip trailer, including its checksum. Only tar padding
    // may remain after the archive terminator.
    let mut decoder = archive.into_inner();
    let mut tail = Vec::new();
    if (&mut decoder)
        .take(64 * 1024 + 1)
        .read_to_end(&mut tail)
        .map_err(|_| INVALID)?
        > 64 * 1024
        || tail.into_iter().any(|b| b != 0)
        || !got_db
    {
        return Err(INVALID);
    }
    metadata.ok_or(INVALID)
}

fn parse_metadata(bytes: &[u8], pin: &str) -> Result<Database> {
    let value = read_json(bytes).map_err(|_| INVALID)?;
    if value["Version"] != 2 {
        return Err(INVALID);
    }
    let updated_at = value["UpdatedAt"]
        .as_str()
        .and_then(timestamp)
        .ok_or(INVALID)?;
    let next = value["NextUpdate"]
        .as_str()
        .and_then(timestamp)
        .filter(|&s| s >= updated_at)
        .ok_or(INVALID)?;
    Ok(Database {
        sha256: pin.to_owned(),
        updated_at,
        expires_at: next.min(updated_at + DAY),
    })
}

pub(super) fn gap(db: &Database, now: u64) -> Option<&'static str> {
    if now < db.updated_at {
        Some("image_db_clock_error")
    } else if now >= db.expires_at {
        Some("image_db_stale")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn final_decision_observes_expiry_rollback_and_retirement() {
        let db = Database {
            sha256: "test".into(),
            updated_at: 10,
            expires_at: 30,
        };
        assert!(matches!(verdict(&db, 20, 29, Ok(())), Ok(None)));
        assert!(matches!(
            verdict(&db, 20, 30, Ok(())),
            Ok(Some("image_db_stale"))
        ));
        assert!(matches!(
            verdict(&db, 20, 19, Ok(())),
            Err(Issue::Error("clock_error"))
        ));
        assert!(matches!(
            verdict(&db, 20, 25, Err(Issue::Missing("approval_expired"))),
            Ok(Some("approval_expired"))
        ));
        assert!(matches!(
            verdict(&db, 20, 25, Err(Issue::Missing("tool_retired"))),
            Err(Issue::Missing("tool_retired"))
        ));
    }

    #[test]
    fn age_is_from_upstream_build_and_deadline_is_exclusive() {
        let db=parse_metadata(br#"{"Version":2,"UpdatedAt":"2024-02-29T00:00:00.123Z","NextUpdate":"2024-03-01T05:00:00Z","DownloadedAt":"2026-01-01T00:00:00Z"}"#,"pin").unwrap();
        assert_eq!(db.updated_at, 1709164800);
        assert_eq!(gap(&db, db.updated_at - 1), Some("image_db_clock_error"));
        assert_eq!(gap(&db, db.updated_at + DAY - 1), None);
        assert_eq!(gap(&db, db.updated_at + DAY), Some("image_db_stale"));
        for bad in [
            "2023-02-29T00:00:00Z",
            "2024-02-29T25:00:00Z",
            "2024-02-29T00:00:00+00:00",
            "2024-02-29T00:00:00.Z",
        ] {
            assert_eq!(timestamp(bad), None);
        }
    }
}
