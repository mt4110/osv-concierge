//! Freeze a bounded regular file. Scanners see the private copy only.
use super::Issue;
use crate::guard::{store, trust};
use concierge_core::{digest::artifact_id, guard::paths};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub(super) struct Frozen {
    pub source: PathBuf,
    pub copy: PathBuf,
    pub sha: [u8; 32],
    original: Metadata,
    changed: &'static str,
}
type Result<T> = std::result::Result<T, Issue>;

fn same(a: &Metadata, b: &Metadata) -> bool {
    (
        a.dev(),
        a.ino(),
        a.len(),
        a.mtime(),
        a.mtime_nsec(),
        a.ctime(),
        a.ctime_nsec(),
    ) == (
        b.dev(),
        b.ino(),
        b.len(),
        b.mtime(),
        b.mtime_nsec(),
        b.ctime(),
        b.ctime_nsec(),
    ) && b.is_file()
        && b.nlink() == 1
}

impl Frozen {
    pub fn create(source: &Path, copy: PathBuf, max: u64, bad: &'static str) -> Result<Self> {
        Self::freeze(
            source,
            copy,
            max,
            bad,
            "image_private_input",
            "image_input_changed",
        )
    }
    pub fn artifact(source: &Path, copy: PathBuf, max: u64) -> Result<Self> {
        Self::freeze(
            source,
            copy,
            max,
            "artifact_input_invalid",
            "artifact_private_input",
            "artifact_input_changed",
        )
    }
    pub fn guest(source: &Path, copy: PathBuf, max: u64) -> Result<Self> {
        Self::freeze(
            source,
            copy,
            max,
            "guest_capture_invalid",
            "guest_private_input",
            "guest_capture_changed",
        )
    }
    pub(super) fn freeze(
        source: &Path,
        copy: PathBuf,
        max: u64,
        bad: &'static str,
        blocked: &'static str,
        changed: &'static str,
    ) -> Result<Self> {
        let invalid = Issue::Error(bad);
        let private = |p: &Path| paths::private(p.as_os_str().as_bytes());
        let name = source.file_name().and_then(|s| s.to_str()).ok_or(invalid)?;
        let parent = source
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if private(source) {
            return Err(Issue::Missing(blocked));
        }
        let canonical = parent.canonicalize().map_err(|_| invalid)?;
        if private(&canonical) {
            return Err(Issue::Missing(blocked));
        }
        let dir = store::bundle(&canonical).map_err(|_| invalid)?;
        let (mut file, _) =
            crate::files::open_regular(&dir, name, max, bad).map_err(|_| invalid)?;
        let original = file.metadata().map_err(|_| invalid)?;
        let mut writer = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o400)
            .open(&copy)
            .map_err(|_| Issue::Error("temp_write_failed"))?;
        let mut reader = (&mut file).take(max + 1);
        let mut sha = Sha256::new();
        let mut buf = vec![0; 128 * 1024];
        let mut length = 0;
        loop {
            let n = reader.read(&mut buf).map_err(|_| invalid)?;
            if n == 0 {
                break;
            }
            writer
                .write_all(&buf[..n])
                .map_err(|_| Issue::Error("temp_write_failed"))?;
            sha.update(&buf[..n]);
            length += n as u64;
        }
        if length == 0
            || length != original.len()
            || length > max
            || !same(&original, &file.metadata().map_err(|_| invalid)?)
        {
            return Err(invalid);
        }
        let snapshot = Self {
            source: source.to_owned(),
            copy,
            original,
            changed,
            sha: sha.finalize().into(),
        };
        snapshot.recheck()?;
        Ok(snapshot)
    }
    pub fn recheck(&self) -> Result<()> {
        let current =
            std::fs::symlink_metadata(&self.source).map_err(|_| Issue::Error(self.changed))?;
        if !same(&self.original, &current) {
            return Err(Issue::Error(self.changed));
        }
        Ok(())
    }
    pub fn digest(&self) -> String {
        artifact_id(&self.sha)
    }
    pub fn read(&self) -> Result<File> {
        File::open(&self.copy).map_err(|_| Issue::Error(self.changed))
    }
}

// The scanner's private temporary mounts must remain outside the checkout.
pub(super) fn temp(root: &Path) -> Result<tempfile::TempDir> {
    trust::temp(root)
}
