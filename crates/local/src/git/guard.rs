//! A bounded, staged-only view for guard. Keep the object data in memory and
//! never use a worktree file as a fallback for a missing object.
mod manifest;
mod objects;
mod process;
#[cfg(test)]
mod tests;

use super::{CONFIG_NAMES, LOCK_NAMES, TOTAL_BLOBS};
use concierge_core::{
    MAX_INPUT,
    staged::{Change, Report},
};
use manifest::{Delta, Manifest};
use objects::Objects;
use process::Git;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, &'static str>;

const MAX_CHANGES: usize = 4096;
const OTHER_BLOBS: u64 = 64 * 1024 * 1024;

pub struct Snapshot {
    pub entries: Vec<Entry>,
    pub private_tracked: bool,
    /// A private path was removed, even if there are no ordinary changes.
    pub private_deleted: bool,
    /// Only describes the selected index. The caller must also establish
    /// that the intended build context is the repository root.
    pub root_context: bool,
    pub root: PathBuf,
    identity: Manifest,
}

pub struct Entry {
    /// One-based ordinal in the unfiltered Git diff, including private paths.
    pub number: usize,
    pub path: Vec<u8>,
    pub after: Option<Vec<u8>>,
    pub kind: Kind,
    pub npm: Option<Result<Report>>,
    pub error: Option<&'static str>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Kind {
    File,
    Deleted,
    Unsupported,
}

pub fn capture(dir: &Path) -> Result<Snapshot> {
    capture_from(&Git::new(dir))
}

fn capture_from(git: &Git<'_>) -> Result<Snapshot> {
    let identity = Manifest::read(git)?;
    let (changes, private_deleted) = identity.changes()?;
    let entries = if changes.is_empty() {
        Vec::new()
    } else {
        git.exchange(&["cat-file", "--batch-command"], |input, output| {
            let mut objects = Objects::new(input, output);
            changes
                .into_iter()
                .map(|delta| collect(delta, &mut objects))
                .collect()
        })?
    };
    identity.check(git)?;
    Ok(Snapshot {
        private_tracked: identity.private_tracked,
        private_deleted,
        root_context: identity.root_context,
        root: identity.root.clone(),
        entries,
        identity,
    })
}

impl Snapshot {
    /// Call again immediately before publishing a decision.
    pub fn verify(&self, dir: &Path) -> Result<()> {
        self.identity.check(&Git::new(dir))
    }
}

fn collect(delta: Delta<'_>, objects: &mut Objects) -> Result<Entry> {
    let basename = delta.path.rsplit(|b| *b == b'/').next().unwrap_or_default();
    let lock = LOCK_NAMES.iter().any(|s| basename == s.as_bytes());
    let config = CONFIG_NAMES.iter().any(|s| basename == s.as_bytes());
    let mut error = None;
    let before = if lock {
        objects.read(delta.before, true, &mut error)?
    } else {
        None
    };
    let after = objects.read(delta.after, lock, &mut error)?;
    let kind = match (&after, delta.change) {
        (_, Change::Removed) => Kind::Deleted,
        (Some(_), _) => Kind::File,
        _ => Kind::Unsupported,
    };
    let npm = if lock {
        // A missing side is legitimate only for an addition or removal.
        let valid =
            before.is_some() == delta.before.is_some() && after.is_some() == delta.after.is_some();
        let mut report = Report::default();
        Some(
            if valid
                && report
                    .add_lockfile(
                        delta.path,
                        delta.change,
                        before.as_deref(),
                        after.as_deref(),
                    )
                    .is_ok()
            {
                Ok(report)
            } else {
                Err("npm_invalid_lock")
            },
        )
    } else if config {
        let mut report = Report::default();
        report.add_configuration(delta.path, delta.change);
        Some(Ok(report))
    } else {
        None
    };
    Ok(Entry {
        number: delta.number,
        path: delta.path.to_vec(),
        after,
        kind,
        npm,
        error,
    })
}
