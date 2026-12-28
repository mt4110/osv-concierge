//! Repack regular files under a fixed application prefix. Never unpack npm output to disk.
use super::super::bundle::{Snapshot, append};
use concierge_core::{MAX_INPUT, update::proof::Job};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    path::Path,
};

pub(super) fn safe(path: &str) -> bool {
    path.split('/')
        .all(|part| !matches!(part, "" | "." | "..") && !part.starts_with(".wh."))
}

// Compare content and names, independent of directory metadata and tar ordering.
pub(super) fn fingerprint(files: &BTreeMap<String, Vec<u8>>) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"osv-concierge/npm-files/v1\0");
    for (path, bytes) in files {
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path.as_bytes());
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    concierge_core::digest::artifact_id(&hash.finalize().into())
}

pub(super) fn installed(bytes: &[u8]) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let bad = || io::Error::other("unsafe or oversized installed file tree");
    let mut files = BTreeMap::new();
    let mut left = MAX_INPUT;
    for entry in tar::Archive::new(bytes).entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_dir() {
            continue;
        }
        let path = entry.path()?.to_str().ok_or_else(bad)?.to_owned();
        if !entry.header().entry_type().is_file()
            || !safe(&path)
            || !path.starts_with("node_modules/")
            || files.len() >= 8192
        {
            return Err(bad());
        }
        left = left.checked_sub(entry.size()).ok_or_else(bad)?;
        let mut content = Vec::new();
        entry.read_to_end(&mut content)?;
        if files.insert(path, content).is_some() {
            return Err(bad());
        }
    }
    Ok(files)
}

pub(super) fn assemble(
    snapshot: &Snapshot,
    job: &Job<'_>,
    modules: &[u8],
) -> Result<Vec<u8>, String> {
    let files = installed(modules).map_err(|e| e.to_string())?;
    job.check_installed(&files)?;
    let mut tar = tar::Builder::new(Vec::new());
    let root = Path::new("opt/concierge");
    for (path, input) in &snapshot.0 {
        if path.starts_with("vendor/npm") {
            continue;
        }
        if !path.to_str().is_some_and(safe) {
            return Err("invalid application path".into());
        }
        let bytes = if path == Path::new("package-lock.json") {
            job.lockfile
        } else {
            &input.bytes
        };
        append(&mut tar, &root.join(path), bytes, input.mode).map_err(|e| e.to_string())?;
    }
    for (path, bytes) in files {
        append(&mut tar, &root.join(path), &bytes, 0o644).map_err(|e| e.to_string())?;
    }
    tar.into_inner().map_err(|e| e.to_string())
}
