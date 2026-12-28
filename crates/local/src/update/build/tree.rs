//! Inspect the final WORKDIR across layers without unpacking files on the host.
//! Reject ambiguous paths, links and removals affecting this subtree.
use super::layer::safe;
use crate::{
    files::Input,
    update::bundle::{Snapshot, archive_digest},
};
use concierge_core::{digest::digest, update::proof::Expected};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
};

pub(super) struct Tree {
    root: PathBuf,
    files: BTreeMap<PathBuf, Input>,
    left: u64,
    app_left: u64,
    count: usize,
}

impl Tree {
    pub fn new(root: &str) -> Result<Self, String> {
        let relative = root
            .strip_prefix('/')
            .filter(|s| safe(s))
            .ok_or("expected absolute, non-root WORKDIR")?;
        Ok(Self {
            root: relative.into(),
            files: BTreeMap::new(),
            left: 1024 * 1024 * 1024,
            app_left: 128 * 1024 * 1024,
            count: 0,
        })
    }

    pub fn apply(&mut self, blob: &[u8], kind: &str, diff: &str) -> Result<(), String> {
        let mut raw = Vec::new();
        let limit = self.left.min(384 * 1024 * 1024);
        let bytes = match kind {
            "application/vnd.oci.image.layer.v1.tar" => blob,
            "application/vnd.oci.image.layer.v1.tar+gzip" => {
                flate2::read::MultiGzDecoder::new(blob)
                    .take(limit + 1)
                    .read_to_end(&mut raw)
                    .map_err(|_| "invalid gzip layer")?;
                &raw
            }
            _ => return Err("unsupported Dockerfile layer format".into()),
        };
        if bytes.len() as u64 > limit || digest(bytes) != diff {
            return Err("oversized or mismatched layer".into());
        }
        self.left -= bytes.len() as u64;
        let mut seen = BTreeSet::new();
        let mut tar = tar::Archive::new(std::io::Cursor::new(bytes));
        let bad = || "invalid Dockerfile filesystem layer";
        for item in tar.entries_with_seek().map_err(|_| bad())? {
            self.count += 1;
            if self.count > 200_000 {
                return Err("too many layer entries".into());
            }
            let mut entry = item.map_err(|_| bad())?;
            let path = entry.path().map_err(|_| bad())?;
            let path = path.strip_prefix(".").unwrap_or(&path);
            if path
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err(bad().into());
            }
            let ty = entry.header().entry_type();
            if let (Some(parent), Some(name)) =
                (path.parent(), path.file_name().and_then(|n| n.to_str()))
                && let Some(removed) = name.strip_prefix(".wh.")
                && (parent.starts_with(&self.root)
                    || self.root.starts_with(parent.join(removed))
                    || (removed == ".wh..opq" && self.root.starts_with(parent)))
            {
                return Err("whiteout affects application".into());
            }
            if self.root.starts_with(path) {
                if !ty.is_dir() {
                    return Err("unsafe WORKDIR ancestor".into());
                }
                continue;
            }
            let Ok(rel) = path.strip_prefix(&self.root) else {
                continue;
            };
            let rel = rel.to_owned();
            if !rel.to_str().is_some_and(safe)
                || !seen.insert(rel.clone())
                || rel.ancestors().skip(1).any(|p| self.files.contains_key(p))
            {
                return Err(bad().into());
            }
            if ty.is_dir() {
                if self.files.contains_key(&rel) {
                    return Err(bad().into());
                }
                continue;
            }
            if !ty.is_file() || rel.starts_with("vendor/npm") || self.files.len() >= 12288 {
                return Err("unexpected link, cache or special file in WORKDIR".into());
            }
            self.app_left = self
                .app_left
                .checked_sub(entry.size())
                .ok_or("oversized application")?;
            let mode = entry.header().mode().map_err(|_| bad())? & 0o7777;
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).map_err(|_| bad())?;
            self.files.insert(rel, Input { bytes, mode });
        }
        Ok(())
    }

    pub fn verify(self, expected: Expected<'_>) -> Result<(), String> {
        let mut source = BTreeMap::new();
        let mut modules = BTreeMap::new();
        for (name, input) in self.files {
            if name.starts_with("node_modules") {
                modules.insert(
                    name.to_str().ok_or("bad module path")?.to_string(),
                    input.bytes,
                );
            } else {
                source.insert(name, input);
            }
        }
        if !source.contains_key(Path::new("package-lock.json")) {
            return Err("Dockerfile omitted lockfile".into());
        }
        if expected.image.installed_sha256.as_ref() != Some(&super::layer::fingerprint(&modules)) {
            return Err("installed files differ from isolated npm installation".into());
        }
        let snapshot = Snapshot(source);
        let mut file = snapshot
            .test_archive(snapshot.lockfile())
            .map_err(|e| e.to_string())?;
        let source = archive_digest(&mut file).map_err(|e| e.to_string())?;
        expected.verify(snapshot.lockfile(), &source, &modules)
    }
}
