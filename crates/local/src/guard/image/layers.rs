//! Parse verified layer members without extracting image paths, then classify
//! candidate contents by whether a file identity survives the overlay.
mod names;
mod overlay;

use super::{Issue, Result, archive::Saved, input::Frozen, secret_batch::Batch};
use concierge_core::{
    digest::artifact_id,
    guard::{
        image::{SecretFinding, SecretSource, Secrets},
        paths,
    },
};
use flate2::read::MultiGzDecoder;
use names::Names;
use overlay::{Layer, Node, Overlay};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{self, BufRead, BufReader, Read},
    path::Path,
};
use zeroize::Zeroizing;

const BAD: Issue = Issue::Error("image_layer_invalid");
const LIMIT: Issue = Issue::Missing("image_layer_limit");
const UNSUPPORTED: Issue = Issue::Missing("image_layer_unsupported");
const MAX_EXPANDED: u64 = 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;
const MAX_PATH_BYTES: usize = 16 * 1024 * 1024;

struct Blob {
    layer: usize,
    skipped: bool,
}

type Inspection = (Secrets, Option<&'static str>);

pub(super) fn inspect(
    root: &Path,
    exe: &Path,
    snapshot: &Frozen,
    saved: &Saved,
    approval: impl FnOnce() -> Result<()>,
) -> Result<(Inspection, Inspection)> {
    let mut file = snapshot.read()?;
    let mut collector = Collector {
        batch: Batch::new(root)?,
        staged: Vec::new(),
        blobs: Vec::new(),
        entries: 0,
        path_bytes: 0,
    };
    let mut overlay = Overlay::default();
    let mut expanded = MAX_EXPANDED;
    for (i, (entry, diff_id)) in saved.layers.iter().zip(&saved.diff_ids).enumerate() {
        let mut reader = BufReader::new(entry.reader(&mut file)?);
        let magic = reader.fill_buf().map_err(|_| BAD)?;
        let layer = if magic.starts_with(&[0x1f, 0x8b]) {
            collector.read_layer(MultiGzDecoder::new(reader), &mut expanded, diff_id, i + 1)?
        } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            return Err(UNSUPPORTED);
        } else {
            collector.read_layer(reader, &mut expanded, diff_id, i + 1)?
        };
        overlay.apply(layer)?;
    }
    let active = overlay.surviving();
    let mut reports = [Secrets::default(), Secrets::default()];
    let scope = |id| usize::from(!active.contains(&id));
    // Count skipped objects even if the scanner had no eligible text.
    for (id, blob) in collector.blobs.iter().enumerate() {
        if blob.skipped {
            reports[scope(id)].skipped += 1;
        }
    }
    for id in &collector.staged {
        reports[scope(*id)].scanned += 1;
    }
    approval()?;
    for hit in collector.batch.scan(root, exe)? {
        let id = collector.staged[hit.index];
        reports[scope(id)].findings.push(SecretFinding {
            rule: hit.rule,
            source: SecretSource::Filesystem,
            layer: Some(collector.blobs[id].layer),
            occurrence: id + 1,
            line: hit.line,
        });
    }
    let assess = |s: Secrets| {
        let gap = (s.skipped != 0).then_some("image_secret_scan_incomplete");
        (s, gap)
    };
    let [final_state, historical] = reports;
    Ok((assess(final_state), assess(historical)))
}

struct Collector {
    batch: Batch,
    staged: Vec<usize>,
    blobs: Vec<Blob>,
    entries: usize,
    path_bytes: usize,
}

impl Collector {
    fn read_layer(
        &mut self,
        source: impl Read,
        remaining: &mut u64,
        diff_id: &str,
        layer_number: usize,
    ) -> Result<Layer> {
        let mut layer = Layer::default();
        let mut unique = BTreeSet::new();
        let mut reader = Checked {
            source,
            remaining,
            hash: Sha256::new(),
            limit: false,
        };
        let result = (|| {
            let mut tar = tar::Archive::new(&mut reader);
            let mut names = Names::default();
            for entry in tar.entries().map_err(|_| BAD)?.raw(true) {
                let mut entry = entry.map_err(|_| BAD)?;
                self.entries += 1;
                if self.entries > MAX_ENTRIES {
                    return Err(LIMIT);
                }
                if names.extension(&mut entry)? {
                    continue;
                }
                let (overridden_path, overridden_link) = names.take();
                let kind = entry.header().entry_type();
                let pathname = entry.path_bytes();
                let path = normalize(
                    overridden_path.as_deref().unwrap_or(&pathname),
                    kind.is_dir(),
                )?;
                self.path_bytes += path.len();
                if self.path_bytes > MAX_PATH_BYTES {
                    return Err(LIMIT);
                }
                if path.is_empty() {
                    if entry.size() != 0 {
                        return Err(BAD);
                    }
                    continue;
                }
                if !unique.insert(path.clone()) {
                    return Err(BAD);
                }
                if overridden_link.is_some() && !kind.is_hard_link() && !kind.is_symlink() {
                    return Err(BAD);
                }
                let (dir, name) = split(&path);
                if let Some(deleted) = name.strip_prefix(b".wh.") {
                    if !kind.is_file() || entry.size() != 0 {
                        return Err(UNSUPPORTED);
                    }
                    if deleted == b".wh..opq" {
                        layer.opaque.push(dir.to_vec());
                    } else {
                        if matches!(deleted, b"" | b"." | b"..") || deleted.starts_with(b".wh.") {
                            return Err(BAD);
                        }
                        let mut removed = dir.to_vec();
                        if !removed.is_empty() {
                            removed.push(b'/');
                        }
                        removed.extend_from_slice(deleted);
                        layer.removed.push(removed);
                    }
                    continue;
                }
                let change = if kind.is_file() {
                    let id = self.blobs.len();
                    let size = entry.size();
                    let mut skipped = size != 0;
                    if size != 0 && !paths::private(&path) && self.batch.accepts(size) {
                        let mut raw = Zeroizing::new(Vec::with_capacity(size as usize));
                        entry.read_to_end(&mut raw).map_err(|_| BAD)?;
                        if raw.len() as u64 != size {
                            return Err(BAD);
                        }
                        if self.batch.add(&raw)?.is_some() {
                            self.staged.push(id);
                            skipped = false;
                        }
                    }
                    self.blobs.push(Blob {
                        layer: layer_number,
                        skipped,
                    });
                    Node::File(id)
                } else if entry.size() != 0 {
                    return Err(UNSUPPORTED);
                } else if kind.is_dir() {
                    Node::Directory
                } else if kind.is_hard_link() {
                    let header_target = entry.link_name_bytes();
                    let target = overridden_link
                        .as_deref()
                        .or(header_target.as_deref())
                        .ok_or(BAD)?;
                    let to = normalize(target, false)?;
                    self.path_bytes += to.len();
                    if self.path_bytes > MAX_PATH_BYTES {
                        return Err(LIMIT);
                    }
                    // Only the conventional case with earlier same-layer data
                    // has uniform semantics across extractors.
                    let Some(&node @ Node::File(_)) = layer.entries.get(&to) else {
                        return Err(UNSUPPORTED);
                    };
                    node
                } else if kind.is_symlink()
                    || kind.is_fifo()
                    || kind.is_character_special()
                    || kind.is_block_special()
                {
                    Node::Other
                } else {
                    return Err(UNSUPPORTED);
                };
                layer.entries.insert(path, change);
            }
            if names.pending() {
                return Err(BAD);
            }
            // tar stops after the first zero header. Reject another archive or
            // other non-padding bytes that would make layer replay ambiguous.
            let mut tail = [0u8; 8192];
            let mut padding = 0u64;
            loop {
                let n = reader.read(&mut tail).map_err(|_| BAD)?;
                if n == 0 {
                    break;
                }
                padding += n as u64;
                if tail[..n].iter().any(|b| *b != 0) {
                    return Err(BAD);
                }
            }
            if padding < 512 || !padding.is_multiple_of(512) {
                return Err(BAD);
            }
            Ok(())
        })();
        if reader.limit {
            return Err(LIMIT);
        }
        result?;
        if artifact_id(&reader.hash.finalize().into()) != diff_id {
            return Err(BAD);
        }
        Ok(layer)
    }
}

fn normalize(mut path: &[u8], directory: bool) -> Result<Vec<u8>> {
    while let Some(stripped) = path.strip_prefix(b"./") {
        path = stripped;
    }
    if directory && matches!(path, b"." | b"") {
        return Ok(Vec::new());
    }
    if directory {
        path = path.strip_suffix(b"/").unwrap_or(path);
    }
    if path.len() > 1024
        || path.contains(&0)
        || path
            .split(|b| *b == b'/')
            .any(|p| matches!(p, b"" | b"." | b".."))
    {
        return Err(BAD);
    }
    Ok(path.to_vec())
}

fn split(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|b| *b == b'/') {
        Some(index) => (&path[..index], &path[index + 1..]),
        None => (&[], path),
    }
}

struct Checked<'a, R> {
    source: R,
    remaining: &'a mut u64,
    hash: Sha256,
    limit: bool,
}

impl<R: Read> Read for Checked<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bound = buf.len().min(self.remaining.saturating_add(1) as usize);
        let n = self.source.read(&mut buf[..bound])?;
        if n as u64 > *self.remaining {
            self.limit = true;
            return Err(io::Error::other("layer expanded size"));
        }
        *self.remaining -= n as u64;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}
