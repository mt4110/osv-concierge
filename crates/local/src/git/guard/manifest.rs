use super::{Change, Git, MAX_CHANGES, MAX_INPUT, Result};
use concierge_core::{digest::digest, guard::paths::private};
use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    str,
};

const INVALID: &str = "git_invalid_manifest";

#[derive(PartialEq)]
pub(super) struct Manifest {
    pub root: PathBuf,
    pub private_tracked: bool,
    pub root_context: bool,
    head: Vec<u8>,
    index: String,
    raw: Vec<u8>,
}

pub(super) struct Delta<'a> {
    pub number: usize,
    pub path: &'a [u8],
    pub change: Change,
    pub before: Option<Object<'a>>,
    pub after: Option<Object<'a>>,
}

#[derive(Clone, Copy)]
pub(super) enum Object<'a> {
    Blob(&'a str),
    Unsupported,
}

impl Manifest {
    pub(super) fn read(git: &Git<'_>) -> Result<Self> {
        let top = git.output(&["rev-parse", "--show-toplevel"], 16384)?;
        let root = Path::new(OsStr::from_bytes(top.strip_suffix(b"\n").ok_or(INVALID)?))
            .canonicalize()
            .map_err(|_| "git_root")?;
        let head = read_head(git)?;
        let listing = git.output(
            &[
                "ls-files",
                "--stage",
                "-z",
                "--no-abbrev",
                "--full-name",
                "--no-recurse-submodules",
                "--",
                ":/",
            ],
            4 * MAX_INPUT,
        )?;
        let (private_tracked, root_context) = context(&listing)?;
        let index = digest(&listing);
        drop(listing);

        let mut args = vec![
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
            "--no-relative",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--ignore-submodules=none",
            "--ita-invisible-in-index",
            "-O/dev/null",
        ];
        if !head.is_empty() {
            args.push(str::from_utf8(&head).map_err(|_| INVALID)?);
        }
        args.push("--");
        let raw = git.output(&args, MAX_INPUT)?;
        if read_head(git)? != head {
            return Err("git_snapshot_changed");
        }
        Ok(Self {
            root,
            private_tracked,
            root_context,
            head,
            index,
            raw,
        })
    }

    pub(super) fn check(&self, git: &Git<'_>) -> Result<()> {
        if *self != Self::read(git)? {
            return Err("git_snapshot_changed");
        }
        Ok(())
    }

    pub(super) fn changes(&self) -> Result<(Vec<Delta<'_>>, bool)> {
        parse(&self.raw)
    }
}

fn read_head(git: &Git<'_>) -> Result<Vec<u8>> {
    let mut bytes = git.output(&["rev-parse", "--revs-only", "HEAD"], 65)?;
    if bytes.is_empty() {
        // Empty history is valid only for an unborn symbolic branch.
        let target = git.output(&["symbolic-ref", "--quiet", "HEAD"], 4096)?;
        if !target.starts_with(b"refs/heads/") {
            return Err("git_head");
        }
    } else if bytes.pop() != Some(b'\n') || !valid_oid(&bytes) {
        return Err("git_head");
    }
    Ok(bytes)
}

fn context(listing: &[u8]) -> Result<(bool, bool)> {
    let mut excluded = false;
    let mut private_tracked = false;
    let mut dockerfile = false;
    if listing.is_empty() {
        return Ok((false, false));
    }
    let records = listing.strip_suffix(&[0]).ok_or(INVALID)?;
    for entry in records.split(|b| *b == 0) {
        let separator = entry.iter().position(|b| *b == b'\t').ok_or(INVALID)?;
        let header = &entry[..separator];
        let path = &entry[separator + 1..];
        if !header.ends_with(b" 0") {
            return Err("git_conflict");
        }
        private_tracked |= private(path);
        let top = path.split(|b| *b == b'/').next().ok_or(INVALID)?;
        if top.eq_ignore_ascii_case(b".dockerignore")
            || top.eq_ignore_ascii_case(b"Dockerfile.dockerignore")
            || top.eq_ignore_ascii_case(b".containerignore")
            || top.eq_ignore_ascii_case(b"Dockerfile") && path != b"Dockerfile"
        {
            excluded = true;
        }
        if path == b"Dockerfile"
            && (header.starts_with(b"100644 ") || header.starts_with(b"100755 "))
        {
            dockerfile = true;
        }
    }
    Ok((private_tracked, dockerfile && !excluded))
}

fn parse(raw: &[u8]) -> Result<(Vec<Delta<'_>>, bool)> {
    if raw.is_empty() {
        return Ok((Vec::new(), false));
    }
    let mut fields = raw.strip_suffix(&[0]).ok_or(INVALID)?.split(|b| *b == 0);
    let mut changes = Vec::new();
    let mut private_deleted = false;
    let mut number = 0;
    while let Some(header) = fields.next() {
        number += 1;
        let path = fields.next().filter(|p| !p.is_empty()).ok_or(INVALID)?;
        let mut parts = str::from_utf8(header)
            .map_err(|_| INVALID)?
            .strip_prefix(':')
            .ok_or(INVALID)?
            .split(' ');
        let (Some(old), Some(new), Some(a), Some(b), Some(status), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(INVALID);
        };
        if status == "U" {
            return Err("git_conflict");
        }
        if private(path) {
            // Only the new index controls the private-path stop. Neither side
            // is ever forwarded to the blob reader, including on deletion.
            private_deleted |= status == "D";
            continue;
        }
        let before = object(old, a)?;
        let after = object(new, b)?;
        let change = match (status, before, after) {
            ("A", None, Some(_)) => Change::Added,
            ("D", Some(_), None) => Change::Removed,
            ("M" | "T", Some(_), Some(_)) => Change::Modified,
            _ => return Err(INVALID),
        };
        if changes.len() >= MAX_CHANGES {
            return Err("git_change_limit");
        }
        changes.push(Delta {
            number,
            path,
            change,
            before,
            after,
        });
    }
    changes.sort_unstable_by(|a, b| a.path.cmp(b.path));
    if changes.windows(2).any(|pair| pair[0].path == pair[1].path) {
        return Err(INVALID);
    }
    Ok((changes, private_deleted))
}

fn valid_oid(bytes: &[u8]) -> bool {
    matches!(bytes.len(), 40 | 64)
        && bytes
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn object<'a>(mode: &str, oid: &'a str) -> Result<Option<Object<'a>>> {
    if !valid_oid(oid.as_bytes()) {
        return Err(INVALID);
    }
    let absent = oid.bytes().all(|b| b == b'0');
    match (mode, absent) {
        ("000000", true) => Ok(None),
        ("100644" | "100755", false) => Ok(Some(Object::Blob(oid))),
        ("120000" | "160000", false) => Ok(Some(Object::Unsupported)),
        _ => Err(INVALID),
    }
}
