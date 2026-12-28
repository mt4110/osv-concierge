//! Inspect the staged Git objects by object ID without opening working-tree files.
mod command;
#[cfg(unix)]
pub mod guard;
#[cfg(unix)]
mod install;
use command::{git, run};
use concierge_core::{
    MAX_INPUT,
    staged::{Change, Report},
};
#[cfg(unix)]
pub use install::install;
use std::path::Path;

#[cfg(not(unix))]
pub fn install(_: &Path) -> Result<std::path::PathBuf, String> {
    Err("automatic hook installation requires Unix; add 'osv-concierge pre-commit' to your existing hook".into())
}

const LOCK_NAMES: &[&str] = &["package-lock.json", "npm-shrinkwrap.json"];
const CONFIG_NAMES: &[&str] = &[".npmrc", ".gitignore", ".gitattributes", "osv-scanner.toml"];
const TOTAL_BLOBS: u64 = 4 * MAX_INPUT;

struct Entry<'a> {
    path: &'a [u8],
    before: Option<&'a str>,
    after: Option<&'a str>,
    change: Change,
}

pub fn inspect(dir: &Path) -> Result<Report, String> {
    let mut diff = git(dir, "diff");
    diff.args([
        "--cached",
        "--raw",
        "-z",
        "--no-abbrev",
        "--no-renames",
        "--no-relative",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=none",
        "--ita-invisible-in-index",
        "--",
    ]);
    for name in LOCK_NAMES.iter().chain(CONFIG_NAMES) {
        diff.arg(format!(":(top,glob)**/{name}"));
    }

    let raw = run(diff, "git diff --cached", MAX_INPUT)?;
    let mut entries = parse(&raw)?;
    entries.sort_unstable_by(|a, b| a.path.cmp(b.path));
    let mut report = Report::default();
    let mut remaining = TOTAL_BLOBS;
    for entry in entries {
        let basename = entry.path.rsplit(|&b| b == b'/').next().unwrap_or_default();
        if LOCK_NAMES.iter().any(|name| name.as_bytes() == basename) {
            let before = read_blob(dir, entry.before, &mut remaining)?;
            let after = read_blob(dir, entry.after, &mut remaining)?;
            report.add_lockfile(
                entry.path,
                entry.change,
                before.as_deref(),
                after.as_deref(),
            )?;
        } else if CONFIG_NAMES.iter().any(|name| name.as_bytes() == basename) {
            report.add_configuration(entry.path, entry.change);
        }
    }
    Ok(report)
}

fn parse(bytes: &[u8]) -> Result<Vec<Entry<'_>>, String> {
    let malformed = || "invalid raw staged Git diff".to_owned();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let Some(bytes) = bytes.strip_suffix(&[0]) else {
        return Err(malformed());
    };
    let mut fields = bytes.split(|&b| b == 0);
    let mut entries = Vec::new();
    while let Some(header) = fields.next() {
        let path = fields
            .next()
            .filter(|path| !path.is_empty())
            .ok_or_else(malformed)?;
        let header = std::str::from_utf8(header).map_err(|_| malformed())?;
        let items: Vec<_> = header
            .strip_prefix(':')
            .ok_or_else(malformed)?
            .split(' ')
            .collect();
        let [old_mode, new_mode, old_oid, new_oid, status] = items.as_slice() else {
            return Err(malformed());
        };
        let label = || entry_label(path);
        let change = match *status {
            "A" => Change::Added,
            "D" => Change::Removed,
            "M" | "T" => Change::Modified,
            "U" => return Err(format!("{}: unresolved Git index entry", label())),
            _ => return Err(malformed()),
        };
        let basename = path.rsplit(|&b| b == b'/').next().ok_or_else(malformed)?;
        let is_lock = LOCK_NAMES.iter().any(|name| name.as_bytes() == basename);
        let (before, after) = if is_lock {
            let before =
                blob_oid(old_mode, old_oid).map_err(|e| format!("{} in HEAD: {e}", label()))?;
            let after =
                blob_oid(new_mode, new_oid).map_err(|e| format!("{} in index: {e}", label()))?;
            match (change, before, after) {
                (Change::Added, None, Some(_))
                | (Change::Removed, Some(_), None)
                | (Change::Modified, Some(_), Some(_)) => {}
                _ => return Err(malformed()),
            }
            (before, after)
        } else {
            (None, None)
        };
        entries.push(Entry {
            path,
            before,
            after,
            change,
        });
    }
    Ok(entries)
}

fn blob_oid<'a>(mode: &str, oid: &'a str) -> Result<Option<&'a str>, &'static str> {
    if !matches!(oid.len(), 40 | 64)
        || !oid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("invalid Git object ID");
    }
    let absent = oid.bytes().all(|b| b == b'0');
    match mode {
        "000000" if absent => Ok(None),
        "100644" | "100755" if !absent => Ok(Some(oid)),
        "120000" => Err("lockfile is a symbolic link"),
        "160000" => Err("lockfile is a submodule"),
        _ => Err("invalid or unsupported Git file mode"),
    }
}

fn entry_label(path: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(path))
}

fn read_blob(
    dir: &Path,
    oid: Option<&str>,
    remaining: &mut u64,
) -> Result<Option<Vec<u8>>, String> {
    let Some(oid) = oid else {
        return Ok(None);
    };
    let mut command = git(dir, "cat-file");
    command.args(["blob", oid]);
    let max = MAX_INPUT.min(*remaining);
    let blob = run(command, "git cat-file blob", max)?;
    *remaining -= blob.len() as u64;
    Ok(Some(blob))
}
