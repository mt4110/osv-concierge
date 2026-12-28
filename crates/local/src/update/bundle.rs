//! Read the curated input bundle and create deterministic, regular-file-only archives.
use crate::files::{Input, invalid, read_file};
use concierge_core::MAX_INPUT;
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek},
    path::{Path, PathBuf},
};

const SOURCE_LIMIT: u64 = 64 * 1024 * 1024;
pub(super) const DATABASE_LIMIT: u64 = 384 * 1024 * 1024;
const FILE_LIMIT: usize = 4096;

pub(super) struct Bundle(pub(super) OwnedFd);
pub(super) struct Snapshot(pub(super) BTreeMap<PathBuf, Input>);

impl Bundle {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self(fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        )?))
    }

    pub(super) fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        Ok(read_file(&self.0, name, MAX_INPUT, "input exceeds size limit")?.bytes)
    }

    pub(super) fn database(&self) -> io::Result<Vec<u8>> {
        Ok(read_file(
            &self.0,
            "npm-osv.zip",
            DATABASE_LIMIT,
            "input exceeds size limit",
        )?
        .bytes)
    }

    pub(super) fn snapshot(&self) -> io::Result<Snapshot> {
        let root = open_dir(&self.0, "source")?;
        let mut files = BTreeMap::new();
        let mut remaining = SOURCE_LIMIT;
        walk(&root, Path::new(""), 0, &mut remaining, &mut files)?;
        if !files.contains_key(Path::new("package.json"))
            || !files.contains_key(Path::new("package-lock.json"))
        {
            return Err(invalid(
                "source requires package.json and package-lock.json",
            ));
        }
        Ok(Snapshot(files))
    }
}

impl Snapshot {
    pub(super) fn lockfile(&self) -> &[u8] {
        &self.0[Path::new("package-lock.json")].bytes
    }

    pub(super) fn test_archive(&self, lockfile: &[u8]) -> io::Result<File> {
        self.source_archive(lockfile, true)
    }

    pub(super) fn source_archive(&self, lockfile: &[u8], with_cache: bool) -> io::Result<File> {
        archive(|tar| {
            for (path, input) in &self.0 {
                if !with_cache && path.starts_with("vendor/npm") {
                    continue;
                }
                let bytes = if path == Path::new("package-lock.json") {
                    lockfile
                } else {
                    &input.bytes
                };
                append(tar, path, bytes, input.mode)?;
            }
            Ok(())
        })
    }
}

pub(super) fn scan_archive(lockfile: &[u8], database: &[u8]) -> io::Result<File> {
    scanner_input(lockfile, database, false)
}

pub(super) fn scanner_input(lockfile: &[u8], database: &[u8], cargo: bool) -> io::Result<File> {
    archive(|tar| {
        append(
            tar,
            Path::new(if cargo {
                "Cargo.lock"
            } else {
                "package-lock.json"
            }),
            lockfile,
            0o644,
        )?;
        append(
            tar,
            Path::new(if cargo {
                "db/osv-scalibr/crates.io/all.zip"
            } else {
                "db/osv-scalibr/npm/all.zip"
            }),
            database,
            0o644,
        )
    })
}

pub(super) fn archive(
    write: impl FnOnce(&mut tar::Builder<File>) -> io::Result<()>,
) -> io::Result<File> {
    let mut tar = tar::Builder::new(tempfile::tempfile()?);
    write(&mut tar)?;
    let mut file = tar.into_inner()?;
    file.rewind()?;
    Ok(file)
}

pub(super) fn append(
    builder: &mut tar::Builder<impl io::Write>,
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_mode(mode);
    header.set_size(bytes.len() as u64);
    builder.append_data(&mut header, path, bytes)
}

pub(super) fn archive_digest(file: &mut File) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    file.rewind()?;
    Ok(concierge_core::digest::artifact_id(&hash.finalize().into()))
}

fn walk(
    dir: &OwnedFd,
    base: &Path,
    depth: usize,
    remaining: &mut u64,
    files: &mut BTreeMap<PathBuf, Input>,
) -> io::Result<()> {
    if depth > 32 {
        return Err(invalid("source exceeds nesting limit"));
    }
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| invalid("source path is not UTF-8"))?;
        if matches!(name, "." | "..") {
            continue;
        }
        if matches!(
            name,
            ".git" | "node_modules" | ".npmrc" | ".env" | "npm-shrinkwrap.json"
        ) || name.starts_with(".env.")
            || name.starts_with(".concierge-")
        {
            return Err(invalid(
                "source contains an excluded configuration, secret or dependency directory",
            ));
        }
        let path = base.join(name);
        let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => walk(&open_dir(dir, name)?, &path, depth + 1, remaining, files)?,
            FileType::RegularFile if files.len() < FILE_LIMIT => {
                let input = read_file(dir, name, *remaining, "input exceeds size limit")?;
                if input.bytes.starts_with(b"OC-SEC01") {
                    return Err(invalid("source contains a signing key"));
                }
                *remaining -= input.bytes.len() as u64;
                files.insert(path, input);
            }
            _ => return Err(invalid("unsupported source file or file count")),
        }
    }
    Ok(())
}

pub(super) fn open_dir(dir: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    Ok(fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}
