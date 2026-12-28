//! Capture current working files through directory descriptors, without Git.
use concierge_core::guard::paths;
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use std::{
    ffi::CStr,
    fs::File as OpenFile,
    io::{ErrorKind, Read},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::RDONLY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const REGULAR: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);
const CHANGED: &str = "worktree_changed";
const ROOT: &str = "worktree_root_unavailable";
const DIRECTORY: &str = "worktree_directory_unavailable";
const UNREADABLE: &str = "input_unreadable";

#[derive(Clone, Copy)]
struct Limits {
    entries: usize,
    depth: usize,
    file: u64,
    bytes: u64,
}

const LIMITS: Limits = Limits {
    entries: 12_000,
    depth: 32,
    file: 8 * 1024 * 1024,
    bytes: 64 * 1024 * 1024,
};

pub(super) struct File {
    pub path: Vec<u8>,
    pub bytes: Option<Vec<u8>>,
    pub gap: Option<&'static str>,
    observed: Option<Stat>,
}

pub(super) struct Snapshot {
    pub root: PathBuf,
    pub files: Vec<File>,
    pub excluded: usize,
    anchor: OwnedFd,
    directories: Vec<(Vec<u8>, Stat)>,
    limits: Limits,
}

impl Snapshot {
    pub fn capture(root: &Path) -> Result<Self, &'static str> {
        Self::capture_with(root, LIMITS)
    }

    fn capture_with(root: &Path, limits: Limits) -> Result<Self, &'static str> {
        let (canonical, anchor) = open_root(root)?;
        Self::capture_root(root, canonical, anchor, limits)
    }

    fn capture_root(
        root: &Path,
        canonical: PathBuf,
        anchor: OwnedFd,
        limits: Limits,
    ) -> Result<Self, &'static str> {
        let stat = fs::fstat(&anchor).map_err(|_| ROOT)?;
        let mut walk = Walk {
            limits,
            entries: 0,
            consumed: 0,
            excluded: 0,
            origin: stat,
            files: Vec::new(),
            directories: Vec::new(),
        };
        walk.visit(&anchor, &[], &stat, 0)?;
        let (current, reopened) = open_root(root).map_err(|_| CHANGED)?;
        if current != canonical
            || !same_identity(&stat, &fs::fstat(&reopened).map_err(|_| CHANGED)?)
        {
            return Err(CHANGED);
        }
        walk.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        walk.directories.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(Self {
            root: canonical,
            files: walk.files,
            excluded: walk.excluded,
            anchor,
            directories: walk.directories,
            limits,
        })
    }

    /// Report changes to known file numbers, and fail globally on additions or
    /// a changed directory scope. Excluded contents are outside that scope.
    pub fn verify_changes(
        &self,
        root: &Path,
        mut changed: impl FnMut(usize),
    ) -> Result<(), &'static str> {
        let (canonical, anchor) = open_root(root).map_err(|_| CHANGED)?;
        if self.root != canonical
            || !same_identity(
                &fs::fstat(&self.anchor).map_err(|_| CHANGED)?,
                &fs::fstat(&anchor).map_err(|_| CHANGED)?,
            )
        {
            return Err(CHANGED);
        }
        let current =
            Self::capture_root(root, canonical, anchor, self.limits).map_err(|_| CHANGED)?;

        let mut new_file = false;
        let mut next = current.files.iter().peekable();
        for (index, file) in self.files.iter().enumerate() {
            while next
                .peek()
                .is_some_and(|candidate| candidate.path < file.path)
            {
                new_file = true;
                next.next();
            }
            if next
                .peek()
                .is_some_and(|candidate| candidate.path == file.path)
            {
                let candidate = next.next().ok_or(CHANGED)?;
                if file.gap == candidate.gap
                    && file.bytes == candidate.bytes
                    && match (&file.observed, &candidate.observed) {
                        (Some(a), Some(b)) => same_version(a, b),
                        (None, None) => true,
                        _ => false,
                    }
                {
                    continue;
                }
            }
            changed(index);
        }
        let same_directories = current.directories.len() == self.directories.len()
            && current.directories.iter().zip(&self.directories).all(
                |((new_path, new_stat), (old_path, old_stat))| {
                    new_path == old_path && same_identity(new_stat, old_stat)
                },
            );
        if new_file || next.next().is_some() || !same_directories {
            return Err(CHANGED);
        }
        Ok(())
    }
}

fn open_root(path: &Path) -> Result<(PathBuf, OwnedFd), &'static str> {
    let raw = path.as_os_str().as_bytes();
    if paths::private(raw) || git_metadata(raw) {
        return Err(ROOT);
    }
    let canonical = path.canonicalize().map_err(|_| ROOT)?;
    let raw = canonical.as_os_str().as_bytes();
    if paths::private(raw) || git_metadata(raw) {
        return Err(ROOT);
    }
    // Compare the supplied path to the canonical handle. The latter is used
    // by callers when checking that approval storage is outside the scope.
    let supplied: PathBuf = path.components().collect();
    let handle = fs::open(supplied, DIR, Mode::empty()).map_err(|_| ROOT)?;
    let mut verified = fs::open("/", DIR, Mode::empty()).map_err(|_| ROOT)?;
    for component in canonical.iter().skip(1) {
        verified = fs::openat(&verified, component, DIR, Mode::empty()).map_err(|_| ROOT)?;
    }
    if !same_identity(
        &fs::fstat(&handle).map_err(|_| ROOT)?,
        &fs::fstat(&verified).map_err(|_| ROOT)?,
    ) {
        return Err(CHANGED);
    }
    Ok((canonical, verified))
}

fn git_metadata(path: &[u8]) -> bool {
    path.split(|b| *b == b'/')
        .any(|name| name.eq_ignore_ascii_case(b".git"))
}

fn generated(name: &[u8]) -> bool {
    [
        b"target".as_slice(),
        b"node_modules",
        b".next",
        b".local-dist",
    ]
    .iter()
    .any(|dir| name.eq_ignore_ascii_case(dir))
}

fn same_identity(a: &Stat, b: &Stat) -> bool {
    (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
}

fn same_version(a: &Stat, b: &Stat) -> bool {
    same_identity(a, b)
        && (a.st_mode, a.st_nlink, a.st_size) == (b.st_mode, b.st_nlink, b.st_size)
        && (a.st_ctime, a.st_ctime_nsec) == (b.st_ctime, b.st_ctime_nsec)
        && (a.st_mtime, a.st_mtime_nsec) == (b.st_mtime, b.st_mtime_nsec)
}

struct Walk {
    limits: Limits,
    entries: usize,
    consumed: u64,
    excluded: usize,
    origin: Stat,
    files: Vec<File>,
    directories: Vec<(Vec<u8>, Stat)>,
}

impl Walk {
    fn visit(
        &mut self,
        fd: &OwnedFd,
        parent: &[u8],
        expected: &Stat,
        depth: usize,
    ) -> Result<(), &'static str> {
        let before = fs::fstat(fd).map_err(|_| DIRECTORY)?;
        if !same_version(&before, expected) {
            return Err(CHANGED);
        }
        if !parent.is_empty() {
            self.directories.push((parent.to_vec(), before));
        }

        let mut names = Vec::new();
        for entry in Dir::read_from(fd).map_err(|_| DIRECTORY)? {
            let entry = entry.map_err(|_| DIRECTORY)?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            self.entries += 1;
            if self.entries > self.limits.entries {
                return Err("worktree_entry_limit");
            }
            // This is deliberately a name-only decision, before even an lstat.
            if paths::private(name.to_bytes()) || git_metadata(name.to_bytes()) {
                self.excluded += 1;
                continue;
            }
            names.push(name.to_owned());
        }
        names.sort_unstable_by(|a, b| a.to_bytes().cmp(b.to_bytes()));
        for name in names {
            self.entry(fd, parent, &name, depth)?;
        }
        if !same_version(&before, &fs::fstat(fd).map_err(|_| DIRECTORY)?) {
            return Err(CHANGED);
        }
        Ok(())
    }

    fn entry(
        &mut self,
        fd: &OwnedFd,
        parent: &[u8],
        name: &CStr,
        depth: usize,
    ) -> Result<(), &'static str> {
        let mut path = Vec::with_capacity(parent.len() + 1 + name.to_bytes().len());
        if !parent.is_empty() {
            path.extend_from_slice(parent);
            path.push(b'/');
        }
        path.extend_from_slice(name.to_bytes());

        let observed = match fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Err(CHANGED),
            Err(_) => {
                self.files.push(File {
                    path,
                    observed: None,
                    bytes: None,
                    gap: Some(UNREADABLE),
                });
                return Ok(());
            }
        };
        let kind = FileType::from_raw_mode(observed.st_mode);
        if kind.is_dir() && generated(name.to_bytes()) {
            self.excluded += 1;
            return Ok(());
        }
        let result = if observed.st_dev != self.origin.st_dev {
            Err("cross_device_input")
        } else {
            match kind {
                FileType::Directory if depth >= self.limits.depth => Err("traversal_depth_limit"),
                FileType::Directory => match fs::openat(fd, name, DIR, Mode::empty()) {
                    Ok(child) => return self.visit(&child, &path, &observed, depth + 1),
                    Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => return Err(CHANGED),
                    Err(_) => Err(UNREADABLE),
                },
                FileType::RegularFile => self.read(fd, name, &observed),
                FileType::Symlink => Err("symlink_input"),
                _ => Err("special_input"),
            }
        };
        let (bytes, gap) = match result {
            Ok(bytes) => (Some(bytes), None),
            Err(CHANGED) => return Err(CHANGED),
            Err(reason) => (None, Some(reason)),
        };
        self.files.push(File {
            path,
            observed: Some(observed),
            bytes,
            gap,
        });
        Ok(())
    }

    fn read(&mut self, dir: &OwnedFd, name: &CStr, before: &Stat) -> Result<Vec<u8>, &'static str> {
        if before.st_nlink != 1 {
            return Err("hardlink_input");
        }
        let size = u64::try_from(before.st_size).map_err(|_| "file_size_limit")?;
        if size > self.limits.file {
            return Err("file_size_limit");
        }
        if size > self.limits.bytes - self.consumed {
            return Err("snapshot_size_limit");
        }
        // Charge attempted input even if the encoding or the read fails.
        self.consumed += size;
        let fd = fs::openat(dir, name, REGULAR, Mode::empty()).map_err(|error| match error {
            Errno::NOENT | Errno::LOOP => CHANGED,
            _ => UNREADABLE,
        })?;
        if !same_version(before, &fs::fstat(&fd).map_err(|_| UNREADABLE)?) {
            return Err(CHANGED);
        }
        let mut file = OpenFile::from(fd);
        let mut bytes = vec![0; size as usize];
        file.read_exact(&mut bytes)
            .map_err(|error| match error.kind() {
                ErrorKind::UnexpectedEof => CHANGED,
                _ => UNREADABLE,
            })?;
        if file.read(&mut [0]).map_err(|_| UNREADABLE)? != 0
            || !same_version(before, &fs::fstat(&file).map_err(|_| UNREADABLE)?)
            || !same_version(
                before,
                &fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| CHANGED)?,
            )
        {
            return Err(CHANGED);
        }
        if bytes.starts_with(b"version https://git-lfs.github.com/spec/v1") {
            return Err("lfs_pointer");
        }
        if bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
            return Err("binary_input");
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests;
