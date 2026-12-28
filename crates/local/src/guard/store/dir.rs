//! Walk trusted parent directories by descriptor. No project or environment
//! supplied config, cache or temporary-directory overrides are used.
use super::{Error, Issue, Result};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Mode, OFlags},
    io::Errno,
};
use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};

use super::super::trust;

pub(super) const INVALID: Issue = Error("guard_storage");
pub(super) const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::RDONLY)
    .union(OFlags::CLOEXEC);

pub(in crate::guard) fn io(e: std::io::Error) -> Issue {
    if e.kind() == std::io::ErrorKind::StorageFull {
        Error("guard_no_space")
    } else {
        INVALID
    }
}
pub(super) fn os(e: Errno) -> Issue {
    io(e.into())
}

pub(super) fn private(
    root: Option<&Path>,
    names: &[&str],
    create: bool,
) -> Result<Option<OwnedFd>> {
    let home = PathBuf::from(std::env::var_os("HOME").ok_or(INVALID)?);
    if !home.is_absolute() {
        return Err(INVALID);
    }
    let home = home.canonicalize().map_err(|_| INVALID)?;
    if root.is_some_and(|root| home.join(names.join("/")).starts_with(root)) {
        return Err(Error("untrusted_guard_location"));
    }
    let mut dir = fs::open(&home, DIR, Mode::empty()).map_err(os)?;
    for name in names {
        if !trust::trusted(fs::fstat(&dir).map_err(os)?) {
            return Err(Error("invalid_guard_approval"));
        }
        dir = match fs::openat(&dir, *name, DIR, Mode::empty()) {
            Ok(next) => next,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(Errno::NOENT) => {
                match fs::mkdirat(&dir, *name, Mode::RWXU) {
                    Ok(()) => fs::fsync(&dir).map_err(os)?,
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(os(e)),
                }
                fs::openat(&dir, *name, DIR, Mode::empty()).map_err(os)?
            }
            Err(_) => return Err(Error("invalid_guard_approval")),
        };
        let meta = fs::fstat(&dir).map_err(os)?;
        if !trust::trusted(meta)
            || (matches!(*name, "guard" | "managed") && meta.st_mode & 0o077 != 0)
        {
            return Err(Error("invalid_guard_approval"));
        }
    }
    Ok(Some(dir))
}

pub(super) struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // A concurrent fork may hold the same description until exec, even with CLOEXEC.
        // End this transaction explicitly. Closing the file remains the fallback.
        let _ = self.0.unlock();
    }
}

pub(super) fn lock(dir: &OwnedFd) -> Result<Lock> {
    // Open a separate description. A cloned descriptor would keep the lock
    // alive for the lifetime of the store, including during probes.
    let file = File::from(fs::openat(dir, ".", DIR, Mode::empty()).map_err(os)?);
    file.try_lock().map_err(|_| Error("guard_busy"))?;
    Ok(Lock(file))
}

pub(in crate::guard) fn exists(dir: &OwnedFd, name: &str) -> Result<bool> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(os(e)),
    }
}

pub(in crate::guard) fn read(dir: &OwnedFd, name: &str) -> Result<Option<Vec<u8>>> {
    if !exists(dir, name)? {
        return Ok(None);
    }
    trust::owned(dir, name, "guard_storage").map_err(|_| INVALID)?;
    crate::files::read_file(dir, name, 16 * 1024, "size")
        .map(|v| Some(v.bytes))
        .map_err(io)
}

// One reusable staging file per locked directory. A killed writer cannot
// strand an unbounded set of copies. Never truncate a link or a published file.
pub(in crate::guard) fn replace(
    dir: &OwnedFd,
    name: &str,
    mode: Mode,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    const TMP: &str = ".writing";
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match fs::openat(
        dir,
        TMP,
        flags | OFlags::CREATE | OFlags::EXCL,
        Mode::RUSR | Mode::WUSR,
    ) {
        Ok(fd) => fd,
        Err(Errno::EXIST) => {
            let fd = fs::openat(dir, TMP, flags, Mode::empty()).map_err(os)?;
            let st = fs::fstat(&fd).map_err(os)?;
            if !trust::trusted(st)
                || st.st_nlink != 1
                || !fs::FileType::from_raw_mode(st.st_mode).is_file()
            {
                return Err(INVALID);
            }
            fs::ftruncate(&fd, 0).map_err(os)?;
            fd
        }
        Err(e) => return Err(os(e)),
    };
    let mut file = File::from(fd);
    write(&mut file)?;
    fs::fchmod(&file, mode).map_err(os)?;
    file.sync_all().map_err(io)?;
    fs::renameat(dir, TMP, dir, name).map_err(os)?;
    fs::fsync(dir).map_err(os)
}

pub(in crate::guard) fn save(dir: &OwnedFd, name: &str, data: &[u8]) -> Result<()> {
    replace(dir, name, Mode::RUSR | Mode::WUSR, |f| {
        f.write_all(data).map_err(io)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_descriptor_cannot_extend_a_finished_transaction() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = super::super::bundle(tmp.path()).unwrap();
        let held = lock(&dir).unwrap();
        // Model the open file description retained across a concurrent fork until exec.
        let inherited = held.0.try_clone().unwrap();
        assert!(matches!(lock(&dir), Err(Error("guard_busy"))));
        drop(held);
        let next = lock(&dir).unwrap();
        drop(inherited);
        assert!(matches!(lock(&dir), Err(Error("guard_busy"))));
        drop(next);
    }
}
