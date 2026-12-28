//! Directory-relative, bounded reads shared by evidence and update bundles.
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, FileType, Mode, OFlags},
};
use std::{
    fs::File,
    io::{self, Read},
};

#[derive(Clone)]
pub(crate) struct Input {
    pub(crate) bytes: Vec<u8>,
    pub(crate) mode: u32,
}

pub(crate) fn read_file(
    dir: &OwnedFd,
    name: &str,
    limit: u64,
    limit_error: &'static str,
) -> io::Result<Input> {
    let (file, mode) = open_regular(dir, name, limit, limit_error)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid(limit_error));
    }
    Ok(Input { bytes, mode })
}

pub(crate) fn open_regular(
    dir: &OwnedFd,
    name: &str,
    limit: u64,
    limit_error: &'static str,
) -> io::Result<(File, u32)> {
    if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
        return Err(invalid("invalid file name"));
    }
    let before = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if !FileType::from_raw_mode(before.st_mode).is_file() || before.st_nlink != 1 {
        return Err(invalid("expected a regular file with one link"));
    }
    let fd = fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = fs::fstat(&fd)?;
    if !FileType::from_raw_mode(stat.st_mode).is_file()
        || stat.st_nlink != 1
        || (stat.st_dev, stat.st_ino) != (before.st_dev, before.st_ino)
    {
        return Err(invalid("input changed while opening"));
    }
    if stat.st_size as u64 > limit {
        return Err(invalid(limit_error));
    }
    let mode = if Mode::from_raw_mode(stat.st_mode).intersects(Mode::XUSR | Mode::XGRP | Mode::XOTH)
    {
        0o755
    } else {
        0o644
    };
    Ok((File::from(fd), mode))
}

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
