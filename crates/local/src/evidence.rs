//! Read all evidence relative to a pinned directory under one aggregate budget.
use crate::files::read_file;
use concierge_core::{MAX_INPUT, assemble, replay::Case};
use rustix::fs::{self, Mode, OFlags};
use std::path::Path;

pub fn assemble(path: &str) -> Result<Case, String> {
    // Normalize trailing separators so the final component is opened with NOFOLLOW.
    let path: std::path::PathBuf = Path::new(path).components().collect();
    let fd = fs::open(
        &path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("bundle directory: {e}"))?;
    let mut remaining = MAX_INPUT;
    assemble::assemble(|name| {
        let bytes = read_file(&fd, name, remaining, "input exceeds 16 MiB total")
            .map_err(|e| e.to_string())?
            .bytes;
        remaining -= bytes.len() as u64;
        Ok(bytes)
    })
}
