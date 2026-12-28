//! Install an executable shell launcher only when Git's default hook slot is empty.
use super::command::{git, run};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Mode, OFlags},
    io::Errno,
};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{File, Permissions},
    io::Write,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::PermissionsExt,
    },
    path::{Path, PathBuf},
    process::Stdio,
};

const HOOK: &str = "pre-commit";
const MANUAL: &str = "add 'osv-concierge pre-commit || exit $?' to your existing hook";

pub fn install(dir: &Path) -> Result<PathBuf, String> {
    let mut inside = git(dir, "rev-parse");
    inside.arg("--is-inside-work-tree");
    if run(inside, "git rev-parse", 64)? != b"true\n" {
        return Err("hook install requires a Git worktree".into());
    }

    let config = git(dir, "config")
        .args(["--get", "core.hooksPath"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("cannot check core.hooksPath: {e}"))?;
    match config.code() {
        Some(0) => return Err(format!("core.hooksPath is configured; {MANUAL}")),
        Some(1) => {}
        _ => return Err(format!("cannot check core.hooksPath ({config})")),
    }

    let mut location = git(dir, "rev-parse");
    location.args(["--path-format=absolute", "--git-path", "hooks"]);
    let output = run(location, "git rev-parse --git-path hooks", 16 * 1024)?;
    let path = PathBuf::from(OsString::from_vec(
        output
            .strip_suffix(b"\n")
            .ok_or("invalid Git hooks path")?
            .to_vec(),
    ));
    if !path.is_absolute() {
        return Err("Git did not return an absolute hooks path".into());
    }
    let executable = env::current_exe().map_err(|e| format!("cannot locate osv-concierge: {e}"))?;
    let directory =
        open_hooks(&path).map_err(|e| format!("cannot open Git hooks directory: {e}"))?;
    match fs::statat(&directory, HOOK, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Err(existing_hook()),
        Err(Errno::NOENT) => {}
        Err(e) => return Err(format!("cannot check existing pre-commit: {e}")),
    }

    // Publish the executable via a no-replace link, including when another installer races us.
    let (name, mut file) = open_temporary(&directory)?;
    let script = launcher(executable.as_os_str());
    let result = file
        .write_all(&script)
        .and_then(|()| file.set_permissions(Permissions::from_mode(0o755)))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write pre-commit launcher: {e}"))
        .and_then(|()| {
            fs::linkat(
                &directory,
                name.as_str(),
                &directory,
                HOOK,
                AtFlags::empty(),
            )
            .map_err(|e| match e {
                Errno::EXIST => existing_hook(),
                _ => format!("cannot install pre-commit: {e}"),
            })
        });
    let _ = fs::unlinkat(&directory, name.as_str(), AtFlags::empty());
    result?;
    Ok(path.join(HOOK))
}

fn existing_hook() -> String {
    format!("pre-commit already exists; {MANUAL}")
}

fn open_hooks(path: &Path) -> std::io::Result<OwnedFd> {
    let open = || {
        fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    };
    match open() {
        Err(Errno::NOENT) => {
            match std::fs::create_dir(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            open().map_err(Into::into)
        }
        result => result.map_err(Into::into),
    }
}

fn open_temporary(directory: &OwnedFd) -> Result<(String, File), String> {
    for index in 0..16 {
        let name = format!(".osv-concierge-{}-{index}", std::process::id());
        match fs::openat(
            directory,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => return Ok((name, File::from(fd))),
            Err(Errno::EXIST) => continue,
            Err(e) => return Err(format!("cannot prepare pre-commit launcher: {e}")),
        }
    }
    Err("cannot allocate a temporary hook launcher".into())
}

fn launcher(executable: &OsStr) -> Vec<u8> {
    let mut script = b"#!/bin/sh\nexec '".to_vec();
    for &byte in executable.as_bytes() {
        if byte == b'\'' {
            script.extend_from_slice(b"'\\''");
        } else {
            script.push(byte);
        }
    }
    script.extend_from_slice(b"' pre-commit\n");
    script
}
