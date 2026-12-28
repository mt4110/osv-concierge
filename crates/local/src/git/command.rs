//! Shared environment and bounded output for Git subprocesses.
use std::{
    io::Read,
    path::Path,
    process::{Command, Stdio},
};

pub(super) fn git(dir: &Path, subcommand: &str) -> Command {
    let mut command = Command::new("git");
    command
        .current_dir(dir)
        .args(["--no-pager", "-c", "core.fsmonitor=false", subcommand])
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_LITERAL_PATHSPECS")
        .env_remove("GIT_GLOB_PATHSPECS")
        .env_remove("GIT_NOGLOB_PATHSPECS")
        .env_remove("GIT_ICASE_PATHSPECS");
    command
}

pub(super) fn run(mut command: Command, operation: &str, limit: u64) -> Result<Vec<u8>, String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{operation}: {e}"))?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .expect("stdout was piped")
        .take(limit + 1)
        .read_to_end(&mut bytes);

    let too_large = bytes.len() as u64 > limit;
    if read.is_err() || too_large {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| format!("{operation}: {e}"))?;
    read.map_err(|e| format!("{operation}: {e}"))?;
    if too_large {
        return Err(format!(
            "{operation}: input exceeds limit ({limit} bytes available)"
        ));
    }
    if !status.success() {
        return Err(format!("{operation} failed ({status})"));
    }
    Ok(bytes)
}
