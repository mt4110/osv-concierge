//! macOS arm64. The scanner cannot fork, open sockets or execute other programs.
use super::{Failure, Mode, capture::capture};
use std::{
    ffi::OsString,
    path::Path,
    process::{Command, Output},
    time::Duration,
};
#[cfg(test)]
use {
    super::capture::{Pipe, exited},
    rustix::process::{Pid, Signal, kill_process_group},
    std::{os::unix::process::CommandExt, process::Stdio, thread, time::Instant},
};
const TIMEOUT: Duration = Duration::from_secs(20);
// The loader needs the volume root itself (not its subpaths). The runtime needs
// page size queries, and Gitleaks reopens its two output pipes via /dev/fd.
const PROFILE: &str = r#"
(version 1)
(deny default (with no-log))
(allow process-exec (literal (param "EXE")))
(allow file-read* file-map-executable (literal (param "EXE")))
(allow file-read-data (literal "/"))
; Native Opengrep canonicalizes its private input path. No directory listing
; or file contents below these ancestors are granted by this rule.
(allow file-read-metadata (literal "/") (literal "/private") (literal "/private/tmp"))
(allow sysctl-read (sysctl-name-prefix "hw.pagesize"))
(allow file-read* (subpath (param "INPUT")))
(allow file-read* file-write* (subpath (param "WORK")))
(allow file-read* file-write* (literal "/dev/fd/1") (literal "/dev/fd/2"))
"#;

// Only decimal descriptors from the kernel enter eval. Never interpolate paths
// or scanner arguments in shell text. The pipe's write end lives in the caller.
// On caller death the watchdog sees EOF and stops this private process group.
// The scanner inherits neither that pipe nor any pre-existing open sockets.
const LAUNCH: &str = r#"
umask 077
for path in /dev/fd/[0-9]*; do
    fd=${path##*/}
    case "$fd" in 0|1|2) continue;; *[!0-9]*) exit 125;; esac
    eval "exec $fd>&-" || exit 125
done
ulimit -c 0 && ulimit -n 256 && ulimit -f "$OC_GUARD_FILE_BLOCKS" && ulimit -t 20 || exit 125
exec 3<&0
( IFS= read -r -t 25 _ <&3 || kill -KILL 0 ) </dev/null >/dev/null 2>&1 &
exec 3<&-
exec /usr/bin/sandbox-exec "$@" </dev/null
"#;

#[cfg(test)]
fn run(exe: &Path, args: &[&str], input: &Path, scratch: &Path) -> Result<Output, Failure> {
    launch(exe, args, input, scratch, Mode::Standard)
}

pub(super) fn launch(
    exe: &Path,
    args: &[&str],
    input: &Path,
    scratch: &Path,
    mode: Mode,
) -> Result<Output, Failure> {
    let exe = exe.canonicalize()?;
    let input = input.canonicalize()?;
    let scratch = scratch.canonicalize()?;
    if !input.is_dir()
        || !scratch.is_dir()
        || !exe.is_file()
        || input.starts_with(&scratch)
        || scratch.starts_with(&input)
        || exe.starts_with(&input)
        || exe.starts_with(&scratch)
        || scratch.read_dir()?.next().is_some()
    {
        return Err(Failure::Error);
    }
    // sandbox-exec can be missing, unsupported or forbidden by a parent sandbox.
    // Check the same profile and mounts before launching any scanner.
    let probe = command(
        Path::new("/bin/bash"),
        &[
            "--noprofile",
            "--norc",
            "-c",
            r#"[[ -d "$HOME" && -r /bin/bash && ! -r /usr/bin/true ]]"#,
        ],
        &input,
        &scratch,
    );
    if !capture(probe, Duration::from_secs(2)).is_ok_and(|o| o.status.success()) {
        return Err(Failure::Unavailable);
    }
    let library = matches!(mode, Mode::Clamav).then(|| exe.parent().expect("absolute executable"));
    let mut child = command_for(&exe, args, &input, &scratch, library);
    match mode {
        Mode::Osv => {
            child.env("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", input.join("db"));
        }
        // This mode may open native binaries while looking for library
        // metadata. Only its private scratch file limit increases.
        Mode::ImageApplication => {
            child.env("OC_GUARD_FILE_BLOCKS", "262144");
        }
        Mode::Standard | Mode::Clamav => {}
    }
    capture(child, TIMEOUT)
}

fn command(exe: &Path, args: &[&str], input: &Path, scratch: &Path) -> Command {
    command_for(exe, args, input, scratch, None)
}

fn command_for(
    exe: &Path,
    args: &[&str],
    input: &Path,
    scratch: &Path,
    library: Option<&Path>,
) -> Command {
    let mut cmd = Command::new("/bin/bash");
    cmd.env_clear()
        .env("HOME", scratch)
        .env("TMPDIR", scratch)
        .env("XDG_CACHE_HOME", scratch)
        .env("XDG_CONFIG_HOME", scratch)
        .env("PATH", "/nonexistent")
        .env("NO_COLOR", "1")
        .env("GOMAXPROCS", "2")
        .env("GOMEMLIMIT", "512MiB")
        .env("OC_GUARD_FILE_BLOCKS", "32768")
        .current_dir(scratch)
        .args(["--noprofile", "--norc", "-c", LAUNCH, "guard"]);
    for (key, value) in [("EXE=", exe), ("INPUT=", input), ("WORK=", scratch)] {
        let mut parameter = OsString::from(key);
        parameter.push(value);
        cmd.arg("-D").arg(parameter);
    }
    if let Some(library) = library {
        let mut parameter = OsString::from("LIB=");
        parameter.push(library);
        cmd.arg("-D").arg(parameter);
        cmd.arg("-p").arg(format!(
            "{PROFILE}\n(allow file-read* file-map-executable (subpath (param \"LIB\")))"
        ));
    } else {
        cmd.args(["-p", PROFILE]);
    }
    cmd.arg(exe).args(args);
    cmd
}

#[cfg(test)]
mod tests;
