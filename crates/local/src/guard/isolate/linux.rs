//! GNU/Linux amd64. Namespace creation, filter load and read-only binds are
//! mandatory. No shell expansion of a path or scanner argument.
use super::{Failure, Mode, capture::capture};
use std::{
    io::Write,
    path::Path,
    process::{Command, Output},
    time::Duration,
};

const LAUNCH: &str = r#"
umask 077
ulimit -c 0 && ulimit -n 256 && ulimit -f "$1" && ulimit -t "$2" && ulimit -v 8388608 || exit 125
exec 3<"$3" || exit 125
shift 3
exec /usr/bin/bwrap --seccomp 3 "$@" </dev/null
"#;

// Classic BPF for seccomp_data on x86_64 only. Reject other ABIs (including
// x32), networking, nested namespaces, tracing, io_uring and child processes.
// clone3 returns ENOSYS so libc can request a thread via inspectable clone flags.
fn filter() -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut emit = |code: u16, jt: u8, jf: u8, k: u32| {
        bytes.extend(code.to_le_bytes());
        bytes.extend([jt, jf]);
        bytes.extend(k.to_le_bytes());
    };
    const DENY: u32 = 0x50001; // SECCOMP_RET_ERRNO | EPERM
    const ALLOW: u32 = 0x7fff0000;
    emit(0x20, 0, 0, 4);
    emit(0x15, 1, 0, 0xc000003e);
    emit(6, 0, 0, 0);
    emit(0x20, 0, 0, 0);
    emit(0x35, 0, 1, 0x40000000);
    emit(6, 0, 0, DENY);
    emit(0x15, 0, 1, 435);
    emit(6, 0, 0, 0x50026);
    for nr in [
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 57, 58, 101, 155, 165, 166,
        272, 288, 298, 308, 310, 311, 321, 323, 425, 426, 427, 438,
    ] {
        emit(0x15, 0, 1, nr);
        emit(6, 0, 0, DENY);
    }
    emit(0x15, 0, 3, 56);
    emit(0x20, 0, 0, 16);
    emit(0x45, 1, 0, 0x10000); // CLONE_THREAD
    emit(6, 0, 0, DENY);
    emit(6, 0, 0, ALLOW);
    bytes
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
    if !Path::new("/usr/bin/bwrap").is_file() || !Path::new("/bin/bash").is_file() {
        return Err(Failure::Unavailable);
    }
    let mut policy = tempfile::NamedTempFile::new_in("/tmp")?;
    policy.write_all(&filter())?;
    // Bash uses KiB for ulimit -f. Match ClamAV's 32 MiB scan limit;
    // a smaller limit causes an incomplete scan even on a tiny file.
    let limit = match mode {
        Mode::ImageApplication => "131072",
        Mode::Clamav => "32768",
        _ => "16384",
    };
    let timeout = match mode {
        Mode::Clamav | Mode::Osv => 120,
        _ => 30,
    };
    let command = |program: &Path| {
        let mut cmd = Command::new("/bin/bash");
        cmd.env_clear()
            .current_dir(&scratch)
            .args(["--noprofile", "--norc", "-c", LAUNCH, "guard", limit])
            .arg(timeout.to_string())
            .arg(policy.path())
            .args([
                "--die-with-parent",
                "--new-session",
                "--unshare-all",
                "--unshare-user",
                "--disable-userns",
                "--cap-drop",
                "ALL",
                "--clearenv",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
            ]);
        for key in ["HOME", "TMPDIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"] {
            cmd.args(["--setenv", key]).arg(&scratch);
        }
        for (key, value) in [
            ("PATH", "/nonexistent"),
            ("NO_COLOR", "1"),
            ("GOMAXPROCS", "2"),
            ("GOMEMLIMIT", "512MiB"),
        ] {
            cmd.args(["--setenv", key, value]);
        }
        // Keep the host filesystem out of the sandbox, including /etc, /home
        // and the rest of /usr. Only glibc runtime names are mapped.
        cmd.args([
            "--ro-bind",
            "/lib64/ld-linux-x86-64.so.2",
            "/lib64/ld-linux-x86-64.so.2",
        ]);
        for lib in [
            "libc.so.6",
            "libgcc_s.so.1",
            "libm.so.6",
            "libpthread.so.0",
            "libdl.so.2",
            "librt.so.1",
        ] {
            let path = format!("/lib/x86_64-linux-gnu/{lib}");
            if Path::new(&path).is_file() {
                cmd.arg("--ro-bind").arg(&path).arg(&path);
            }
        }
        cmd.arg("--ro-bind")
            .arg(&input)
            .arg(&input)
            .arg("--bind")
            .arg(&scratch)
            .arg(&scratch)
            .arg("--ro-bind")
            .arg(program)
            .arg(program)
            .arg("--chdir")
            .arg(&scratch);
        cmd
    };
    let probe = Path::new("/usr/bin/true");
    if !capture(
        {
            let mut cmd = command(probe);
            cmd.args(["--remount-ro", "/", "--"]).arg(probe);
            cmd
        },
        Duration::from_secs(4),
    )
    .is_ok_and(|o| o.status.success())
    {
        return Err(Failure::Unavailable);
    }
    let mut cmd = command(&exe);
    match mode {
        Mode::Osv => {
            cmd.args(["--setenv", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"])
                .arg(input.join("db"));
        }
        Mode::Clamav => {
            let lib = exe.parent().ok_or(Failure::Error)?;
            cmd.arg("--ro-bind").arg(lib).arg("/runtime").args([
                "--setenv",
                "LD_LIBRARY_PATH",
                "/runtime",
            ]);
        }
        _ => {}
    }
    cmd.args(["--remount-ro", "/", "--"]).arg(&exe).args(args);
    capture(cmd, Duration::from_secs(timeout))
}
