use super::*;
use std::fs;
#[test]
fn normal_exit_preserves_both_streams_and_exit_code() {
    let input = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let out = run(
        Path::new("/bin/bash"),
        &[
            "--noprofile",
            "--norc",
            "-c",
            "printf one; printf two >&2; exit 31",
        ],
        input.path(),
        work.path(),
    )
    .unwrap();
    assert_eq!(out.status.code(), Some(31));
    assert!(out.stdout == b"one" && out.stderr == b"two");
}

#[test]
fn untrusted_directory_layout_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let exe = Path::new("/usr/bin/true");
    let inner = dir.path().join("sub");
    fs::create_dir(&inner).unwrap();
    for (input, scratch) in [
        (dir.path(), dir.path()),
        (dir.path(), inner.as_path()),
        (inner.as_path(), dir.path()),
    ] {
        assert!(matches!(run(exe, &[], input, scratch), Err(Failure::Error)));
    }
    let fresh = tempfile::tempdir().unwrap();
    assert!(matches!(
        run(exe, &[], fresh.path(), dir.path()),
        Err(Failure::Error)
    ));
}

#[test]
fn failure_does_not_return_truncated_streams() {
    let mut cmd = Command::new("/usr/bin/yes");
    cmd.env_clear().arg("fixture");
    assert!(matches!(
        capture(cmd, Duration::from_secs(3)),
        Err(Failure::Error)
    ));
    let mut pipe = Pipe::new(std::fs::File::open("/dev/zero").unwrap(), 5).unwrap();
    assert!(matches!(pipe.read(), Err(Failure::Error)));
}

#[test]
fn inherited_pipes_cannot_hold_reader_past_deadline() {
    let work = tempfile::tempdir().unwrap();
    let mut cmd = Command::new("/bin/bash");
    cmd.env_clear().current_dir(work.path()).args([
        "--norc",
        "--noprofile",
        "-c",
        "/bin/sleep 8 & echo $$ > group; exit 0",
    ]);
    let start = Instant::now();
    assert!(matches!(
        capture(cmd, Duration::from_millis(250)),
        Err(Failure::Error)
    ));
    assert!(start.elapsed() < Duration::from_secs(3));
    let id = fs::read_to_string(work.path().join("group")).unwrap();
    assert_group_gone(Pid::from_raw(id.trim().parse().unwrap()).unwrap());
}

fn assert_group_gone(pid: Pid) {
    for _ in 0..100 {
        if rustix::process::test_kill_process_group(pid) == Err(rustix::io::Errno::SRCH) {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("process group survived cleanup");
}

#[test]
fn losing_the_parent_pipe_stops_the_process_group() {
    let input = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let mut child = command(
        Path::new("/bin/bash"),
        &[
            "--norc",
            "--noprofile",
            "-c",
            ": > ready; while :; do :; done",
        ],
        &input.path().canonicalize().unwrap(),
        &work.path().canonicalize().unwrap(),
    )
    .process_group(0)
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .spawn()
    .unwrap();
    let pid = Pid::from_child(&child);
    for _ in 0..100 {
        if work.path().join("ready").is_file() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    drop(child.stdin.take());
    for _ in 0..100 {
        if exited(pid).unwrap() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let stopped = exited(pid).unwrap();
    let _ = kill_process_group(pid, Signal::KILL);
    child.wait().unwrap();
    assert!(work.path().join("ready").is_file() && stopped);
    assert_group_gone(pid);
}

#[test]
fn inherited_descriptor_and_fork_are_blocked() {
    let input = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    // Production launch canonicalizes the mounts before invoking command.
    let input_path = input.path().canonicalize().unwrap();
    let scratch_path = scratch.path().canonicalize().unwrap();
    let inner = command(
        Path::new("/bin/bash"),
        &[
            "--noprofile",
            "--norc",
            "-c",
            "if read -r v <&9; then exit 8; fi; exit 0",
        ],
        &input_path,
        &scratch_path,
    );
    let mut outer = Command::new("/bin/bash");
    outer
        .env_clear()
        .envs(inner.get_envs().filter_map(|(key, v)| v.map(|v| (key, v))))
        .current_dir(scratch.path())
        .args([
            "--noprofile",
            "--norc",
            "-c",
            "exec 9<<<fixture; exec /bin/bash \"$@\"",
            "fd-test",
        ])
        .args(inner.get_args());
    assert!(capture(outer, TIMEOUT).unwrap().status.success());
    let fork = command(
        Path::new("/bin/bash"),
        &["--noprofile", "--norc", "-c", "( : )"],
        &input_path,
        &scratch_path,
    );
    assert!(!capture(fork, TIMEOUT).unwrap().status.success());
}
