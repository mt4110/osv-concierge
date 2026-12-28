use super::{Mode, run_mode as launch};
use std::{
    env, fs,
    net::{TcpListener, UdpSocket},
    os::unix::{
        fs::symlink,
        net::{UnixListener, UnixStream},
    },
};
use std::{io, process::Command};

#[test]
#[cfg_attr(
    target_os = "linux",
    ignore = "requires unprivileged user namespaces and bubblewrap"
)]
fn sandbox_denies_network_fork_and_unlisted_files() {
    // Re-enter this test under the same profile as a scanner. Only test-local
    // fixtures are touched. No IP connection or external service is involved.
    const WORK: &str = "work \" (param)";
    if env::current_dir().unwrap().ends_with(WORK)
        && env::var_os("PATH").as_deref() == Some(std::ffi::OsStr::new("/nonexistent"))
    {
        let work = env::current_dir().unwrap();
        let input = work.with_file_name("inputs");
        let private = work.with_file_name("private");
        for key in ["HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"] {
            assert!(env::var_os(key).as_deref() == Some(work.as_os_str()));
        }
        assert!(env::var_os("CARGO_HOME").is_none());
        assert!(fs::read(input.join("subject")).unwrap() == b"fixture");
        assert!(fs::write(input.join("subject"), b"change").is_err());
        assert!(fs::write(input.join("extra"), b"change").is_err());
        assert!(fs::read(&private).is_err());
        assert!(fs::write(&private, b"change").is_err());
        assert!(fs::read(input.join("link")).is_err());
        assert!(fs::hard_link(input.join("subject"), work.join("alias")).is_err());
        fs::write(work.join("local"), b"cache").unwrap();
        assert!(Command::new("/usr/bin/true").status().is_err());
        assert!(
            Command::new(env::current_exe().unwrap())
                .arg("--list")
                .status()
                .is_err()
        );
        assert_eq!(
            TcpListener::bind(("127.0.0.1", 0)).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            UdpSocket::bind(("127.0.0.1", 0)).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            UnixStream::connect(input.join("sock")).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("inputs");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("subject"), b"fixture").unwrap();
    let private = temp.path().join("private");
    fs::write(&private, b"hidden").unwrap();
    symlink(&private, input.join("link")).unwrap();
    let _local = UnixListener::bind(input.join("sock")).unwrap();
    let test = concat!(
        module_path!(),
        "::sandbox_denies_network_fork_and_unlisted_files"
    );
    let test = test.split_once("::").unwrap().1;
    for mode in [
        Mode::Standard,
        Mode::ImageApplication,
        Mode::Osv,
        Mode::Clamav,
    ] {
        // The test child resolves the other fixture paths next to scratch.
        let scratch = temp.path().join(WORK);
        fs::create_dir(&scratch).unwrap();
        let mut flags = vec!["--exact", test, "--test-threads=1"];
        if cfg!(target_os = "linux") {
            flags.push("--ignored");
        }
        let out = launch(&env::current_exe().unwrap(), &flags, &input, &scratch, mode).unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(fs::read(scratch.join("local")).unwrap() == b"cache");
        // Keep both results independent with a fresh scratch directory.
        fs::rename(
            &scratch,
            temp.path().join(match mode {
                Mode::Standard => "standard-finished",
                Mode::ImageApplication => "image-finished",
                Mode::Osv => "osv-finished",
                Mode::Clamav => "clamav-finished",
            }),
        )
        .unwrap();
    }
    assert!(fs::read(input.join("subject")).unwrap() == b"fixture");
    assert!(fs::read(&private).unwrap() == b"hidden");
}
