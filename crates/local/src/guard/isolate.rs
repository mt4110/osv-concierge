//! The caller owns the verified executable and a fresh pair of private directories.
//! No fallback runs the executable outside of an enforced sandbox.
use std::{path::Path, process::Output};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Failure {
    Unavailable,
    Error,
}

#[derive(Clone, Copy)]
enum Mode {
    Standard,
    Osv,
    ImageApplication,
    Clamav,
}

#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")
))]
mod capture;
#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
mod linux;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod macos;

pub(super) fn run_osv(
    exe: &Path,
    args: &[&str],
    input: &Path,
    scratch: &Path,
) -> Result<Output, Failure> {
    run_mode(exe, args, input, scratch, Mode::Osv)
}

pub(super) fn run(
    exe: &Path,
    args: &[&str],
    input: &Path,
    scratch: &Path,
) -> Result<Output, Failure> {
    run_mode(exe, args, input, scratch, Mode::Standard)
}

pub(super) fn run_image_application(
    exe: &Path,
    args: &[&str],
    input: &Path,
    scratch: &Path,
) -> Result<Output, Failure> {
    run_mode(exe, args, input, scratch, Mode::ImageApplication)
}

pub(super) fn run_clamav(
    exe: &Path,
    args: &[&str],
    input: &Path,
    scratch: &Path,
) -> Result<Output, Failure> {
    run_mode(exe, args, input, scratch, Mode::Clamav)
}

fn run_mode(
    exe: &Path,
    args: &[&str],
    input: &Path,
    scratch: &Path,
    mode: Mode,
) -> Result<Output, Failure> {
    if !exe.is_absolute() || !input.is_absolute() || !scratch.is_absolute() {
        return Err(Failure::Error);
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        macos::launch(exe, args, input, scratch, mode)
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
    {
        linux::launch(exe, args, input, scratch, mode)
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")
    )))]
    {
        let _ = (args, mode);
        Err(Failure::Unavailable)
    }
}

#[cfg(all(
    test,
    not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")
    ))
))]
#[test]
fn unsupported_platform_never_starts_the_scanner() {
    let input = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    assert!(matches!(
        run(
            Path::new("/bin/sh"),
            &["-c", "exit 0"],
            input.path(),
            work.path()
        ),
        Err(Failure::Unavailable)
    ));
}

#[cfg(all(
    test,
    any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")
    )
))]
mod tests;
