//! The setup entry point must never fall through to an OSV download.
#![cfg(unix)]
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn invoke(home: &Path, project: &Path, args: &[&str], code: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(project)
        .arg("setup")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(fs::read_dir(home).unwrap().next().is_none());
    output
}

#[test]
fn setup_explains_needs_without_reading_project_contents_or_writing_home() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    for name in ["Dockerfile", "Cargo.lock"] {
        fs::write(project.path().join(name), "not a real project").unwrap();
    }
    let output = invoke(home.path(), project.path(), &["--guard", "--json"], 4);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["folder"]["dockerfile"], true);
    assert_eq!(report["folder"]["dependency_lock"], true);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("not a real project"));
    if cfg!(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(
            target_os = "linux",
            target_arch = "x86_64",
            target_env = "gnu"
        )
    )) {
        if option_env!("OSV_CONCIERGE_GUARD_BOOTSTRAP").is_none() {
            assert_eq!(report["reason"], "approval_required");
        }
        invoke(
            home.path(),
            project.path(),
            &["--guard", "--from", ".", "--accept"],
            2,
        );
    } else {
        assert_eq!(report["reason"], "platform_unverified");
    }
}

#[test]
fn setup_rejects_mixed_modes_and_incomplete_or_duplicate_arguments() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    for flags in [
        &["--guard", "--offline"][..],
        &["--refresh", "--guard"],
        &["--guard", "--npm", "any.zip"],
        &["--guard", "--accept", "--accept"],
        &["--guard", "--guard"],
        &["--guard", "--from", "--json"],
        &["--guard", "--trust"],
        &["--guard", "--from", "a", "--from", "b"],
    ] {
        invoke(home.path(), project.path(), flags, 2);
    }
}
