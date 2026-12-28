//! Opt-in end-to-end freshness check. Uses a throwaway home and a small public OSV feed.
#![cfg(unix)]
use serde_json::Value;
use std::{env, fs, os::unix::fs::symlink, path::Path, process::Command};

#[test]
#[ignore = "requires explicit public OSV downloads via curl"]
fn managed_database_expiry_recovery_and_offline_reuse() {
    assert_eq!(env::var("CONCIERGE_TEST_FETCH").as_deref(), Ok("1"));
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let bin = root.join("bin");
    let scanner_dir = scanner_path();
    let curl = env::split_paths(&env::var_os("PATH").unwrap())
        .map(|d| d.join("curl"))
        .find(|p| p.is_absolute() && p.is_file())
        .unwrap();
    fs::create_dir(&bin).unwrap();
    symlink(curl, bin.join("curl")).unwrap();
    symlink(scanner_dir.join("osv-scanner"), bin.join("osv-scanner")).unwrap();
    fs::write(
        root.join("Cargo.lock"),
        include_bytes!("fixtures/graph/cargo/source/Cargo.lock"),
    )
    .unwrap();
    let settings = root.join(".config/osv-concierge/scan.json");
    let invoke = |args: &[&str], online: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .current_dir(&root)
            .env_clear()
            .env("HOME", &root)
            .env("PATH", if online { &bin } else { &scanner_dir })
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        (out.status.code().unwrap(), out)
    };
    let scan = |args: &[&str], online: bool, status: &str| {
        let (code, out) = invoke(args, online);
        assert!(out.stderr.is_empty(), "{out:?}");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["schema"], 2);
        let scan = &v["locks"][0]["osv"];
        assert!(
            scan["scanner"]
                .as_str()
                .unwrap()
                .starts_with("osv-scanner/")
        );
        assert!(scan.get("image").is_none() && scan.get("runner_update_available").is_none());
        assert_eq!(scan["freshness"]["status"], status);
        let findings = scan["findings"].as_array().unwrap();
        // Live public data can change independently of this test.
        assert_eq!(
            code,
            if !findings.is_empty() {
                3
            } else if status == "current" {
                0
            } else {
                4
            }
        );
        scan["database_sha256"].clone()
    };
    let first = scan(&["setup"], true, "current");
    let pinned = fs::read(&settings).unwrap();
    assert_eq!(scan(&["setup"], false, "current"), first);
    assert_eq!(scan(&["check"], false, "current"), first);
    assert_eq!(fs::read(&settings).unwrap(), pinned);
    let mut v: Value = serde_json::from_slice(&pinned).unwrap();
    assert_eq!(v["schema"], 4);
    assert_eq!(v["scanner"], "osv-scanner");
    assert_eq!(v.as_object().unwrap().len(), 4);
    assert!(v["npm"].is_null());
    assert_eq!(v["cargo"]["sha256"], first);
    let path = v["cargo"]["path"].as_str().unwrap().to_owned();
    v["cargo"]["modified_at"] = 1.into();
    v["cargo"]["fetched_at"] = 2.into();
    let stale = serde_json::to_vec_pretty(&v).unwrap();
    fs::write(&settings, &stale).unwrap();
    assert_eq!(scan(&["setup", "--offline"], false, "stale"), first);
    let (code, err) = invoke(&["setup"], false);
    assert_eq!(code, 2);
    assert!(String::from_utf8_lossy(&err.stderr).contains("curl"));
    assert_eq!(fs::read(&settings).unwrap(), stale);
    scan(&["setup"], true, "current");
    let fresh: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    let new = fresh["cargo"]["path"].as_str().unwrap();
    assert_ne!(new, path);
    assert!(Path::new(&path).is_file());
    fs::write(new, b"changed in a disposable HOME").unwrap();
    let (code, out) = invoke(&["check"], false);
    assert_eq!(code, 2);
    assert!(String::from_utf8_lossy(&out.stdout).contains("setup --refresh"));
    assert_eq!(invoke(&["setup", "--refresh"], false).0, 2);
    assert_eq!(
        fs::read(&settings).unwrap(),
        serde_json::to_vec_pretty(&fresh).unwrap()
    );
    scan(&["setup", "--refresh"], true, "current");
    let repaired: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    assert_eq!(repaired["cargo"]["path"], path);
}

fn scanner_path() -> std::path::PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .find(|dir| dir.is_absolute() && dir.join("osv-scanner").is_file())
        .expect("install official OSV-Scanner v2 to run scanner integration tests")
}
