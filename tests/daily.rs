//! Cold-start contracts. Each process gets a private home with no user configuration.
#![cfg(unix)]

use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::symlink,
    path::Path,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::tempdir;
use zip::{ZipWriter, write::SimpleFileOptions};

fn run(dir: &Path, args: &[&str], code: i32) -> Output {
    run_in(dir, dir, args, code)
}

fn run_in(home: &Path, dir: &Path, args: &[&str], code: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .env_clear()
        .env("HOME", home)
        .env("PATH", scanner_path())
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    output
}

fn check(dir: &Path, code: i32) -> Value {
    let out = run(dir, &["check", "--json"], code);
    report(out)
}

fn report(out: Output) -> Value {
    assert!(out.stderr.is_empty());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], 2);
    for lock in v["locks"].as_array().unwrap() {
        let scan = &lock["osv"];
        if scan["status"] == "checked" {
            assert!(
                scan["scanner"]
                    .as_str()
                    .unwrap()
                    .starts_with("osv-scanner/")
            );
            assert!(scan.get("image").is_none());
            assert!(scan.get("runner_update_available").is_none());
        }
    }
    v
}

#[test]
fn short_help_and_command_help_do_not_execute_operations() {
    let dir = tempdir().unwrap();
    let top = run(dir.path(), &["--help"], 0);
    let top = String::from_utf8(top.stdout).unwrap();
    assert!(top.lines().count() <= 15);
    assert!(top.contains("check") && top.contains("help setup") && top.contains("help all"));
    assert!(top.contains("登録済みの DB") && top.contains("公開 OSV DB"));
    assert!(!top.contains("archive-retire"));
    for command in ["check", "review", "pre-commit", "guard --staged"] {
        assert!(top.contains(&format!("osv-concierge {command}")));
    }
    let guard = String::from_utf8(run(dir.path(), &["help", "guard"], 0).stdout).unwrap();
    assert!(guard.contains("/usr/bin/bwrap") && guard.contains("/usr/local/bin/osv-scanner"));
    assert!(guard.contains("ロックがなければ依存は未確認") && guard.contains("NixOS は部分検査"));
    let hook = String::from_utf8(run(dir.path(), &["pre-commit", "--help"], 0).stdout).unwrap();
    assert!(hook.contains("OSV 検査は含みません") && hook.contains("警告のみ・対象なしは終了0"));
    let setup_help = run(dir.path(), &["help", "setup"], 0);
    assert_eq!(
        setup_help.stdout,
        run(dir.path(), &["setup", "--help"], 0).stdout
    );
    let setup_help = String::from_utf8(setup_help.stdout).unwrap();
    assert!(setup_help.contains("osv-concierge setup --npm ./npm-all.zip"));
    assert!(setup_help.contains("osv-concierge setup --cargo ./crates-all.zip"));
    let all = run(dir.path(), &["help", "all"], 0);
    let all = String::from_utf8(all.stdout).unwrap();
    for name in [
        "review-update",
        "diff",
        "pre-commit",
        "archive-retire",
        "watch-init",
        "collector-check",
        "trace-ecs",
        "setup",
        "check",
    ] {
        let topic = run(dir.path(), &[name, "--help"], 0);
        let topic = String::from_utf8(topic.stdout).unwrap();
        let expected = format!("osv-concierge {name} ");
        assert!(all.contains(&expected) && topic.contains(&expected));
        assert!(topic.lines().count() < 20);
    }
    run(dir.path(), &["hook", "install", "--help"], 0);
    run(dir.path(), &["keygen", "--help"], 0);
    run(dir.path(), &["check", "--json", "--json"], 2);
    run(dir.path(), &["setup", "--npm", "a", "--npm", "b"], 2);
    let out = run(dir.path(), &["review-update", "next"], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("review-update next"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("archive-"));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn no_project_or_partial_scope_cannot_turn_green() {
    let dir = tempdir().unwrap();
    let p = dir.path();
    let bare = run(p, &[], 4);
    assert!(String::from_utf8_lossy(&bare.stdout).contains("対象なし"));
    assert_eq!(bare.stdout, run(p, &["check", "."], 4).stdout);
    fs::create_dir(p.join("nested")).unwrap();
    fs::write(p.join("nested/Cargo.lock"), "invalid").unwrap();
    fs::write(p.join("pnpm-lock.yaml"), "").unwrap();
    fs::write(p.join("Cargo.toml"), "").unwrap();
    let data = check(p, 4);
    assert_eq!(data["decision"], "incomplete");
    assert_eq!(data["gaps"].as_array().unwrap().len(), 2);
    assert_eq!(data["locks"].as_array().unwrap().len(), 0);
    let out = run(p, &["check", "nested", "--json"], 2);
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["decision"], "error");
}

#[test]
fn unsupported_formats_do_not_suggest_moving_or_creating_an_npm_lock() {
    for file in ["go.mod", "go.sum", "yarn.lock", "pnpm-lock.yaml"] {
        let dir = tempdir().unwrap();
        let p = dir.path();
        let is_go = file.starts_with("go.");
        fs::write(p.join(file), "input is never read").unwrap();
        if !is_go {
            fs::write(p.join("package.json"), "{}").unwrap();
        }
        for (out, name) in [
            (run(p, &[], 4).stdout, "check"),
            (run(p, &["setup", "--offline"], 2).stderr, "setup"),
        ] {
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains(file), "{name}: {text}");
            assert!(
                !text.contains("フォルダに移動") && !text.contains("check DIR"),
                "{text}"
            );
            assert!(!text.contains("package-lock.json"), "{text}");
            assert!(text.contains("対象外") || text.contains("未対応"), "{text}");
        }
        let report = check(p, 4);
        assert_eq!(report["decision"], "incomplete");
        assert_eq!(report["locks"], json!([]));
        let reasons: Vec<_> = report["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|gap| gap["reason"].as_str().unwrap())
            .collect();
        if is_go {
            assert_eq!(reasons, ["unsupported_lock"]);
        } else {
            assert_eq!(reasons, ["missing_lock", "unsupported_lock"]);
        }
    }
}

#[test]
fn no_configuration_still_checks_both_locks_but_never_runs_a_tool_or_writes() {
    let dir = tempdir().unwrap();
    let p = dir.path();
    fs::write(
        p.join("package-lock.json"),
        include_bytes!("fixtures/graph/npm/source/package-lock.json"),
    )
    .unwrap();
    fs::write(
        p.join("Cargo.lock"),
        include_bytes!("fixtures/graph/cargo/source/Cargo.lock"),
    )
    .unwrap();
    // A checkout cannot choose the user's OSV databases.
    fs::write(p.join("scan.json"), "malformed").unwrap();
    let out = run(p, &[], 4);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("OSV 未検査") && text.contains("help setup"));
    assert!(text.contains("手元の ZIP を登録する") && text.contains("公開 DB を取得"));
    assert!(!text.contains("検出なし"));
    let data = check(p, 4);
    assert_eq!(data["staged"]["status"], "not_git_root");
    assert_eq!(data["locks"][0]["packages"], 2);
    assert_eq!(data["locks"][1]["packages"], 3);
    assert_eq!(data["locks"][1]["osv"]["status"], "not_configured");
    assert_eq!(fs::read_dir(p).unwrap().count(), 3);
    fs::write(p.join("npm-shrinkwrap.json"), "{}").unwrap();
    let data = check(p, 4);
    assert_eq!(data["gaps"][0]["reason"], "conflicting_npm_locks");
    assert_eq!(data["locks"].as_array().unwrap().len(), 1);
}

#[test]
fn bad_inputs_do_not_hide_other_results_or_disclose_contents() {
    let dir = tempdir().unwrap();
    let p = dir.path();
    fs::write(
        p.join("npm-shrinkwrap.json"),
        include_bytes!("fixtures/graph/npm/source/package-lock.json"),
    )
    .unwrap();
    symlink("npm-shrinkwrap.json", p.join("Cargo.lock")).unwrap();
    let data = check(p, 2);
    assert_eq!(data["errors"][0]["scope"], "Cargo.lock");
    assert_eq!(data["locks"][0]["file"], "npm-shrinkwrap.json");
    fs::write(p.join("npm-shrinkwrap.json"),br#"{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0","resolved":"https://secret-value@invalid","integrity":"secret-value"}}}"#).unwrap();
    let data = check(p, 2);
    assert_eq!(data["errors"].as_array().unwrap().len(), 1);
    assert_eq!(data["gaps"][0]["reason"], "unsupported_lock");
    assert!(!data.to_string().contains("secret-value"));
}

#[test]
fn broken_profile_is_an_error_even_for_a_well_formed_lock() {
    let dir = tempdir().unwrap();
    let p = dir.path();
    fs::write(
        p.join("Cargo.lock"),
        include_bytes!("fixtures/graph/cargo/source/Cargo.lock"),
    )
    .unwrap();
    fs::create_dir_all(p.join(".config/osv-concierge")).unwrap();
    fs::write(p.join(".config/osv-concierge/scan.json"), b"{}").unwrap();
    let value = check(p, 2);
    assert_eq!(value["decision"], "error");
    assert_eq!(value["locks"][0]["osv"]["status"], "failed");
    assert_eq!(value["errors"][0]["scope"], "setup");
    let out = run(p, &["setup", "--refresh"], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("scan.json"));
    assert_eq!(
        fs::read(p.join(".config/osv-concierge/scan.json")).unwrap(),
        b"{}"
    );
}

const NPM_ID: &str = "GHSA-35jh-r3h4-6jhm";
const CARGO_ID: &str = "RUSTSEC-2020-0071";

#[test]
fn explicit_zip_scans_need_neither_profile_nor_docker_and_validate_inputs() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    for (kind, lock, db) in [
        (
            "next",
            "update/source/package-lock.json",
            "update/npm-osv.zip",
        ),
        (
            "rust",
            "remediation/source/Cargo.lock",
            "remediation/crates.io-osv.zip",
        ),
    ] {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let (lock, db) = (base.join(lock), base.join(db));
        let args = [
            "scan-lock",
            kind,
            lock.to_str().unwrap(),
            db.to_str().unwrap(),
        ];
        let out = run(root, &args, 3);
        let scan: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(scan["schema"], 2);
        assert!(
            scan["scanner"]
                .as_str()
                .unwrap()
                .starts_with("osv-scanner/")
        );
        assert_eq!(scan["findings"].as_array().unwrap().len(), 1);
        assert!(scan.get("runner_image").is_none());
        let mut invalid = args;
        invalid[3] = args[2];
        run(root, &invalid, 2);
    }
    assert!(!root.join(".config").exists());
}

#[test]
fn review_requires_isolation_only_after_validating_the_baseline() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let image = format!("sha256:{}", "a".repeat(64));
    for (kind, fixture) in [("next", "update"), ("rust", "remediation")] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(fixture);
        let mut args = vec![
            "review-update",
            kind,
            path.to_str().unwrap(),
            "--test-image",
            &image,
        ];
        if kind == "next" {
            args.extend(["--npm-cache", "."]);
        }
        let err = run(root, &args, 2);
        assert!(
            err.stdout.is_empty() && String::from_utf8_lossy(&err.stderr).contains("Docker CLI"),
            "{err:?}"
        );
        args[2] = ".";
        let err = run(root, &args, 2);
        assert!(!String::from_utf8_lossy(&err.stderr).contains("Docker"));
    }
}

fn advisory(path: &Path, id: &str, ecosystem: &str, name: &str, version: &str) {
    let mut zip = ZipWriter::new(fs::File::create(path).unwrap());
    zip.start_file(format!("{id}.json"), SimpleFileOptions::default())
        .unwrap();
    serde_json::to_writer(
        &mut zip,
        &json!({
            "id": id,
            "affected": [{"package":{"ecosystem":ecosystem,"name":name},"versions":[version]}]
        }),
    )
    .unwrap();
    zip.finish().unwrap();
}

fn check_both(npm: &str, cargo: &str) {
    let root = tempdir().unwrap();
    let home = root.path().join("home");
    let project = root.path().join("working copy");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&project).unwrap();
    let invoke = |args: &[&str], code| run_in(&home, &project, args, code);
    fs::write(project.join("package-lock.json"), br#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz","integrity":"sha512-example"}}}"#).unwrap();
    fs::write(
        project.join("Cargo.lock"),
        format!(
            r#"version = 4
[[package]]
name = "time"
version = "0.1.44"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{}"
"#,
            "0".repeat(64)
        ),
    )
    .unwrap();
    invoke(&[], 4);
    invoke(&["setup", "--cargo", cargo], 0);
    let partial = String::from_utf8(invoke(&[], 3).stdout).unwrap();
    assert!(partial.starts_with("要確認（終了3）"));
    assert!(partial.contains("OSV 未検査（DB 未登録）") && partial.contains("time@0.1.44"));
    assert!(partial.contains("DB の鮮度は不明") && partial.contains("手元の ZIP"));
    assert!(!partial.contains("検査エラー"));
    let profile = home.join(".config/osv-concierge/scan.json");
    let pinned = fs::read(&profile).unwrap();
    invoke(&["setup", "--npm", cargo], 2);
    assert_eq!(fs::read(&profile).unwrap(), pinned);
    invoke(&["setup", "--npm", npm], 0);
    let saved = fs::read(&profile).unwrap();
    let settings: Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(settings["schema"], 4);
    assert_eq!(settings["scanner"], "osv-scanner");
    assert_eq!(settings.as_object().unwrap().len(), 4);
    let checked = report(invoke(&["check", "--json"], 3));
    assert_eq!(checked["decision"], "review");
    assert_eq!(checked["locks"].as_array().unwrap().len(), 2);
    for (i, (kind, id)) in [("npm", NPM_ID), ("cargo", CARGO_ID)]
        .into_iter()
        .enumerate()
    {
        let scan = &checked["locks"][i]["osv"];
        assert_eq!(scan["status"], "checked");
        assert_eq!(scan["freshness"]["status"], "unknown");
        assert_eq!(scan["database_sha256"], settings[kind]["sha256"]);
        assert!(
            scan["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["id"] == id)
        );
    }
    assert_eq!(
        report(invoke(&["setup", "--offline", "--json"], 3)),
        checked
    );
    assert_eq!(fs::read(&profile).unwrap(), saved);
    assert_eq!(fs::read_dir(project).unwrap().count(), 2);
}

#[test]
fn manual_setup_and_offline_checks_need_only_the_official_scanner() {
    let root = tempdir().unwrap();
    let npm = root.path().join("npm.zip");
    let cargo = root.path().join("crates.io.zip");
    advisory(&npm, NPM_ID, "npm", "lodash", "4.17.15");
    advisory(&cargo, CARGO_ID, "crates.io", "time", "0.1.44");
    check_both(npm.to_str().unwrap(), cargo.to_str().unwrap());
}

#[test]
fn legacy_profiles_work_without_docker_and_only_migrate_on_registration() {
    let root = tempdir().unwrap();
    let home = root.path();
    let db = home.join("crates.zip");
    advisory(&db, CARGO_ID, "crates.io", "time", "0.1.44");
    fs::write(
        home.join("Cargo.lock"),
        include_bytes!("fixtures/graph/cargo/source/Cargo.lock"),
    )
    .unwrap();
    run(home, &["setup", "--cargo", "crates.zip"], 0);
    let path = home.join(".config/osv-concierge/scan.json");
    let initial: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut legacy = json!({
        "schema":1, "npm":null, "cargo":initial["cargo"],
        "socket":"/unused/docker.sock", "image":concierge_core::digest::digest(b"old runner")
    });
    let v1 = serde_json::to_vec_pretty(&legacy).unwrap();
    fs::write(&path, &v1).unwrap();
    let scan = check(home, 4);
    assert_eq!(scan["locks"][0]["osv"]["freshness"]["status"], "unknown");
    let text = String::from_utf8(run(home, &[], 4).stdout).unwrap();
    assert!(text.starts_with("検査済み・鮮度不明（終了4）"), "{text}");
    assert!(!text.contains("OSV 未検査"), "{text}");
    assert_eq!(fs::read(&path).unwrap(), v1);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    legacy["schema"] = json!(2);
    legacy["recipe_sha256"] = json!(concierge_core::digest::digest(b"obsolete recipe"));
    legacy["cargo"]["modified_at"] = json!(now);
    legacy["cargo"]["fetched_at"] = json!(now);
    let v2 = serde_json::to_vec_pretty(&legacy).unwrap();
    fs::write(&path, &v2).unwrap();
    assert_eq!(
        report(run(home, &["setup", "--offline", "--json"], 0))["decision"],
        "clear"
    );
    let failed = run(home, &["setup", "--refresh"], 2);
    assert!(String::from_utf8_lossy(&failed.stderr).contains("curl"));
    assert_eq!(fs::read(&path).unwrap(), v2);

    advisory(&home.join("npm.zip"), NPM_ID, "npm", "lodash", "4.17.15");
    run(home, &["setup", "--npm", "npm.zip"], 0);
    let saved = fs::read(&path).unwrap();
    let migrated: Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(migrated["schema"], 4);
    assert_eq!(migrated["scanner"], "osv-scanner");
    assert_eq!(migrated.as_object().unwrap().len(), 4);
    assert_eq!(migrated["cargo"], legacy["cargo"]);
    assert_eq!(check(home, 0)["decision"], "clear");

    fs::write(&db, b"changed").unwrap();
    let scan = check(home, 2);
    assert_eq!(scan["locks"][0]["osv"]["status"], "failed");
    assert!(
        scan["errors"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("SHA-256")
    );
    run(home, &["setup", "--cargo", "crates.zip"], 2);
    assert_eq!(fs::read(&path).unwrap(), saved);
}

#[test]
#[ignore = "requires preloaded npm and crates.io OSV ZIPs"]
fn setup_once_then_check_both_ecosystems_and_reject_the_wrong_database() {
    check_both(
        &std::env::var("CONCIERGE_TEST_NPM_DB").unwrap(),
        &std::env::var("CONCIERGE_TEST_CARGO_DB").unwrap(),
    );
}

#[test]
fn automatic_setup_checks_inputs_before_download_and_suggests_the_missing_step() {
    let tmp = tempdir().unwrap();
    let cwd = tmp.path();
    let fails = |args: &[&str], hint: &str| {
        let out = run(cwd, args, 2);
        assert!(out.stdout.is_empty());
        let message = String::from_utf8(out.stderr).unwrap();
        assert!(message.contains(hint), "{message}");
        assert!(!cwd.join(".config").exists());
        message
    };
    let ordinary = fails(&["setup"], "検査する依存");
    assert!(ordinary.contains("フォルダに移動して osv-concierge setup を実行"));
    let offline = fails(&["setup", "--offline"], "Cargo.lock");
    let move_to = offline.find("フォルダに移動").unwrap();
    let register = offline.find("DB が未登録なら").unwrap();
    let retry = offline
        .find("osv-concierge setup --offline を実行")
        .unwrap();
    assert!(move_to < register && register < retry);
    assert!(offline.contains("setup --npm ZIP") && offline.contains("setup --cargo ZIP"));
    assert!(!offline.contains("setup を実行"));
    let conflict = cwd.join("conflict");
    fs::create_dir(&conflict).unwrap();
    fs::write(conflict.join("package-lock.json"), "{}").unwrap();
    fs::write(conflict.join("npm-shrinkwrap.json"), "{}").unwrap();
    let message = fails(&["setup", "conflict"], "使用する npm ロックを確認");
    assert!(message.contains("package-lock.json と npm-shrinkwrap.json"));
    assert!(!message.contains("フォルダに移動"));
    fs::write(
        cwd.join("package-lock.json"),
        br#"{"lockfileVersion":3,"packages":{"":{}}}"#,
    )
    .unwrap();
    let empty = fails(&["setup"], "package-lock.json に検査する依存がありません");
    assert!(!empty.contains("フォルダに移動"));
    fs::write(cwd.join("Cargo.lock"), "bad input").unwrap();
    fails(&["setup"], "Cargo.lock");
    fs::write(
        cwd.join("Cargo.lock"),
        include_bytes!("fixtures/graph/cargo/source/Cargo.lock"),
    )
    .unwrap();
    let unregistered = fails(&["setup", "--offline"], "未登録");
    assert!(unregistered.contains("help setup") && unregistered.contains("setup --cargo ZIP"));
    assert!(unregistered.contains("setup --offline を再実行"));
    assert!(!unregistered.contains("setup を実行"));
    fails(&["setup", "--refresh", "--offline"], "同時");
    for option in ["--image", "--socket", "--start", "--rebuild"] {
        fails(&["setup", option], "review-update");
    }
    fails(&["setup", "--npm", "example", "--refresh"], "使い方");
    fails(&["setup", "--json", "--json"], "使い方");
    fails(&["setup", "--json"], "curl");
}

fn scanner_path() -> std::path::PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .find(|dir| dir.is_absolute() && dir.join("osv-scanner").is_file())
        .expect("install official OSV-Scanner v2 to run scanner integration tests")
}

#[test]
fn cargo_local_findings_are_excluded_and_go_coverage_is_visible() {
    let dir = tempdir().unwrap();
    let p = dir.path();
    let lock = |source: bool| {
        let mut text =
            String::from("version = 4\n[[package]]\nname = \"time\"\nversion = \"0.1.44\"\n");
        if source {
            text.push_str(&format!(
                "source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
                "0".repeat(64)
            ));
        }
        text
    };
    fs::write(p.join("Cargo.lock"), lock(false)).unwrap();
    assert_eq!(check(p, 4)["locks"][0]["packages"], 0);
    let mut mixed = lock(false);
    mixed.push_str(&format!(
        "[[package]]\nname = \"example\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
        "0".repeat(64)
    ));
    advisory(
        &p.join("cargo.zip"),
        CARGO_ID,
        "crates.io",
        "time",
        "0.1.44",
    );
    run(p, &["setup", "--cargo", "cargo.zip"], 0);
    fs::write(p.join("Cargo.lock"), &mixed).unwrap();
    let data = check(p, 4);
    assert_eq!(data["locks"][0]["packages"], 1);
    assert_eq!(data["locks"][0]["osv"]["findings"], json!([]));
    fs::write(p.join("go.mod"), "unused").unwrap();
    fs::write(p.join("go.sum"), "unused").unwrap();
    let data = check(p, 4);
    assert_eq!(
        data["gaps"],
        json!([{"file":"go.mod","reason":"unsupported_lock"}])
    );
    fs::write(p.join("Cargo.lock"), lock(true)).unwrap();
    assert_eq!(
        check(p, 3)["locks"][0]["osv"]["findings"][0]["id"],
        CARGO_ID
    );
    let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .env_clear()
        .env("HOME", p)
        .env("PATH", "/no-executables")
        .current_dir(p)
        .args(["check", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let diagnostics = String::from_utf8_lossy(&out.stdout);
    assert!(diagnostics.contains("公式 OSV-Scanner v2 が必要"));
    assert!(diagnostics.contains("検査フォルダの外") && diagnostics.contains("PATH"));
}

#[test]
fn valid_workspace_and_ambiguous_cargo_coordinates_are_incomplete() {
    let dir = tempdir().unwrap();
    let p = dir.path();
    fs::write(p.join("package-lock.json"), br#"{"lockfileVersion":3,"packages":{"":{},"node_modules/demo":{"resolved":"packages/demo","link":true},"packages/demo":{"version":"1.0.0"}}}"#).unwrap();
    fs::write(p.join("Cargo.lock"), format!(
        "version = 4\n[[package]]\nname = \"same\"\nversion = \"1.0.0\"\n[[package]]\nname = \"same\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
        "0".repeat(64)
    )).unwrap();
    let data = check(p, 4);
    assert_eq!(data["gaps"].as_array().unwrap().len(), 2);
    assert_eq!(data["errors"], json!([]));
}
