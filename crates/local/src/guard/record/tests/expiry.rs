//! Real clock, real executables, deliberately short signed review window.
//! No production option or environment variable can override the guard clock.
use super::*;
use crate::guard::{self, store, supply, trust};
use std::{env, fs, path::Path, process::Command, time::Duration};

#[test]
#[ignore = "uses a verified image and DB pin in a private Mac sandbox"]
fn image_scan_holds_after_trivy_approval_expires() {
    let tools = env::var("GUARD_TEST_TOOLS").unwrap();
    let cli = env::var("GUARD_TEST_CLI").unwrap();
    let archive = env::var("GUARD_TEST_IMAGE_ARCHIVE").unwrap();
    let db = env::var("GUARD_TEST_TRIVY_DB").unwrap();
    let pin = env::var("GUARD_TEST_TRIVY_DB_PIN").unwrap();
    let work = tempfile::tempdir().unwrap();
    let host_profile = work.path().join("profile");
    let keys = work.path().join("keys");
    let full = work.path().join("full");
    let copy = work.path().join("short");
    fs::create_dir(&host_profile).unwrap();
    fs::create_dir(&copy).unwrap();
    crate::keygen(&keys).unwrap();
    let key_file = keys.join("signing.key");
    let signing = crate::update::load_signing_key(&key_file, Path::new(&tools)).unwrap();
    supply::issue(&key_file, None, &full, Path::new(&tools), "all").unwrap();
    for tool in guard::TOOLS {
        fs::copy(full.join(tool.name()), copy.join(tool.name())).unwrap();
    }
    let now = trust::now().unwrap();
    let mut record = Record::decode(
        &store::envelope(&store::bundle(&full).unwrap()).unwrap(),
        now,
    )
    .unwrap();
    let cutoff = now + 22;
    record.trivy.binary.expires = cutoff;
    let bytes = record.sign(&signing).unwrap();
    fs::write(copy.join("record.json"), &bytes).unwrap();
    let run = |args: &[&str], code: i32| {
        let output = Command::new(&cli)
            .env_clear()
            .env("HOME", &host_profile)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(work.path())
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        let json = read_json(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(code), "{json}");
        json
    };
    run(
        &[
            "setup",
            "--guard",
            "--from",
            copy.to_str().unwrap(),
            "--trust",
            &digest(&bytes),
            "--accept",
        ],
        0,
    );
    let args = [
        "guard",
        "--image-archive",
        &archive,
        "--trivy-db",
        &db,
        "--trivy-db-sha256",
        &pin,
    ];
    let before = run(&args, 3);
    assert!(before["items"][0]["gap"].is_null());
    assert!(
        before["inventory"]["advisories"]
            .as_array()
            .is_some_and(|v| !v.is_empty())
    );
    std::thread::sleep(Duration::from_secs(
        cutoff.saturating_sub(trust::now().unwrap()),
    ));
    let review_without_db = before["configuration"]["user"] == "root"
        || ["metadata_secrets", "final_secrets", "historical_secrets"]
            .iter()
            .any(|section| {
                before[*section]["findings"]
                    .as_array()
                    .is_some_and(|hits| !hits.is_empty())
            });
    let after = run(&args, if review_without_db { 3 } else { 4 });
    assert_eq!(after["coverage"], "partial");
    assert_eq!(after["items"][0]["gap"], "approval_expired");
    assert_eq!(after["items"][1]["gap"], "approval_expired");
    assert!(after["inventory"].is_null() && after["database"].is_null());
    for section in [
        "configuration",
        "metadata_secrets",
        "final_secrets",
        "historical_secrets",
    ] {
        assert_eq!(before[section], after[section], "{section}");
    }
}

#[test]
#[ignore = "requires GUARD_TEST_TOOLS and a local Mac sandbox"]
fn staged_holds_at_expiry_and_recovers_only_from_a_new_signed_review() {
    let tools = env::var_os("GUARD_TEST_TOOLS").unwrap();
    let tools = Path::new(&tools);
    assert!(tools.is_absolute());
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    let repo = work.path().join("app");
    let first = work.path().join("first");
    let next = work.path().join("next");
    let keys = work.path().join("keys");
    for path in [&home, &repo] {
        fs::create_dir(path).unwrap();
    }
    let cmd = |exe: &Path| {
        let mut c = Command::new(exe);
        c.env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&repo);
        c
    };
    fs::write(repo.join("app.conf"), "MODE=dev\n").unwrap();
    for args in [["init", "--template="], ["add", "app.conf"]] {
        assert!(
            cmd(Path::new("/usr/bin/git"))
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let cli =
        env::var_os("GUARD_TEST_CLI").expect("set GUARD_TEST_CLI to the local release binary");
    let run = |args: &[&str], code| {
        let output = cmd(Path::new(&cli))
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        let result = read_json(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(code), "{result}");
        result
    };
    crate::keygen(&keys).unwrap();
    let key = keys.join("signing.key");
    let signing = crate::update::load_signing_key(&key, tools).unwrap();
    supply::issue(&key, None, &first, tools, "all").unwrap();
    let now = trust::now().unwrap();
    let mut short = Record::decode(
        &store::envelope(&store::bundle(&first).unwrap()).unwrap(),
        now,
    )
    .unwrap();
    let expiry = now + 12;
    short.gitleaks.rules.expires = expiry;
    let data = short.sign(&signing).unwrap();
    // Put the modified signed test record in its own new directory.
    let trial = work.path().join("trial");
    fs::create_dir(&trial).unwrap();
    for tool in guard::TOOLS {
        fs::copy(first.join(tool.name()), trial.join(tool.name())).unwrap();
    }
    fs::write(trial.join("record.json"), &data).unwrap();
    let id = digest(&data);
    let accept = [
        "setup",
        "--guard",
        "--from",
        trial.to_str().unwrap(),
        "--trust",
        &id,
        "--accept",
    ];
    assert_eq!(run(&accept, 0)["generation"], 1);
    let staged = ["guard", "--staged"];
    assert_eq!(run(&staged, 0)["action"], "pass");
    let seconds = expiry.saturating_sub(trust::now().unwrap());
    assert!(seconds <= 12);
    std::thread::sleep(Duration::from_secs(seconds));
    let result = run(&staged, 4);
    assert_eq!(result["items"][0]["gap"], "approval_expired");
    assert_eq!(run(&accept, 4)["reason"], "approval_expired");
    let new_id = supply::issue(&key, Some(&trial), &next, tools, "gitleaks").unwrap();
    let update = [
        "setup",
        "--guard",
        "--from",
        next.to_str().unwrap(),
        "--accept",
    ];
    assert_eq!(run(&update, 0)["id"], new_id);
    assert_eq!(run(&staged, 0)["action"], "pass");
    // A first-time user with an expired release pin can verify a new full
    // bundle through the signed partial update, without running the old kit.
    let fresh = work.path().join("fresh");
    fs::create_dir(&fresh).unwrap();
    let full = work.path().join("full");
    let full_id = supply::issue(&key, Some(&next), &full, tools, "all").unwrap();
    let fresh_run = |args: &[&str], code| {
        let output = cmd(Path::new(&cli))
            .env("HOME", &fresh)
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        let report = read_json(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(code), "{report}");
        report
    };
    assert_eq!(fresh_run(&accept, 4)["reason"], "approval_expired");
    assert!(fs::read_dir(&fresh).unwrap().next().is_none());
    let mut renewed = accept;
    renewed[3] = full.to_str().unwrap();
    assert_eq!(fresh_run(&renewed, 0)["id"], full_id);
    assert_eq!(fresh_run(&staged, 0)["action"], "pass");
    // Seven synthetic daily checks of the resulting record; no additional
    // admissions, changed payloads or scanner launches.
    let active = Record::decode(
        &store::envelope(&store::bundle(&next).unwrap()).unwrap(),
        trust::now().unwrap(),
    )
    .unwrap();
    for day in 1..=7 {
        for tool in guard::TOOLS {
            active.check(tool, now + day * 86400).unwrap();
        }
    }
}
