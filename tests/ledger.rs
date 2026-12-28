#![cfg(unix)]
//! Local Ed25519 keys, synthetic databases, real CLI, no network or builder.
#[path = "../examples/support/batches.rs"]
mod batches;
use concierge_core::digest::digest;
use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn run(p: &Path, args: &[&str], code: i32) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(args)
        .current_dir(p)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    if code == 2 {
        assert!(out.stdout.is_empty());
        return Value::Null;
    }
    serde_json::from_slice(&out.stdout).unwrap()
}
fn setup(p: &Path) {
    for k in ["log", "db"] {
        fs::create_dir(p.join(k)).unwrap();
    }
    for k in ["log-key", "db-key"] {
        run(p, &["keygen", k], 0);
    }
}
fn signed(p: &Path, kind: &str, n: u64, t: u64, prev: &str, file: &str) -> String {
    let hash = digest(&fs::read(p.join(file)).unwrap());
    run(
        p,
        &[
            "sign-database",
            kind,
            file,
            &hash,
            &n.to_string(),
            &t.to_string(),
            &(t + 90).to_string(),
            prev,
            &format!("bundle-{n}"),
            "db-key/signing.key",
        ],
        0,
    )["release_sha256"]
        .as_str()
        .unwrap()
        .into()
}
fn update(p: &Path, k: &str, n: u64, pin: &str, head: &str, t: u64, code: i32) {
    let result = run(
        p,
        &[
            "update-database",
            k,
            &format!("bundle-{n}"),
            pin,
            "db",
            head,
            "db-key/verify.pub",
            &t.to_string(),
        ],
        code,
    );
    if code == 0 {
        assert_eq!(result["database_head"], pin);
    }
}
// Restore fixture bytes after each isolated negative case.
fn changed(path: PathBuf, test: impl FnOnce()) {
    let data = fs::read(&path).unwrap();
    let mut bad = data.clone();
    let end = bad.len() - 1;
    bad[end] ^= 1;
    fs::write(&path, bad).unwrap();
    test();
    fs::write(&path, data).unwrap();
}
#[test]
fn offline_feed_rejects_wrong_key_digest_expiry_forks_and_replays() {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    setup(p);
    fs::write(
        p.join("one.zip"),
        include_bytes!("fixtures/rescan/next/new.zip"),
    )
    .unwrap();
    fs::write(
        p.join("two.zip"),
        include_bytes!("fixtures/rescan/next/later.zip"),
    )
    .unwrap();
    run(
        p,
        &[
            "sign-database",
            "next",
            "one.zip",
            &digest(b"wrong"),
            "1",
            "10",
            "100",
            "init",
            "bad",
            "db-key/signing.key",
        ],
        2,
    );
    assert!(!p.join("bad").exists());
    let one = signed(p, "next", 1, 10, "init", "one.zip");
    for name in ["release.sig", "release.json", "database.zip"] {
        changed(p.join("bundle-1").join(name), || {
            update(p, "next", 1, &one, "init", 10, 2)
        });
    }
    run(
        p,
        &[
            "update-database",
            "next",
            "bundle-1",
            &one,
            "db",
            "init",
            "log-key/verify.pub",
            "10",
        ],
        2,
    );
    update(p, "rust", 1, &one, "init", 10, 2);
    update(p, "next", 1, &digest(b"other"), "init", 10, 2);
    update(p, "next", 1, &one, "init", 9, 2);
    update(p, "next", 1, &one, "init", 100, 2);
    update(p, "next", 1, &one, "init", 10, 0);
    let two = signed(p, "next", 2, 20, &one, "two.zip");
    update(p, "next", 2, &two, "init", 20, 2);
    update(p, "next", 2, &two, &one, 20, 0);
    update(p, "next", 1, &one, &two, 21, 2);
    let three = signed(p, "next", 3, 30, &two, "one.zip");
    update(p, "next", 3, &three, &two, 30, 2);
    let four = signed(p, "next", 4, 35, &two, "one.zip");
    update(p, "next", 4, &four, &two, 35, 2);
    assert_eq!(fs::read_dir(p.join("db")).unwrap().count(), 2);
}

fn verify(p: &Path, head: &str, db: &str, code: i32) -> Value {
    run(
        p,
        &[
            "verify-history",
            "log",
            head,
            "log-key/verify.pub",
            "db",
            db,
            "db-key/verify.pub",
        ],
        code,
    )
}
fn issue_state<'a>(value: &'a Value, id: &str) -> &'a str {
    value["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["advisory"] == id)
        .unwrap()["state"]
        .as_str()
        .unwrap()
}
fn exercise(kind: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path();
    setup(p);
    let src = PathBuf::from(env::var_os("CONCIERGE_TEST_RESCAN_DIR").unwrap())
        .join(kind)
        .canonicalize()
        .unwrap();
    let input = PathBuf::from(env::var_os("CONCIERGE_TEST_RESCAN_INPUT").unwrap())
        .join(kind)
        .canonicalize()
        .unwrap();
    let socket = env::var("CONCIERGE_TEST_SOCKET").unwrap();
    let summary: Value =
        serde_json::from_slice(&fs::read(src.join("summary.json")).unwrap()).unwrap();
    batches::generate(&summary, &p.join("data"));
    let t = summary["built_at"].as_u64().unwrap();
    let db1 = signed(p, kind, 1, t + 10, "init", "data/fixtures/new.zip");
    update(p, kind, 1, &db1, "init", t + 73, 0);
    let append = |batch: u64, head: &str, db: &str, now: u64, code: i32| {
        run(
            p,
            &[
                "rescan-signed",
                src.join("proof").to_str().unwrap(),
                summary["proof_sha256"].as_str().unwrap(),
                src.join("verify.pub").to_str().unwrap(),
                &format!("data/batch-{batch}"),
                "log",
                head,
                "db",
                db,
                "db-key/verify.pub",
                "log-key/signing.key",
                &now.to_string(),
                &socket,
                "--plan",
                input.to_str().unwrap(),
            ],
            code,
        )
    };
    let a = append(1, "init", &db1, t + 73, 0);
    assert_eq!(a["rounds"], 64);
    assert_eq!(
        issue_state(&a["report"]["checks"][63], "DEMO-rescan"),
        "resolved"
    );
    let h1 = a["journal_head"].as_str().unwrap();
    append(1, h1, &db1, t + 73, 2);
    append(2, "init", &db1, t + 75, 2);
    append(2, h1, &db1, t + 76, 2);
    changed(p.join("log/000000000001/checkpoint.json"), || {
        append(2, h1, &db1, t + 75, 2);
    });
    let b = append(2, h1, &db1, t + 75, 3);
    let h2 = b["journal_head"].as_str().unwrap();
    assert_eq!(b["report"]["journal"]["first_round"], 65);
    assert_eq!(
        issue_state(&b["report"]["checks"][0], "DEMO-rescan"),
        "reopened"
    );
    assert_eq!(
        issue_state(&b["report"]["checks"][1], "DEMO-rescan"),
        "continuing"
    );
    let candidate = b["report"]["plans"]["baseline"]["candidates"][0]["file"]
        .as_str()
        .unwrap();
    let db2 = signed(p, kind, 2, t + 120, &db1, "data/fixtures/later.zip");
    update(p, kind, 2, &db2, &db1, t + 120, 0);
    append(3, h2, &db1, t + 120, 2);
    let c = append(3, h2, &db2, t + 120, 3);
    assert_eq!(issue_state(&c["report"]["checks"][0], "DEMO-later"), "new");
    assert_eq!(
        c["report"]["journal"]["observation_gaps"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let h3 = c["journal_head"].as_str().unwrap();
    let verified = verify(p, h3, &db2, 0);
    assert_eq!(verified["rounds"], 67);
    assert_eq!(verified["observation_gap_count"], 1);
    run(
        p,
        &[
            "verify-history",
            "log",
            h3,
            "db-key/verify.pub",
            "db",
            &db2,
            "db-key/verify.pub",
        ],
        2,
    );
    verify(p, h2, &db2, 2);
    verify(p, h3, &db1, 2);
    for name in [
        "segment.sig",
        "segment.json",
        "checkpoint.json",
        "history.json",
        "report.json",
        candidate,
    ] {
        changed(p.join("log/000000000002").join(name), || {
            verify(p, h3, &db2, 2);
        });
    }
    changed(p.join("db/000000000001/database.zip"), || {
        verify(p, h3, &db2, 2);
    });
    for target in ["log/000000000002", "log/000000000003", "db/000000000002"] {
        let saved = p.join("withheld");
        let path = p.join(target);
        fs::rename(&path, &saved).unwrap();
        verify(p, h3, &db2, 2);
        fs::rename(saved, path).unwrap();
    }
    assert_eq!(verify(p, h3, &db2, 0)["segments"], 3);
    fs::write(p.join("log/000000000003/unsigned.lock"), b"unexpected").unwrap();
    verify(p, h3, &db2, 2);
}
#[test]
#[ignore = "local signed Next.js pair and pinned scanner"]
fn next_journal() {
    exercise("next")
}
#[test]
#[ignore = "local signed Rust pair and pinned scanner"]
fn rust_journal() {
    exercise("rust")
}
