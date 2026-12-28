//! Consumer contract for review: no registry, Docker, Git or host build tools.
#![cfg(unix)]

use concierge_core::{check::freshness::DAY, digest::digest};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::{TempDir, tempdir};
use zip::{ZipWriter, write::SimpleFileOptions};

struct Project {
    home: TempDir,
    dir: PathBuf,
}

impl Project {
    fn new() -> Self {
        let home = tempdir().unwrap();
        let dir = home.path().join("app folder");
        fs::create_dir(&dir).unwrap();
        Self { home, dir }
    }

    fn npm(&self, version: &str) {
        let deps = json!({"lodash":"^4.17.15"});
        self.write(
            "package.json",
            json!({"dependencies":deps,"scripts":{"test":"exit 1"}}).to_string(),
        );
        self.write(
            "package-lock.json",
            json!({
                "lockfileVersion":3,
                "packages":{"":{"dependencies":deps},"node_modules/lodash":{
                    "version":version,"integrity":"sha512-example",
                    "resolved":format!("https://registry.npmjs.org/lodash/-/lodash-{version}.tgz")
                }}
            })
            .to_string(),
        );
    }

    fn cargo(&self) {
        self.write(
            "Cargo.toml",
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n[dependencies]\ntime=\"0.1\"\n",
        );
        self.write(
            "Cargo.lock",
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
        );
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        fs::write(self.dir.join(name), contents).unwrap();
    }

    fn profile(&self) -> PathBuf {
        self.home.path().join(".config/osv-concierge/scan.json")
    }

    fn setup(&self) {
        for (flag, id, ecosystem, name, version) in [
            ("--npm", "GHSA-35jh-r3h4-6jhm", "npm", "lodash", "4.17.15"),
            (
                "--cargo",
                "RUSTSEC-2020-0071",
                "crates.io",
                "time",
                "0.1.44",
            ),
        ] {
            let path = self.home.path().join(format!("{ecosystem}.zip"));
            let mut zip = ZipWriter::new(fs::File::create(&path).unwrap());
            zip.start_file(format!("{id}.json"), SimpleFileOptions::default())
                .unwrap();
            let advisory = json!({
                "id": id,
                "affected": [{"package":{"ecosystem":ecosystem,"name":name},"versions":[version]}]
            });
            serde_json::to_writer(&mut zip, &advisory).unwrap();
            zip.finish().unwrap();
            self.run(&["setup", flag, path.to_str().unwrap()], 0);
        }
    }

    // A manual ZIP has no HTTP timestamp. Simulate managed feed times only in this HOME.
    fn age(&self, seconds: u64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut v: Value = serde_json::from_slice(&fs::read(self.profile()).unwrap()).unwrap();
        for key in ["npm", "cargo"] {
            v[key]["modified_at"] = json!(now - seconds);
            v[key]["fetched_at"] = json!(now);
        }
        fs::write(self.profile(), serde_json::to_vec_pretty(&v).unwrap()).unwrap();
    }

    fn run(&self, args: &[&str], code: i32) -> Output {
        fn snapshot(dir: &Path) -> BTreeMap<OsString, Vec<u8>> {
            fs::read_dir(dir)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    (entry.file_name(), fs::read(entry.path()).unwrap())
                })
                .collect()
        }
        let files = snapshot(&self.dir);
        let settings = fs::read(self.profile()).ok();
        let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .env_clear()
            .env("HOME", self.home.path())
            .env("PATH", scanner_path())
            .current_dir(&self.dir)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?} {out:?}");
        assert_eq!(files, snapshot(&self.dir));
        if args[0] == "review" {
            assert_eq!(settings, fs::read(self.profile()).ok());
        }
        out
    }

    fn json(&self, extra: &[&str], code: i32) -> Value {
        let mut args = vec!["review", "--json"];
        args.extend(extra);
        let out = self.run(&args, code);
        assert!(out.stderr.is_empty(), "{out:?}");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["schema"], 1);
        assert_eq!(v["decision"], if code == 0 { "clear" } else { "hold" });
        assert!(v["selected"].is_null() && v["evaluation"].is_null());
        assert_eq!(v["attempts"], json!([]));
        v
    }
}

#[test]
fn no_feed_unknown_or_expired_feed_never_clears_the_project() {
    let app = Project::new();
    app.npm("4.17.21");
    let missing = app.run(&["review"], 2);
    assert!(String::from_utf8_lossy(&missing.stderr).contains("setup"));
    app.setup();
    assert_eq!(app.json(&[], 4)["freshness"]["status"], "unknown");
    app.age(DAY);
    let expired = app.json(&[], 4);
    assert_eq!(expired["freshness"]["status"], "stale");
    assert_eq!(expired["findings"], json!([]));
    assert!(expired["reason"].as_str().unwrap().contains("setup"));
    app.age(0);
    let clean = app.json(&[], 0);
    assert_eq!(clean["freshness"]["status"], "current");
    assert_eq!(clean["findings"], json!([]));
    assert_eq!(clean["packages"], 1);
    assert_eq!(
        clean["lock_sha256"],
        digest(&fs::read(app.dir.join("package-lock.json")).unwrap())
    );
    let text = app.run(&["review"], 0);
    assert!(String::from_utf8_lossy(&text.stdout).contains("検出なし"));
    fs::write(app.home.path().join("npm.zip"), b"tampered").unwrap();
    let bad = app.run(&["review", "--json"], 2);
    assert!(bad.stdout.is_empty() && String::from_utf8_lossy(&bad.stderr).contains("SHA-256"));
}

#[test]
fn missing_caches_keep_all_findings_visible_without_starting_tests() {
    for (kind, package, id, cache, hint, other_hint) in [
        (
            "next",
            "lodash",
            "GHSA-35jh-r3h4-6jhm",
            "npm キャッシュ",
            "--npm-cache",
            "CARGO_HOME/registry",
        ),
        (
            "rust",
            "time",
            "RUSTSEC-2020-0071",
            "crates.io",
            "CARGO_HOME/registry",
            "--npm-cache",
        ),
    ] {
        let app = Project::new();
        if kind == "next" {
            app.npm("4.17.15");
        } else {
            app.cargo();
        }
        app.setup();
        app.age(0);
        let v = app.json(&[], 4);
        assert_eq!(v["kind"], kind);
        assert_eq!(v["findings"][0]["id"], id);
        assert_eq!(v["skipped"][0]["package"], package);
        assert!(
            v["skipped"][0]["reason"].as_str().unwrap().contains(cache),
            "{v}"
        );
        assert_eq!(v["findings"].as_array().unwrap().len(), 1);
        let filtered = app.json(&["--package", "other"], 4);
        assert_eq!(filtered["findings"], v["findings"]);
        assert_eq!(filtered["skipped"], json!([]));
        let text = app.run(&["review"], 4);
        let text = String::from_utf8_lossy(&text.stdout);
        assert!(text.contains("保留") && text.contains(package));
        assert!(text.contains(hint) && text.contains("help review"));
        assert!(!text.contains(other_hint) && !text.contains("review --package"));
        assert!(!app.home.path().join(".cargo").exists());
        assert!(!app.home.path().join(".npm").exists());
    }
}

#[test]
fn require_an_explicit_kind_for_two_lockfiles() {
    let app = Project::new();
    app.npm("4.17.21");
    app.cargo();
    app.setup();
    app.age(0);
    let ambiguous = app.run(&["review"], 2);
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("--kind"));
    assert_eq!(app.json(&["--kind", "next"], 0)["kind"], "next");
    assert_eq!(app.json(&["--kind", "rust"], 4)["kind"], "rust");
    app.run(&["review", "--kind", "rust", "--test", "build"], 2);
}

#[test]
fn default_review_rejects_unscanned_lockfiles_and_missing_locks() {
    let app = Project::new();
    app.cargo();
    let lock = fs::read_to_string(app.dir.join("Cargo.lock")).unwrap();
    app.write("Cargo.lock", lock.replace("0.1.44", "0.1.45"));
    app.setup();
    app.age(0);
    assert_eq!(app.json(&[], 0)["kind"], "rust");
    app.write("yarn.lock", "# yarn lockfile v1\n");
    app.write("package.json", "{}");
    let out = app.run(&["review", "--json"], 2);
    let message = String::from_utf8_lossy(&out.stderr);
    assert!(out.stdout.is_empty());
    for expected in ["yarn.lock", "package-lock.json", "--kind rust"] {
        assert!(message.contains(expected), "{message}");
    }
    let scoped = app.json(&["--kind", "rust"], 0);
    assert_eq!(scoped["kind"], "rust");
    assert_eq!(scoped["lock_file"], "Cargo.lock");
}

#[test]
fn explicit_review_ignores_other_locks_and_rejects_selected_errors() {
    let app = Project::new();
    app.cargo();
    app.npm("4.17.21");
    app.setup();
    app.age(0);
    app.write("package-lock.json", "malformed");
    let output = app.run(&["review", "--kind", "rust", "--package", "other"], 4);
    assert!(String::from_utf8_lossy(&output.stdout).contains("検査範囲  Cargo.lock"));
    let error = app.run(&["review", "--kind", "next"], 2);
    assert!(String::from_utf8_lossy(&error.stderr).contains("package-lock.json"));
    app.write("npm-shrinkwrap.json", "{}");
    let conflict = app.run(&["review", "--kind", "next"], 2);
    let message = String::from_utf8_lossy(&conflict.stderr);
    assert!(message.contains("package-lock.json") && message.contains("npm-shrinkwrap.json"));

    let app = Project::new();
    app.npm("4.17.21");
    app.setup();
    app.age(0);
    app.write("Cargo.lock", "malformed");
    let scoped = app.json(&["--kind", "next"], 0);
    assert_eq!(scoped["kind"], "next");
    assert_eq!(scoped["lock_file"], "package-lock.json");
    let error = app.run(&["review", "--kind", "rust"], 2);
    assert!(String::from_utf8_lossy(&error.stderr).contains("Cargo.lock"));
}

#[test]
fn help_and_argument_errors_are_side_effect_free() {
    let app = Project::new();
    let help = app.run(&["review", "--help"], 0);
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(help.contains("review [DIR]") && help.contains("--package") && help.contains("--json"));
    let image = format!("sha256:{}", "a".repeat(64));
    for (flag, value) in [
        ("--kind", "next"),
        ("--package", "lodash"),
        ("--test", "test"),
        ("--test-image", image.as_str()),
        ("--socket", "/docker.sock"),
        ("--start", "desktop"),
        ("--npm-cache", "/cache"),
    ] {
        let invalid = app.run(&["review", flag, value, flag, value], 2);
        assert!(String::from_utf8_lossy(&invalid.stderr).contains("help review"));
    }
    app.run(&["review", "--json", "--json"], 2);
    app.run(&["review", "--test-image", "node:latest"], 2);
    app.run(
        &["review", "--socket", "/docker.sock", "--start", "desktop"],
        2,
    );
    assert!(!app.profile().exists());
}

#[test]
fn no_project_code_or_secrets_are_needed_for_a_hold() {
    let app = Project::new();
    app.npm("4.17.15");
    app.setup();
    app.age(0);
    app.write(".env", "do-not-export-this-marker");
    let held = app.json(&[], 4);
    assert!(held["reason"].as_str().unwrap().contains(".env"));
    assert!(!held.to_string().contains("do-not-export-this-marker"));
    assert!(held["evaluation"].is_null());
    assert_eq!(held["findings"].as_array().unwrap().len(), 1);
    let text = app.run(&["review"], 4);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains(".env") && text.contains("help review"));
    assert!(!text.contains("キャッシュが不足") && !text.contains("review --package"));
}

fn scanner_path() -> std::path::PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .find(|dir| dir.is_absolute() && dir.join("osv-scanner").is_file())
        .expect("install official OSV-Scanner v2 to run scanner integration tests")
}
