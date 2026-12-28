//! Set GUARD_TEST_TOOLS to the absolute directory of verified release binaries.
//! cargo test --release --locked --offline --test guard_setup_live -- --ignored
#![cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")
))]

use concierge_local::guard::supply::issue;
use serde_json::Value;
use std::{
    env, fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};

const CLI: &str = env!("CARGO_BIN_EXE_osv-concierge");
const CLEAN: &str = "FROM scratch\nUSER 1001\nHEALTHCHECK NONE\n";
// A base64-encoded sentence, never a signing key.
const DUMMY: &str = "VGhpcyBpcyBhIGhhcm1sZXNzIHRlc3QgZml4dHVyZSBvbmx5";

struct Device {
    home: PathBuf,
    outside_git: PathBuf,
}

impl Device {
    fn command(&self, exe: &str, dir: &Path) -> Command {
        let mut cmd = Command::new(exe);
        cmd.current_dir(dir)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        cmd
    }

    fn setup(&self, from: Option<&Path>, trust: Option<&str>, accept: bool, code: i32) -> Value {
        let mut cmd = self.command(CLI, &self.outside_git);
        cmd.args(["setup", "--guard", "--json"]);
        if let Some(dir) = from {
            cmd.arg("--from").arg(dir);
        }
        if let Some(id) = trust {
            cmd.arg("--trust").arg(id);
        }
        if accept {
            cmd.arg("--accept");
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{cmd:?}: {out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn ready(&self, generation: u64, id: &str) {
        let state = self.setup(None, None, false, 0);
        assert_eq!(state["status"], "ready");
        assert_eq!(state["generation"], generation);
        assert_eq!(state["id"], id);
    }

    fn project(&self, name: &str) -> PathBuf {
        let repo = self.outside_git.join(name);
        fs::create_dir(&repo).unwrap();
        self.git(&repo, &["init", "-q", "-b", "main", "--template="]);
        repo
    }

    fn git(&self, repo: &Path, args: &[&str]) {
        let out = self
            .command("/usr/bin/git", repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }

    fn stage(&self, repo: &Path, file: &str, data: &str) {
        fs::write(repo.join(file), data).unwrap();
        self.git(repo, &["add", "--", file]);
    }

    fn guard(&self, repo: &Path, code: i32, action: &str, coverage: &str) -> Value {
        let out = self
            .command(CLI, repo)
            .args(["guard", "--staged", "--json"])
            .output()
            .unwrap();
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(DUMMY));
        }
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(code), "{report}");
        assert_eq!(report["exit_code"], code);
        assert_eq!(report["action"], action);
        assert_eq!(report["coverage"], coverage);
        assert_eq!(report["execution"], "ok");
        report
    }
}

fn item<'a>(report: &'a Value, check: &str) -> &'a Value {
    report["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["check"] == check)
        .unwrap()
}

// Only the disposable copy changes. Keep the signed record, length and file mode.
fn damaged_copy(update: &Path, damaged: &Path) {
    fs::DirBuilder::new().mode(0o700).create(damaged).unwrap();
    for name in ["record.json", "chain.json"] {
        fs::copy(update.join(name), damaged.join(name)).unwrap();
    }
    let source = update.join("gitleaks");
    let mut bytes = fs::read(&source).unwrap();
    bytes[0] ^= 1;
    let mut copy = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(damaged.join("gitleaks"))
        .unwrap();
    copy.write_all(&bytes).unwrap();
    copy.set_permissions(fs::metadata(source).unwrap().permissions())
        .unwrap();
}

#[test]
#[ignore = "requires verified Gitleaks and Trivy in GUARD_TEST_TOOLS"]
fn one_acceptance_serves_two_projects_and_survives_failed_updates() {
    let tools = PathBuf::from(env::var_os("GUARD_TEST_TOOLS").expect("set GUARD_TEST_TOOLS"));
    assert!(tools.is_absolute());
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let device = Device {
        home: base.join("home"),
        outside_git: base.join("device"),
    };
    for dir in [&device.home, &device.outside_git] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let keys = base.join("supplier");
    concierge_local::keygen(&keys).unwrap();
    let key = keys.join("signing.key");
    let first = base.join("first bundle");
    let id = issue(&key, None, &first, &tools, "all").unwrap();

    // No project, home configuration, PATH scanner or user key is required.
    let initial = device.setup(None, None, false, 4);
    assert_eq!(initial["reason"], "approval_required");
    let wrong = format!("sha256:{}", "0".repeat(64));
    let refused = device.setup(Some(&first), Some(&wrong), true, 2);
    assert_eq!(refused["reason"], "guard_trust_mismatch");
    let plan = device.setup(Some(&first), Some(&id), false, 0);
    assert_eq!(plan["status"], "proposal");
    assert_eq!(plan["id"], id);
    assert_eq!(plan["required_bytes"], plan["input_bytes"]);
    assert!(plan["required_bytes"].as_u64().unwrap() > 0);
    assert!(fs::read_dir(&device.home).unwrap().next().is_none());
    device.setup(Some(&first), Some(&id), true, 0);
    device.ready(1, &id);
    let repeated = device.setup(None, None, true, 0);
    assert_eq!(repeated["unchanged"], true);
    device.ready(1, &id);

    let repo = device.project("container");
    device.stage(&repo, "Dockerfile", CLEAN);
    let clean = device.guard(&repo, 0, "pass", "complete");
    assert_eq!(item(&clean, "secret")["policy"], "gitleaks-8.30.1");
    assert_eq!(
        item(&clean, "dockerfile")["policy"],
        "trivy-0.77.0-embedded"
    );

    let second = base.join("second");
    let next = issue(&key, Some(&first), &second, &tools, "gitleaks").unwrap();
    assert_ne!(id, next);
    assert!(!second.join("trivy").exists());
    let damaged = base.join("damaged");
    damaged_copy(&second, &damaged);
    let failed = device.setup(Some(&damaged), None, true, 2);
    assert_eq!(failed["reason"], "tool_integrity");
    device.ready(1, &id);
    assert_eq!(device.guard(&repo, 0, "pass", "complete"), clean);

    // A proposal cannot activate an update. Retain the accepted Trivy binary
    // when updating only Gitleaks, even after the initial media is removed.
    let archive = base.join("archive");
    fs::rename(&first, &archive).unwrap();
    let update = device.setup(Some(&second), None, false, 0);
    assert_eq!(update["supplied"], serde_json::json!(["gitleaks"]));
    assert_eq!(update["previous_generation"], 1);
    assert_eq!(update["generation"], 2);
    device.ready(1, &id);
    device.setup(Some(&second), None, true, 0);
    device.ready(2, &next);
    let rejected = device.setup(Some(&archive), None, true, 2);
    assert_eq!(rejected["reason"], "approval_rollback");
    device.ready(2, &next);
    device.stage(
        &repo,
        "Dockerfile",
        "FROM scratch\nUSER root\nHEALTHCHECK NONE\n",
    );
    let review = device.guard(&repo, 3, "review", "complete");
    assert_eq!(
        item(&review, "dockerfile")["findings"][0]["rule"],
        "DS-0002"
    );

    let third = base.join("revocation");
    issue(&key, Some(&second), &third, &tools, "revoke-trivy").unwrap();
    device.setup(Some(&third), None, true, 0);
    let held = device.guard(&repo, 4, "hold", "partial");
    assert_eq!(item(&held, "dockerfile")["gap"], "tool_revoked");
    assert!(item(&held, "secret")["gap"].is_null());

    // A second repository only needs Gitleaks. No repeated acceptance.
    let app = device.project("application");
    device.stage(&app, "app.env", "MODE=dev\n");
    device.guard(&app, 0, "pass", "complete");
    let kind = "PRIVATE KEY";
    let fake = format!("-----BEGIN {kind}-----\n{DUMMY}\n-----END {kind}-----\n");
    device.stage(&app, "app.env", &fake);
    let blocked = device.guard(&app, 3, "block", "complete");
    assert_eq!(
        item(&blocked, "secret")["findings"][0]["rule"],
        "private-key"
    );
}
