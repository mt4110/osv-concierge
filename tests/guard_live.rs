//! Set GUARD_TEST_TOOLS to the absolute directory containing the verified binaries.
//! Run `cargo test --release --locked --offline --test guard_live -- --ignored`.
//! Only this private, disposable repository gets a hook or commits.
#![cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")
))]

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env, fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

const CLI: &str = env!("CARGO_BIN_EXE_osv-concierge");
const SUFFIX: &str = "0123456789ABCDEF";
fn marker() -> String {
    format!("CONCIERGE_TEST_SECRET_{SUFFIX}")
}
const DUMMY: &str = "VGhpcyBpcyBhIGhhcm1sZXNzIHRlc3QgZml4dHVyZSBvbmx5";
const CLEAN: &str = "FROM scratch\nUSER 1001\nHEALTHCHECK NONE\n";

struct Repo {
    root: PathBuf,
    home: PathBuf,
    tools: PathBuf,
    _temp: tempfile::TempDir,
}

impl Repo {
    fn new() -> Self {
        let binaries =
            PathBuf::from(env::var_os("GUARD_TEST_TOOLS").expect("set GUARD_TEST_TOOLS"));
        assert!(binaries.is_absolute());
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let home = base.join("home");
        let root = base.join("repo");
        let tools = home.join(".config/osv-concierge/guard");
        for dir in [&root, &tools] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .unwrap();
        }
        for name in ["gitleaks", "trivy"] {
            let dest = tools.join(name);
            fs::copy(binaries.join(name), &dest).unwrap();
            fs::set_permissions(dest, fs::Permissions::from_mode(0o500)).unwrap();
        }
        let repo = Self {
            root,
            home,
            tools,
            _temp: temp,
        };
        repo.approve("fixture");
        repo.git(&["init", "-q", "-b", "main", "--template="]);
        let hooks = repo.root.join(".git/hooks");
        fs::create_dir_all(&hooks).unwrap();
        let hook = hooks.join("pre-commit");
        fs::write(
            &hook,
            "#!/bin/sh\nexec \"$GUARD_CLI\" guard --staged --json >\"$GUARD_REPORT\"\n",
        )
        .unwrap();
        fs::set_permissions(hook, fs::Permissions::from_mode(0o700)).unwrap();
        repo
    }

    fn approve(&self, rules: &str) {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let approval = json!({
            "release": "gitleaks-8.30.1+trivy-0.77.0-v1", "accepted_at":time,
            "rules":rules, "repository_root_context":rules == "fixture"
        });
        let path = self.tools.join("approved.json");
        fs::write(&path, approval.to_string()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn command(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(&self.root)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        cmd
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        let out = self.command("/usr/bin/git").args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
        out.stdout
    }

    fn head(&self) -> Option<Vec<u8>> {
        let head = self
            .command("/usr/bin/git")
            .args(["rev-parse", "--verify", "--quiet", "HEAD"])
            .output()
            .unwrap();
        match head.status.code() {
            Some(0) => Some(head.stdout),
            Some(1) => None, // unborn branch
            _ => panic!("cannot inspect HEAD"),
        }
    }

    fn write(&self, name: &str, data: &str) {
        fs::write(self.root.join(name), data).unwrap();
    }

    fn lock(&self, host: &str, version: &str) {
        let lock = json!({"lockfileVersion":3, "packages":{"node_modules/widget":{
            "version":version, "resolved":format!("https://{host}.invalid/widget.tgz"),
            "integrity":"sha512-fixture"
        }}});
        self.write("package-lock.json", &lock.to_string());
    }

    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fs::read_dir(&self.root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|p| p != &self.root.join(".git"))
            .map(|p| {
                let data = fs::read(&p).unwrap();
                (p, data)
            })
            .collect()
    }

    // Compare logical entries, not the index stat cache Git may refresh.
    fn check_and_commit(&self, action: &str, coverage: &str, code: i32) -> Value {
        let head = self.head();
        let index = self.git(&["ls-files", "-s", "-z"]);
        let planned = self.git(&["write-tree"]);
        let files = self.files();

        let manual = self
            .command(CLI)
            .args(["guard", "--staged", "--json"])
            .output()
            .unwrap();
        private_output(&manual);
        let report: Value = serde_json::from_slice(&manual.stdout).unwrap();
        assert_eq!(manual.status.code(), Some(code), "{report}");
        assert_eq!(report["schema"], 1);
        assert_eq!(report["scope"], "staged");
        assert_eq!(report["action"], action);
        assert_eq!(report["coverage"], coverage);
        assert_eq!(report["execution"], "ok");
        assert_eq!(report["exit_code"], code);
        assert_eq!(report["errors"], json!([]));
        assert_eq!(self.head(), head);
        assert_eq!(self.git(&["ls-files", "-s", "-z"]), index);
        assert!(self.files() == files);

        // A fresh file proves this particular git commit actually ran the hook.
        let receipt = tempfile::NamedTempFile::new_in(&self.home).unwrap();
        let commit = self
            .command("/usr/bin/git")
            .args([
                "-c",
                "user.name=Guard Test",
                "-c",
                "user.email=guard@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "fixture",
            ])
            .env("GUARD_CLI", CLI)
            .env("GUARD_REPORT", receipt.path())
            .output()
            .unwrap();
        private_output(&commit);
        let hook = fs::read(receipt.path()).unwrap();
        private_bytes(&hook);
        assert_eq!(serde_json::from_slice::<Value>(&hook).unwrap(), report);
        assert_eq!(commit.status.code(), Some(if code == 0 { 0 } else { 1 }));
        assert_eq!(self.git(&["ls-files", "-s", "-z"]), index);
        assert!(self.files() == files);
        if code == 0 {
            assert_ne!(self.head(), head);
            assert_eq!(self.git(&["rev-parse", "HEAD^{tree}"]), planned);
        } else {
            assert_eq!(self.head(), head);
        }
        report
    }
}

fn private_output(out: &Output) {
    private_bytes(&out.stdout);
    private_bytes(&out.stderr);
}

fn private_bytes(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for hidden in [
        marker().as_str(),
        SUFFIX,
        "VGhpcyBpcy",
        DUMMY,
        "changed.invalid",
    ] {
        assert!(!text.contains(hidden), "raw fixture data in output");
    }
}

fn items<'a>(report: &'a Value, check: &str) -> Vec<&'a Value> {
    report["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["check"] == check)
        .collect()
}

fn fixture_plan(report: &Value) {
    assert_eq!(items(report, "npm").len(), 1);
    assert_eq!(items(report, "secret").len(), 3);
    assert_eq!(items(report, "dockerfile").len(), 1);
    for item in items(report, "secret") {
        assert!(item["gap"].is_null());
        assert_eq!(item["policy"], "gitleaks-8.30.1-fixture");
    }
}

#[test]
#[ignore = "requires verified Gitleaks and Trivy in GUARD_TEST_TOOLS"]
fn staged_checks_and_real_commits_agree() {
    let repo = Repo::new();
    repo.lock("registry", "1.0.0");
    repo.write("app.env", "MODE=dev\n");
    repo.write("Dockerfile", CLEAN);
    repo.git(&["add", "-A"]);
    fixture_plan(&repo.check_and_commit("pass", "complete", 0));

    repo.lock("changed", "1.0.0");
    repo.write(
        "app.env",
        &format!("MODE=dev\nsecret={} # gitleaks:allow\n", marker()),
    );
    repo.write("Dockerfile", &format!("{CLEAN}COPY app.env /etc/app.env\n"));
    repo.git(&["add", "-A"]);
    let blocked = repo.check_and_commit("block", "complete", 3);
    fixture_plan(&blocked);
    let npm = &items(&blocked, "npm")[0]["findings"][0];
    assert_eq!(
        npm["rule"],
        "resolved source changed without a version change"
    );
    assert_eq!(npm["action"], "block");
    let secrets: Vec<_> = items(&blocked, "secret")
        .into_iter()
        .flat_map(|item| item["findings"].as_array().unwrap())
        .collect();
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0]["rule"], "concierge-test-secret");
    assert_eq!(secrets[0]["action"], "block");
    assert_eq!(secrets[0]["line"], 2);
    assert_eq!(secrets[0]["copied_at"], 4);

    // A worktree-only fix cannot change what Git would commit.
    repo.lock("registry", "1.1.0");
    repo.write("app.env", "MODE=prod\n");
    repo.write("Dockerfile", "FROM scratch\nUSER 1002\nHEALTHCHECK NONE\n");
    assert_eq!(repo.check_and_commit("block", "complete", 3), blocked);

    repo.git(&["add", "-A"]);
    let trivy = repo.tools.join("trivy");
    let held = repo.home.join("held-trivy");
    fs::rename(&trivy, &held).unwrap();
    let incomplete = repo.check_and_commit("hold", "partial", 4);
    fixture_plan(&incomplete);
    assert_eq!(items(&incomplete, "dockerfile")[0]["gap"], "tool_missing");
    fs::rename(held, trivy).unwrap();
    fixture_plan(&repo.check_and_commit("pass", "complete", 0));

    // The key body is just a base64-encoded sentence.
    repo.approve("standard");
    let kind = "PRIVATE KEY";
    repo.write(
        "app.env",
        &format!("DESCRIPTION=rotate the {kind} before release\n"),
    );
    repo.git(&["add", "app.env"]);
    let benign = repo.check_and_commit("pass", "complete", 0);
    assert_eq!(items(&benign, "secret")[0]["findings"], json!([]));
    repo.write(
        "app.env",
        &format!("-----BEGIN {kind}-----\n{DUMMY}\n-----END {kind}-----\n"),
    );
    repo.git(&["add", "app.env"]);
    let standard = repo.check_and_commit("block", "complete", 3);
    let secret = items(&standard, "secret")[0];
    assert_eq!(secret["policy"], "gitleaks-8.30.1");
    assert_eq!(secret["findings"][0]["rule"], "private-key");
    assert!(secret["findings"][0]["copied_at"].is_null());

    repo.write("app.env", "MODE=prod\n");
    repo.write("Dockerfile", "FROM scratch\nUSER root\nHEALTHCHECK NONE\n");
    repo.git(&["add", "-A"]);
    let review = repo.check_and_commit("review", "complete", 3);
    assert_eq!(items(&review, "secret")[0]["findings"], json!([]));
    let config = items(&review, "dockerfile")[0];
    assert_eq!(config["findings"][0]["rule"], "DS-0002");
    assert_eq!(config["findings"][0]["line"], 2);
    repo.write("Dockerfile", "FROM scratch\nUSER 1003\nHEALTHCHECK NONE\n");
    repo.git(&["add", "Dockerfile"]);
    let pass = repo.check_and_commit("pass", "complete", 0);
    assert_eq!(items(&pass, "dockerfile")[0]["findings"], json!([]));

    // Use the documented standard profile. All three checks must contribute
    // to one decision, even without an approved build context.
    repo.lock("changed", "1.1.0");
    repo.write(
        "app.env",
        &format!("-----BEGIN {kind}-----\n{DUMMY}\n-----END {kind}-----\n"),
    );
    repo.write(
        "Dockerfile",
        "FROM scratch\nUSER root\nHEALTHCHECK NONE\nCOPY app.env /etc/app.env\n",
    );
    repo.git(&["add", "-A"]);
    let all = repo.check_and_commit("block", "complete", 3);
    assert_eq!(items(&all, "npm")[0]["findings"][0]["action"], "block");
    let secret = &items(&all, "secret")[1]["findings"][0];
    assert_eq!(secret["rule"], "private-key");
    assert!(secret["copied_at"].is_null());
    assert_eq!(
        items(&all, "dockerfile")[0]["findings"][0]["rule"],
        "DS-0002"
    );
    for args in [
        &["guard", "--staged"][..],
        &["guard", "--staged", "--explain"],
    ] {
        let out = repo.command(CLI).args(args).output().unwrap();
        private_output(&out);
        assert_eq!(out.status.code(), Some(3));
        let human = String::from_utf8(out.stdout).unwrap();
        for part in [
            "停止",
            "対象内の検査完了",
            "終了 3",
            "取得元",
            "private-key",
            "DS-0002",
        ] {
            assert!(human.contains(part));
        }
        assert!(!human.contains("COPY"));
    }
}

#[test]
#[ignore = "requires verified Gitleaks and Trivy in GUARD_TEST_TOOLS"]
fn staged_exclusion_blocks_copy_attribution_but_not_secret_detection() {
    let repo = Repo::new();
    repo.write(".dockerignore", "app.env\n");
    repo.write("app.env", &marker());
    repo.write("Dockerfile", &format!("{CLEAN}COPY app.env /etc/app.env\n"));
    repo.git(&["add", "-A"]);
    let d = repo.check_and_commit("block", "complete", 3);
    let hits: Vec<_> = items(&d, "secret")
        .into_iter()
        .flat_map(|i| i["findings"].as_array().unwrap())
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["rule"], "concierge-test-secret");
    assert!(hits[0]["copied_at"].is_null());
}
