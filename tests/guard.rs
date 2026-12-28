//! No scanner installation, network or inherited Git state in these tests.
#![cfg(unix)]
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
};
use tempfile::{TempDir, tempdir};

const SUPPORTED: bool = cfg!(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(
        target_os = "linux",
        target_arch = "x86_64",
        target_env = "gnu"
    )
));
const UNPREPARED: &str = if SUPPORTED {
    "approval_required"
} else {
    "platform_unverified"
};

struct Repo {
    root: TempDir,
    home: TempDir,
}

impl Repo {
    fn new() -> Self {
        let repo = Self {
            root: tempdir().unwrap(),
            home: tempdir().unwrap(),
        };
        repo.git(&["init", "-q"]);
        repo
    }
    fn invoke(&self, exe: &str, args: &[&str]) -> Output {
        Command::new(exe)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", self.home.path())
            .current_dir(self.root.path())
            .output()
            .unwrap()
    }
    fn git(&self, args: &[&str]) {
        assert!(self.invoke("/usr/bin/git", args).status.success());
    }
    fn put(&self, file: &str, value: &str) {
        let path = self.root.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, value).unwrap();
        self.git(&["add", "-f", "--", file]);
    }
    fn save(&self) {
        self.git(&[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "baseline",
        ]);
    }
    fn check(&self, code: i32) -> Value {
        let out = self.invoke(
            env!("CARGO_BIN_EXE_osv-concierge"),
            &["guard", "--staged", "--json"],
        );
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stderr.is_empty());
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["exit_code"], code);
        assert_eq!(result["schema"], 1);
        result
    }
    fn config(&self, approval: &str) -> std::path::PathBuf {
        let p = self.home.path().join(".config/osv-concierge/guard");
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(p.join("approved.json"), approval).unwrap();
        p
    }
}

fn has(result: &Value, key: &str, value: &str) -> bool {
    result["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i[key] == value)
}

#[test]
fn rejects_scope_changes_and_does_not_infer_success_from_an_empty_plan() {
    let repo = Repo::new();
    for args in [
        &["guard", "--unknown"][..],
        &["guard", "--staged", "--staged"],
        &["guard", "--staged", "--release"],
        &["guard", "--json", "--json"],
        &["guard", "--explain", "--explain"],
    ] {
        assert_eq!(
            repo.invoke(env!("CARGO_BIN_EXE_osv-concierge"), args)
                .status
                .code(),
            Some(2)
        );
    }
    for args in [&["guard"][..], &["guard", "--json"]] {
        let out = repo.invoke(env!("CARGO_BIN_EXE_osv-concierge"), args);
        assert_eq!(out.status.code(), Some(4));
        if args.len() == 2 {
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["scope"], "worktree");
            assert_eq!(report["coverage"], "none");
        }
    }
    let result = repo.check(4);
    assert_eq!(result["coverage"], "none");
    assert_eq!(result["action"], "hold");
    repo.put("service/Dockerfile", "FROM scratch\n");
    let result = repo.check(4);
    assert!(has(&result, "check", "secret") && has(&result, "check", "dockerfile"));
    assert!(has(&result, "gap", UNPREPARED));
    assert_eq!(fs::read_dir(repo.home.path()).unwrap().count(), 0);
}

#[test]
fn same_version_swap_still_blocks_when_other_checks_are_unavailable() {
    let repo = Repo::new();
    let base = r#"{"lockfileVersion":3,"packages":{"node_modules/sample":{"version":"1.0.0","resolved":"https://one.invalid/archive"}}}"#;
    repo.put("package-lock.json", base);
    repo.save();
    repo.put("package-lock.json", &base.replace("one", "two"));
    fs::write(repo.root.path().join("package-lock.json"), base).unwrap();
    repo.put("Dockerfile", "FROM scratch\n");
    let report = repo.check(3);
    assert_eq!(report["action"], "block");
    assert_eq!(report["coverage"], "partial");
    assert!(has(&report, "gap", UNPREPARED));
    repo.config("{}");
    let report = repo.check(if SUPPORTED { 2 } else { 3 });
    assert_eq!(report["action"], "block");
    assert_eq!(report["execution"], if SUPPORTED { "error" } else { "ok" });
    assert!(!report.to_string().contains("two.invalid"));
}

#[test]
fn private_paths_block_without_opening_contents_and_can_be_untracked() {
    for name in ["private_docs/hidden.txt", ".private_docs/note.md"] {
        let repo = Repo::new();
        repo.put(name, "do-not-copy-this-value");
        let r = repo.check(3);
        assert_eq!(r["items"].as_array().unwrap().len(), 1);
        assert!(!r.to_string().contains("do-not-copy"));
        assert!(r.to_string().contains("private_path"));
        repo.save();
        repo.git(&["update-index", "--force-remove", "--", name]);
        assert_eq!(repo.check(0)["action"], "pass");
        assert!(repo.root.path().join(name).exists());
        repo.put("z.env", "MODE=dev");
        let mixed = repo.check(4);
        assert_eq!(mixed["items"][1]["file"], 2);
        assert_eq!(mixed["items"][1]["check"], "secret");
    }
}

#[test]
fn misleading_inputs_stay_incomplete_without_disclosing_names_or_text() {
    let repo = Repo::new();
    let external = repo.home.path().join("outside");
    fs::write(&external, "PRIVATE_FIXTURE").unwrap();
    symlink(&external, repo.root.path().join("link")).unwrap();
    repo.git(&["add", "link"]);
    repo.put("PRIVATE_NAME\u{1b}[31m", "PRIVATE_FIXTURE");
    let report = repo.check(4);
    assert!(has(&report, "gap", "unsupported_input"));
    let human = repo.invoke(
        env!("CARGO_BIN_EXE_osv-concierge"),
        &["guard", "--explain", "--staged"],
    );
    for bytes in [human.stdout, report.to_string().into_bytes()] {
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains("PRIVATE") && !text.contains('\u{1b}'));
    }
}

#[test]
fn missing_stale_and_changed_tools_are_different() {
    let repo = Repo::new();
    repo.put("app.conf", "mode=safe\n");
    let approval = |at| {
        serde_json::json!({
            "release":"gitleaks-8.30.1+trivy-0.77.0-v1","accepted_at":at,
            "rules":"standard","repository_root_context":false
        })
        .to_string()
    };
    repo.config(&approval(1u64));
    if !SUPPORTED {
        assert!(has(&repo.check(4), "gap", "platform_unverified"));
        return;
    }
    assert!(has(&repo.check(4), "gap", "approval_expired"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let p = repo.config(&approval(now));
    assert!(has(&repo.check(4), "gap", "tool_missing"));
    let exe = p.join("gitleaks");
    fs::write(&exe, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(has(&repo.check(2), "gap", "tool_integrity"));
    fs::set_permissions(Path::new(&p), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(has(&repo.check(2), "gap", "invalid_guard_approval"));
}
