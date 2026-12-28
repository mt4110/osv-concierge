//! Hermetic command contracts. The opt-in case uses the real admitted kit.
#![cfg(unix)]
use serde_json::Value;
use std::{env, fs, os::unix::fs::symlink, path::Path, process::Command};
use tempfile::TempDir;

const CLI: &str = env!("CARGO_BIN_EXE_osv-concierge");
const MARKER: &str = "PRIVATE_MARKER_MUST_NOT_ESCAPE";
struct Project {
    home: TempDir,
    root: TempDir,
}
impl Project {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().unwrap(),
            root: tempfile::tempdir().unwrap(),
        }
    }
    fn write(&self, path: &str, content: &str) {
        let file = self.root.path().join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, content).unwrap();
    }
    fn cmd(&self, exe: &str) -> Command {
        let mut c = Command::new(exe);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(self.root.path());
        c
    }
    fn run(&self, args: &[&str], code: i32) -> Vec<u8> {
        let out = self.cmd(CLI).args(args).output().unwrap();
        for stream in [&out.stdout, &out.stderr] {
            let text = String::from_utf8_lossy(stream);
            assert!(
                !text.contains(MARKER)
                    && !text.contains("VGhpcyBpcy")
                    && !text.contains(self.root.path().to_str().unwrap())
                    && !text.contains(self.home.path().to_str().unwrap())
            );
        }
        assert_eq!(
            out.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(out.stderr.is_empty());
        out.stdout
    }
    fn guard(&self, code: i32) -> Value {
        let json: Value = serde_json::from_slice(&self.run(&["guard", "--json"], code)).unwrap();
        assert_eq!(json["scope"], "worktree");
        assert_eq!(json["exit_code"], code);
        assert_eq!(json["schema"], 1);
        json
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

#[test]
fn untracked_files_are_required_without_git_or_tools_and_private_names_never_escape() {
    let p = Project::new();
    p.write("sub/Private_Docs/data.rs", MARKER);
    p.write("sub/a/.private_docs/Dockerfile", MARKER);
    p.write("node_modules/anything/action.yaml", MARKER);
    assert_eq!(p.guard(4)["files"], 0);
    p.write(".github/workflows/check.yml", "on: push\n");
    p.write(&format!("src/{MARKER}.rs"), "fn main() {}\n");
    p.write("Dockerfile", "FROM scratch\nUSER root\n");
    p.write("nested/Cargo.lock", MARKER);
    p.write(".gitignore", "*\n");
    symlink(p.home.path(), p.root.path().join("link")).unwrap();
    let r = p.guard(4);
    assert_eq!(r["files"], 6);
    assert!(r["excluded"].as_u64().unwrap() >= 3);
    assert_eq!(r["action"], "hold");
    for check in ["secret", "dockerfile", "code", "workflow", "input"] {
        assert!(!item(&r, check)["gap"].is_null());
    }
    let expanded = p.run(&["guard", "--explain"], 4);
    assert!(!String::from_utf8_lossy(&expanded).contains("git diff --cached"));
    assert!(fs::read_dir(p.home.path()).unwrap().next().is_none());
}

#[test]
fn working_files_are_not_selected_from_the_index() {
    let p = Project::new();
    p.write("Dockerfile", "FROM scratch\n");
    assert!(
        p.cmd("/usr/bin/git")
            .args(["init", "-q", "--template="])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        p.cmd("/usr/bin/git")
            .args(["add", "Dockerfile"])
            .status()
            .unwrap()
            .success()
    );
    p.write("untracked.ts", "const x = 1;\n");
    let raw = p.run(&["guard", "--staged", "--json"], 4);
    let staged: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(staged["scope"], "staged");
    assert!(
        !staged["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["check"] == "code")
    );
    assert!(!item(&p.guard(4), "code")["gap"].is_null());
}

#[test]
fn unsupported_locks_are_not_covered_by_a_successful_empty_input() {
    let p = Project::new();
    p.write("yarn.lock", "sample\n");
    p.write("empty.txt", "");
    let r = p.guard(4);
    assert_eq!(r["coverage"], "partial");
    assert!(
        r["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["gap"] == "unsupported_lockfile")
    );
}

#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")
))]
#[test]
#[ignore = "uses a verified offline signed guard bundle; does not alter the user's configuration"]
fn accepted_g3_scanners_stop_unstaged_changes_and_do_not_disclose_secrets() {
    let p = Project::new();
    let path = env::var("GUARD_TEST_BUNDLE").unwrap();
    assert!(Path::new(&path).is_absolute());
    let pin = env::var("GUARD_TEST_PIN").unwrap();
    p.run(
        &[
            "setup", "--guard", "--from", &path, "--trust", &pin, "--accept", "--json",
        ],
        0,
    );
    p.write("Dockerfile", "FROM scratch\nUSER 1001\nHEALTHCHECK NONE\n");
    p.write("app.conf", "MODE=dev\n");
    for args in [
        &["init", "-q", "--template="][..],
        &["add", "Dockerfile", "app.conf"],
    ] {
        assert!(p.cmd("/usr/bin/git").args(args).status().unwrap().success());
    }
    let clean = p.guard(0);
    assert_eq!(clean["coverage"], "complete");
    let kind = "PRIVATE KEY";
    p.write("app.conf",&format!("-----BEGIN {kind}-----\nVGhpcyBpcyBhIGhhcm1sZXNzIHRlc3QgZml4dHVyZSBvbmx5\n-----END {kind}-----\n"));
    p.write("Dockerfile", "FROM scratch\nUSER root\nHEALTHCHECK NONE\n");
    p.run(&["guard", "--staged", "--json"], 0);
    let r = p.guard(3);
    assert_eq!(r["action"], "block");
    assert_eq!(item(&r, "dockerfile")["findings"][0]["rule"], "DS-0002");
    assert!(
        r["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["findings"][0]["rule"] == "private-key")
    );
    p.write("app.conf", "MODE=dev\n");
    p.write("Dockerfile", "FROM scratch\nUSER 1001\nHEALTHCHECK NONE\n");
    assert_eq!(p.guard(0), clean);
}

#[cfg(any(
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "linux", target_arch = "x86_64", target_env = "gnu")
))]
#[test]
#[ignore = "requires the verified signed G4 kit in GUARD_TEST_WORKTREE_BUNDLE and GUARD_TEST_WORKTREE_PIN"]
fn accepted_g4_scanners_cover_code_and_workflows_and_preserve_gaps() {
    let p = Project::new();
    let bundle = env::var("GUARD_TEST_WORKTREE_BUNDLE").expect("local signed G4 kit");
    let pin = env::var("GUARD_TEST_WORKTREE_PIN").expect("trusted G4 signing key pin");
    assert!(Path::new(&bundle).is_absolute());
    p.run(
        &[
            "setup", "--guard", "--from", &bundle, "--trust", &pin, "--accept", "--json",
        ],
        0,
    );

    let javascript = "src/project.js";
    let typescript = format!("src/{MARKER}.ts");
    let rust = "src/project.rs";
    let workflow = ".github/workflows/check.yml";
    let definition = |permissions: &str, step: &str| {
        format!(
            "name: Fixture\non: workflow_dispatch\npermissions: {permissions}\njobs:\n  check:\n    name: Fixture\n    runs-on: ubuntu-latest\n    steps:\n      - {step}\n"
        )
    };
    let check = |code, action, coverage| {
        let report = p.guard(code);
        assert_eq!(report["action"], action);
        assert_eq!(report["coverage"], coverage);
        assert_eq!(report["execution"], "ok");
        assert!(!report.to_string().contains("oc-guard-"));
        report
    };
    let has_gap = |report: &Value, check: &str, gap: &str| {
        report["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["check"] == check && entry["gap"] == gap)
    };

    p.write("deep/.private_docs/hidden.rs", MARKER);
    p.write(javascript, &format!("eval(\"1 + 1\"); // {MARKER}\n"));
    p.write(
        &typescript,
        "// Fixture\nconst baseline: number = 1;\nconst value: number = eval(\"1 + 1\");\n",
    );
    p.write(
        rust,
        "fn main() {\n    let _ = std::process::Command::new(\"/bin/sh\");\n}\n",
    );
    p.write(
        workflow,
        &definition(
            "write-all # zizmor: ignore[excessive-permissions]",
            "run: echo fixture",
        ),
    );
    let positive = check(3, "review", "complete");
    assert_eq!(positive["files"], 4);
    assert_eq!(positive["excluded"], 1);
    let code: Vec<_> = positive["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["check"] == "code")
        .collect();
    assert_eq!(code.len(), 3);
    for (rule, line) in [
        ("concierge-js-eval", 1),
        ("concierge-js-eval", 3),
        ("concierge-rust-shell-command", 2),
    ] {
        assert!(code.iter().any(|entry| {
            entry["findings"].as_array().unwrap().iter().any(|finding| {
                finding["rule"] == rule && finding["line"] == line && finding["action"] == "review"
            })
        }));
    }
    let workflow_positive = item(&positive, "workflow");
    assert!(workflow_positive["gap"].is_null());
    assert_eq!(
        workflow_positive["findings"][0]["rule"],
        "excessive-permissions"
    );
    assert_eq!(workflow_positive["findings"][0]["line"], 3);
    let explained = p.run(&["guard", "--explain"], 3);
    assert!(!String::from_utf8_lossy(&explained).contains("oc-guard-"));

    let clean_javascript = "const value = 2;\n";
    let clean_workflow = definition("{}", "run: echo fixture");
    p.write(javascript, clean_javascript);
    p.write(&typescript, "const value: number = 2;\n");
    p.write(rust, "fn main() { let _ = 2; }\n");
    p.write(workflow, &clean_workflow);
    let clean = check(0, "pass", "complete");
    assert!(clean["items"].as_array().unwrap().iter().all(|entry| {
        entry["gap"].is_null() && entry["findings"].as_array().unwrap().is_empty()
    }));

    p.write(javascript, "const = {\n");
    p.write(workflow, &format!("invalid yaml {MARKER}\n"));
    let malformed = check(4, "hold", "partial");
    assert!(has_gap(&malformed, "code", "incomplete_scan"));
    assert!(has_gap(&malformed, "workflow", "incomplete_scan"));

    p.write(
        javascript,
        "eval(\"1 + 1\"); // nosemgrep: concierge-js-eval\n",
    );
    p.write(workflow, &clean_workflow);
    let suppressed = check(4, "hold", "partial");
    assert!(has_gap(&suppressed, "code", "incomplete_scan"));
    assert!(item(&suppressed, "workflow")["gap"].is_null());

    p.write(javascript, clean_javascript);
    p.write(workflow, &definition("{}", "uses: actions/checkout@v6"));
    let external = check(3, "review", "partial");
    let external_workflow = item(&external, "workflow");
    assert_eq!(
        external_workflow["gap"],
        "workflow_online_audits_unavailable"
    );
    assert_eq!(external_workflow["findings"][0]["rule"], "unpinned-uses");

    p.write(workflow, &clean_workflow);
    assert_eq!(check(0, "pass", "complete"), clean);

    // Damage only an object in this test's private HOME. No fallback to PATH.
    use std::io::Write;
    let managed = p.home.path().join(".config/osv-concierge/guard/managed");
    let object = fs::read_dir(&managed)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("opengrep-"))
        .unwrap()
        .path();
    fs::OpenOptions::new()
        .append(true)
        .open(object)
        .unwrap()
        .write_all(b"x")
        .unwrap();
    p.write(workflow, &definition("write-all", "run: echo fixture"));
    let damaged = p.guard(2);
    assert_eq!(damaged["execution"], "error");
    assert!(has_gap(&damaged, "code", "tool_integrity"));
    assert_eq!(
        item(&damaged, "workflow")["findings"][0]["rule"],
        "excessive-permissions"
    );
    p.run(
        &["setup", "--guard", "--from", &bundle, "--accept", "--json"],
        0,
    );
    p.write(workflow, &clean_workflow);
    assert_eq!(check(0, "pass", "complete"), clean);
}

#[test]
fn root_manifests_without_locks_never_clear_even_when_empty() {
    for (name, reason) in [
        ("package.json", "npm_lock_missing"),
        ("Cargo.toml", "cargo_lock_missing"),
    ] {
        let p = Project::new();
        for data in ["", "sample"] {
            p.write(name, data);
            let r = p.guard(4);
            assert_eq!(item(&r, "dependency")["gap"], reason);
            assert_eq!(r["action"], "hold");
            assert!(
                String::from_utf8(p.run(&["guard"], 4))
                    .unwrap()
                    .contains(reason)
            );
        }
    }
}

#[test]
fn nested_or_other_ecosystem_lock_does_not_cover_a_root_manifest() {
    let p = Project::new();
    p.write("package.json", "{}");
    p.write("sub/package-lock.json", "{}");
    p.write("Cargo.toml", "[dependencies]");
    let r = p.guard(4);
    let gaps = |r: &Value, gap: &str| {
        r["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["gap"] == gap)
    };
    assert!(gaps(&r, "npm_lock_missing") && gaps(&r, "cargo_lock_missing"));
    assert!(gaps(&r, "nested_lockfile"));
    p.write(
        "npm-shrinkwrap.json",
        r#"{"name":"a","lockfileVersion":3,"packages":{"":{}}}"#,
    );
    let r = p.guard(4);
    assert!(!gaps(&r, "npm_lock_missing") && gaps(&r, "cargo_lock_missing"));
}
