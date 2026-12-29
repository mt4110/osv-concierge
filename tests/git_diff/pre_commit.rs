use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};

const EXE: &str = env!("CARGO_BIN_EXE_osv-concierge");
const LOCK: &str = "package-lock.json";

fn concierge(repo: &Repo, args: &[&str]) -> Output {
    repo.isolated(Command::new(EXE))
        .args(args)
        .output()
        .unwrap()
}

fn install(repo: &Repo) {
    let output = concierge(repo, &["hook", "install", "."]);
    assert!(output.status.success(), "{output:?}");
}

fn stage(repo: &Repo, version: &str, source: &str, integrity: Option<&str>, script: bool) {
    let mut dep = json!({
        "version": version,
        "resolved": source,
        "hasInstallScript": script
    });
    if let Some(integrity) = integrity {
        dep["integrity"] = json!(integrity);
    }
    repo.lock(LOCK, json!({"node_modules/a": dep}));
    repo.git(["add", "--", LOCK]);
}

fn commit(repo: &Repo, message: &str) -> Output {
    repo.git_command()
        .args(["commit", "-qm", message])
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    let output = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.contains("token-not-for-output"), "{output}");
    output
}

#[test]
fn daily_check_keeps_staged_risk_separate_from_the_working_lock_and_missing_db() {
    let repo = Repo::new();
    let src = "https://registry.npmjs.org/a/-/a-1.0.0.tgz";
    stage(&repo, "1.0.0", src, Some("sha512-original"), false);
    assert!(commit(&repo, "initial").status.success());
    let before = fs::read(repo.0.join(LOCK)).unwrap();
    stage(
        &repo,
        "1.0.0",
        src,
        Some("sha512-token-not-for-output"),
        true,
    );
    repo.write(LOCK, before);
    let index = repo.git(["ls-files", "--stage"]).stdout;
    let out = repo
        .isolated(Command::new(EXE))
        .env("HOME", &repo.0)
        .args(["check", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let data: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(data["decision"], "review");
    assert_eq!(data["staged"]["blocks"], 1);
    assert_eq!(data["staged"]["first_block"]["package"], "a");
    assert_eq!(data["locks"][0]["install_scripts"], 0);
    assert_eq!(data["locks"][0]["osv"]["status"], "not_configured");
    assert!(!data.to_string().contains("token-not-for-output"));
    assert_eq!(repo.git(["ls-files", "--stage"]).stdout, index);
    assert!(!repo.0.join(".git/hooks/pre-commit").exists());
    let out = repo
        .isolated(Command::new(EXE))
        .env("HOME", &repo.0)
        .env("GIT_INDEX_FILE", repo.0.join("other-index"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn clean_and_warning_only_commits_succeed() {
    let repo = Repo::new();
    // A concurrent fork can inherit a writable copy until exec, causing ETXTBSY
    // on Linux. Keep the quoted path on the same filesystem as the built CLI
    // and never open the executable for writing.
    let tools = tempfile::tempdir_in(Path::new(EXE).parent().unwrap()).unwrap();
    let executable = tools.path().join("a tool's osv-concierge");
    fs::hard_link(EXE, &executable).unwrap();
    let installed = repo
        .isolated(Command::new(&executable))
        .args(["hook", "install"])
        .output()
        .unwrap();
    assert!(installed.status.success(), "{installed:?}");
    let hook = fs::read_to_string(repo.0.join(".git/hooks/pre-commit")).unwrap();
    assert!(hook.contains(r"a tool'\''s osv-concierge"));

    stage(
        &repo,
        "1",
        "https://repo.example/a-1.tgz",
        Some("sha512-first"),
        true,
    );
    let first = commit(&repo, "first commit with script");
    assert!(first.status.success(), "{first:?}");
    assert!(stderr(&first).contains("WARN") && stderr(&first).contains("install script added"));

    // Both the previous and the new version remain protected by an integrity field.
    stage(
        &repo,
        "2",
        "https://repo.example/a-2.tgz",
        Some("sha512-second"),
        false,
    );
    let upgrade = commit(&repo, "ordinary upgrade");
    assert!(upgrade.status.success(), "{upgrade:?}");
    let warning = stderr(&upgrade);
    assert!(warning.contains("WARN") && warning.contains("integrity changed"));

    stage(
        &repo,
        "3",
        "https://new.example/a-3.tgz",
        Some("sha512-third"),
        true,
    );
    let bumped_with_script = commit(&repo, "upgrade with new script");
    assert!(
        bumped_with_script.status.success(),
        "{bumped_with_script:?}"
    );
    assert!(stderr(&bumped_with_script).contains("install script added"));

    repo.write("README.md", "unrelated");
    repo.git(["add", "README.md"]);
    let unrelated = commit(&repo, "readme");
    assert!(unrelated.status.success(), "{unrelated:?}");
    assert!(!stderr(&unrelated).contains("osv-concierge"));
}

#[test]
fn blocks_each_default_condition_and_preserves_head_and_index() {
    let repo = Repo::new();
    let source = "https://repo.example/a-1.tgz";
    let original = Some("sha512-old");
    stage(&repo, "1", source, original, false);
    repo.git(["commit", "-qm", "baseline"]);
    let head = repo.git(["rev-parse", "HEAD"]).stdout;
    install(&repo);

    for (version, new_source, integrity, script, reason) in [
        (
            "1",
            "https://token-not-for-output@other.example/a.tgz",
            original,
            false,
            "resolved source changed without a version change",
        ),
        (
            "1",
            source,
            Some("sha512-token-not-for-output"),
            false,
            "integrity changed without a version change",
        ),
        ("2", source, None, false, "integrity removed"),
        ("2", source, Some(" "), false, "integrity removed"),
        (
            "1",
            source,
            original,
            true,
            "install script added without a version change",
        ),
    ] {
        stage(&repo, version, new_source, integrity, script);
        let index = repo.git(["ls-files", "--stage", "-z"]).stdout;
        let output = commit(&repo, "must block");
        assert!(!output.status.success(), "{output:?}");
        let error = stderr(&output);
        assert!(error.contains("BLOCK") && error.contains(reason), "{error}");
        assert_eq!(repo.git(["rev-parse", "HEAD"]).stdout, head);
        assert_eq!(repo.git(["ls-files", "--stage", "-z"]).stdout, index);
        assert_eq!(concierge(&repo, &["pre-commit"]).status.code(), Some(3));
    }
}

#[test]
fn commit_uses_staged_blob_and_fails_closed_on_invalid_staged_lockfile() {
    let repo = Repo::new();
    let resolved = "https://repo.example/a-1.tgz";
    stage(&repo, "1", resolved, Some("sha512-original"), false);
    repo.git(["commit", "-qm", "baseline"]);
    install(&repo);

    stage(&repo, "2", resolved, Some("sha512-version-two"), false);
    repo.lock(
        LOCK,
        json!({"node_modules/a":{"version":"1","integrity":"BLOCK-ME","hasInstallScript":true}}),
    );
    let output = commit(&repo, "staged ordinary upgrade");
    assert!(output.status.success(), "{output:?}");
    assert!(
        fs::read_to_string(repo.0.join(LOCK))
            .unwrap()
            .contains("BLOCK-ME")
    );

    repo.write(LOCK, "{ token-not-for-output");
    repo.git(["add", LOCK]);
    // Repair only the working-tree copy. The staged parse failure must still stop the commit.
    repo.lock(
        LOCK,
        json!({"node_modules/a":{"version":"2","integrity":"sha512-version-two"}}),
    );
    let output = commit(&repo, "invalid lockfile");
    assert!(!output.status.success(), "{output:?}");
    let error = stderr(&output);
    assert!(
        error.contains("inspection failed") && error.contains("in index"),
        "{error}"
    );
    assert_eq!(concierge(&repo, &["pre-commit"]).status.code(), Some(2));
}

#[test]
fn path_only_commit_uses_the_index_selected_by_git() {
    let repo = Repo::new();
    let resolved = "https://repo.example/a-1.tgz";
    stage(&repo, "1", resolved, Some("sha512-original"), false);
    repo.write("README.md", "baseline");
    repo.git(["add", "README.md"]);
    repo.git(["commit", "-qm", "baseline"]);
    install(&repo);

    stage(&repo, "1", resolved, Some("sha512-replacement"), false);
    repo.write("README.md", "edited");
    let filtered = repo
        .git_command()
        .args(["commit", "--only", "-qm", "readme only", "--", "README.md"])
        .output()
        .unwrap();
    assert!(filtered.status.success(), "{filtered:?}");
    assert!(
        repo.git(["diff", "--cached", "--name-only"])
            .stdout
            .starts_with(LOCK.as_bytes())
    );
    let blocked = commit(&repo, "remaining changes");
    assert!(!blocked.status.success(), "{blocked:?}");
    assert!(stderr(&blocked).contains("integrity changed without a version change"));
}

#[test]
fn preserves_existing_hook_and_supports_manual_chaining() {
    let repo = Repo::new();
    let relative = ".git/hooks/pre-commit";
    let hook = repo.0.join(relative);
    let contents = b"#!/bin/sh\nprintf 'existing hook ran before\\n' >&2\n\"$CONCIERGE_TEST_EXE\" pre-commit || exit $?\nprintf 'existing hook ran after\\n' >&2\n";
    repo.write(relative, contents);
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o750)).unwrap();
    let install = concierge(&repo, &["hook", "install"]);
    assert_eq!(install.status.code(), Some(2), "{install:?}");
    assert!(stderr(&install).contains("pre-commit already exists"));
    assert_eq!(fs::read(&hook).unwrap(), contents);
    assert_eq!(
        fs::metadata(&hook).unwrap().permissions().mode() & 0o777,
        0o750
    );

    let source = "https://repo.example/a-1.tgz";
    stage(&repo, "1", source, Some("sha512-original"), false);
    let run = || {
        repo.git_command()
            .args(["commit", "-qm", "chained"])
            .env("CONCIERGE_TEST_EXE", EXE)
            .output()
            .unwrap()
    };
    let allowed = run();
    assert!(allowed.status.success(), "{allowed:?}");
    assert!(stderr(&allowed).contains("existing hook ran after"));

    stage(&repo, "1", source, Some("sha512-replacement"), false);
    let blocked = run();
    assert!(!blocked.status.success(), "{blocked:?}");
    let error = stderr(&blocked);
    assert!(
        error.contains("existing hook ran before") && error.contains("BLOCK"),
        "{error}"
    );
    assert!(!error.contains("existing hook ran after"), "{error}");
}

#[test]
fn leaves_custom_hooks_path_and_dangling_hook_symlink_intact() {
    let repo = Repo::new();
    repo.git(["config", "core.hooksPath", "custom-hooks"]);
    repo.write("custom-hooks/pre-commit", "#!/bin/sh\nexit 7\n");
    let hook = repo.0.join("custom-hooks/pre-commit");
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let output = concierge(&repo, &["hook", "install"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(stderr(&output).contains("core.hooksPath is configured"));
    assert_eq!(fs::read(&hook).unwrap(), b"#!/bin/sh\nexit 7\n");
    assert!(!repo.0.join(".git/hooks/pre-commit").exists());
    repo.write("README.md", "custom hook still controls commits");
    repo.git(["add", "README.md"]);
    assert!(!commit(&repo, "custom script rejects").status.success());

    let default = Repo::new();
    let path = default.0.join(".git/hooks/pre-commit");
    symlink("missing", &path).unwrap();
    let output = concierge(&default, &["hook", "install"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(stderr(&output).contains("pre-commit already exists"));
    assert_eq!(fs::read_link(path).unwrap(), PathBuf::from("missing"));
}

#[test]
fn truncating_diagnostics_keeps_late_blocks_and_counts() {
    let repo = Repo::new();
    let mut packages = json!({});
    for i in 0..13 {
        packages[format!("node_modules/z-{i}")] = json!({"version":"1","integrity":"old"});
    }
    repo.lock(LOCK, packages.clone());
    repo.git(["add", LOCK]);
    repo.git(["commit", "-qm", "baseline"]);
    for i in 0..13 {
        packages[format!("node_modules/a-{i}")] = json!({"version":"1","hasInstallScript":true});
        packages[format!("node_modules/z-{i}")]["integrity"] = json!("token-not-for-output");
    }
    repo.lock(LOCK, packages);
    repo.git(["add", LOCK]);
    let output = concierge(&repo, &["pre-commit"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    let message = stderr(&output);
    assert_eq!(message.matches("WARN \"package-lock.json\"").count(), 12);
    assert_eq!(message.matches("BLOCK ").count(), 12);
    assert!(message.contains("WARN 1 more"));
    assert!(message.contains("commit blocked by 13 dependency change(s)"));
}
