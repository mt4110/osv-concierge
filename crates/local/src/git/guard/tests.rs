use super::*;
use concierge_core::staged::Notice;
use std::{
    ffi::OsStr,
    fs,
    io::Write,
    os::unix::ffi::OsStrExt,
    process::{Command, Stdio},
};

const LOCK: &str = r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1","resolved":"test-a","integrity":"mock-a"}}}"#;
const MISSING: &str = "1234567890abcdef1234567890abcdef12345678";

struct Repo(tempfile::TempDir);

impl Repo {
    fn new() -> Self {
        let repo = Self(tempfile::tempdir().unwrap());
        repo.git(&["init", "-q", "-b", "main", "--object-format=sha1"]);
        repo
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new("/usr/bin/git");
        cmd.current_dir(self.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_LAZY_FETCH", "1")
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
            ]);
        cmd
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        let out = self.command().args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {:?}", out.stderr);
        out.stdout
    }

    fn stage(&self, path: &str, bytes: impl AsRef<[u8]>) {
        let target = self.path().join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target, bytes).unwrap();
        self.git(&["add", "--", path]);
    }

    fn baseline(&self) {
        self.git(&["commit", "-qm", "baseline"]);
    }

    fn snapshot(&self) -> Snapshot {
        capture(self.path()).unwrap()
    }
}

fn entry<'a>(snapshot: &'a Snapshot, path: &[u8]) -> &'a Entry {
    snapshot.entries.iter().find(|e| e.path == path).unwrap()
}

#[test]
fn first_capture_is_rooted_raw_read_only_and_excludes_intent_to_add() {
    let repo = Repo::new();
    repo.stage("dir/data", b"staged\0data");
    let path = OsStr::from_bytes(b"unusual\xff\t\n");
    // APFS rejects some raw names. Put this path only in the Git index.
    let oid = String::from_utf8(repo.git(&["rev-parse", ":dir/data"])).unwrap();
    assert!(
        repo.command()
            .args(["update-index", "--add", "--cacheinfo", "100644", oid.trim()])
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
    fs::write(repo.path().join("dir/data"), b"working").unwrap();
    fs::write(repo.path().join("empty"), b"").unwrap();
    repo.git(&["add", "-N", "--", "empty"]);
    let index = fs::read(repo.path().join(".git/index")).unwrap();
    let snapshot = capture(&repo.path().join("dir")).unwrap();
    assert_eq!(snapshot.root, repo.path().canonicalize().unwrap());
    assert_eq!(snapshot.entries.len(), 2);
    assert_eq!(
        entry(&snapshot, b"dir/data").after.as_deref().unwrap(),
        b"staged\0data"
    );
    assert_eq!(
        entry(&snapshot, path.as_bytes()).after.as_deref().unwrap(),
        b"staged\0data"
    );
    assert!(!snapshot.root_context);
    snapshot.verify(repo.path()).unwrap();
    assert_eq!(fs::read(repo.path().join(".git/index")).unwrap(), index);
    assert_eq!(fs::read(repo.path().join("dir/data")).unwrap(), b"working");
    repo.git(&["add", "--", "dir/data"]);
    assert_eq!(snapshot.verify(repo.path()), Err("git_snapshot_changed"));
}

#[test]
fn npm_uses_fixed_before_after_and_rename_is_delete_plus_addition() {
    let repo = Repo::new();
    repo.stage("package-lock.json", LOCK);
    repo.stage("nested/npm-shrinkwrap.json", LOCK);
    repo.baseline();
    let changed = LOCK.replace("test-a", "test-b").replace("mock-a", "mock-b");
    repo.stage("package-lock.json", &changed);
    fs::write(repo.path().join("package-lock.json"), LOCK).unwrap();
    repo.stage(".npmrc", b"fake");
    repo.git(&[
        "mv",
        "nested/npm-shrinkwrap.json",
        "nested/package-lock.json",
    ]);
    let snapshot = repo.snapshot();
    let current = entry(&snapshot, b"package-lock.json");
    assert_eq!(current.after.as_deref(), Some(changed.as_bytes()));
    let report = current.npm.as_ref().unwrap().as_ref().unwrap();
    assert!(
        matches!(report.notices().next(), Some(Notice::Package { block: true, reasons, .. }) if reasons.len() == 2)
    );
    let removed = entry(&snapshot, b"nested/npm-shrinkwrap.json");
    assert_eq!(removed.kind, Kind::Deleted);
    assert!(removed.after.is_none());
    assert!(matches!(
        removed
            .npm
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .notices()
            .next(),
        Some(Notice::Removed(_))
    ));
    assert_eq!(
        entry(&snapshot, b"nested/package-lock.json").kind,
        Kind::File
    );
    let config = entry(&snapshot, b".npmrc");
    assert_eq!(config.after.as_deref().unwrap(), b"fake");
    assert_eq!(
        config
            .npm
            .as_ref()
            .unwrap()
            .as_ref()
            .unwrap()
            .configuration_count(),
        1
    );
}

#[test]
fn alternate_index_does_not_read_or_modify_the_default_index() {
    let repo = Repo::new();
    repo.stage("data", "main");
    let index = repo.path().join(".git/other-index");
    fs::write(repo.path().join("data"), "alternate").unwrap();
    assert!(
        repo.command()
            .env("GIT_INDEX_FILE", &index)
            .args(["add", "data"])
            .status()
            .unwrap()
            .success()
    );
    let mut git = Git::new(repo.path());
    git.index = Some(index.into_os_string());
    let snapshot = capture_from(&git).unwrap();
    assert_eq!(
        entry(&snapshot, b"data").after.as_deref().unwrap(),
        b"alternate"
    );
    assert_eq!(
        entry(&repo.snapshot(), b"data").after.as_deref().unwrap(),
        b"main"
    );
    assert_eq!(snapshot.verify(repo.path()), Err("git_snapshot_changed"));
}

#[test]
fn untracking_only_private_paths_is_distinct_from_no_changes() {
    let repo = Repo::new();
    repo.stage(".private_docs/package-lock.json", "deliberately invalid");
    repo.baseline();
    let unchanged = repo.snapshot();
    assert!(unchanged.entries.is_empty());
    assert!(unchanged.private_tracked);
    assert!(!unchanged.private_deleted);
    repo.git(&[
        "update-index",
        "--force-remove",
        "--",
        ".private_docs/package-lock.json",
    ]);
    let removal = repo.snapshot();
    assert!(removal.entries.is_empty());
    assert!(!removal.private_tracked);
    assert!(removal.private_deleted);
    removal.verify(repo.path()).unwrap();
    assert!(repo.path().join(".private_docs/package-lock.json").exists());
}

#[test]
fn private_is_path_only_even_for_invalid_locks_missing_blobs_and_removal() {
    let repo = Repo::new();
    repo.stage("private_docs/package-lock.json", "deliberately invalid");
    repo.baseline();
    repo.stage("visible", "fixture");
    let unchanged = repo.snapshot();
    assert!(unchanged.private_tracked);
    assert_eq!(unchanged.entries.len(), 1);
    repo.git(&[
        "update-index",
        "--force-remove",
        "--",
        "private_docs/package-lock.json",
    ]);
    let removal = repo.snapshot();
    assert!(!removal.private_tracked);
    assert!(removal.private_deleted);
    assert_eq!(removal.entries.len(), 1);
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "100644",
        MISSING,
        "a/.private_docs/hidden",
    ]);
    let missing = repo.snapshot();
    assert!(missing.private_tracked);
    assert!(missing.private_deleted);
    assert_eq!(missing.entries.len(), 1);
    assert!(missing.entries[0].error.is_none());
}

#[test]
fn context_uses_unchanged_index_exclusions_and_verify_checks_head_even_for_equal_trees() {
    let repo = Repo::new();
    repo.stage("Dockerfile.dockerignore", "source");
    repo.baseline();
    repo.stage("Dockerfile", "FROM scratch\nCOPY source /tmp/\n");
    assert!(!repo.snapshot().root_context);
    repo.git(&[
        "update-index",
        "--force-remove",
        "--",
        "Dockerfile.dockerignore",
    ]);
    let snapshot = repo.snapshot();
    assert!(snapshot.root_context);
    repo.git(&["commit", "--allow-empty", "--only", "-qm", "same tree"]);
    assert_eq!(snapshot.verify(repo.path()), Err("git_snapshot_changed"));
    repo.stage(".dockerignore", "");
    assert!(!repo.snapshot().root_context);
}

#[test]
fn unsupported_missing_and_invalid_are_distinct_and_other_files_survive() {
    let repo = Repo::new();
    repo.stage("good", "ok");
    repo.stage("package-lock.json", "invalid marker");
    repo.stage(
        "pointer",
        "version https://git-lfs.github.com/spec/v1\noid sha256:dummy\n",
    );
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "120000",
        MISSING,
        "link",
    ]);
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "160000",
        MISSING,
        "module",
    ]);
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "100644",
        MISSING,
        "absent",
    ]);
    let snapshot = repo.snapshot();
    for path in ["link", "module", "pointer"] {
        let item = entry(&snapshot, path.as_bytes());
        assert!(item.after.is_none());
        assert_eq!(item.kind, Kind::Unsupported);
        assert!(item.error.is_none());
    }
    assert_eq!(entry(&snapshot, b"absent").error, Some("git_missing_blob"));
    assert_eq!(entry(&snapshot, b"good").after.as_deref().unwrap(), b"ok");
    assert!(matches!(
        entry(&snapshot, b"package-lock.json").npm,
        Some(Err("npm_invalid_lock"))
    ));
}

#[test]
fn oversized_blob_is_not_truncated_or_counted_as_checked() {
    let repo = Repo::new();
    let path = repo.path().join("large");
    fs::File::create(path)
        .unwrap()
        .set_len(MAX_INPUT + 1)
        .unwrap();
    repo.git(&["add", "large"]);
    repo.stage("small", "ok");
    let snapshot = repo.snapshot();
    let large = entry(&snapshot, b"large");
    assert_eq!(large.kind, Kind::Unsupported);
    assert!(large.after.is_none());
    assert_eq!(entry(&snapshot, b"small").kind, Kind::File);
}

#[test]
fn unresolved_index_never_looks_like_a_clean_tree() {
    let repo = Repo::new();
    let mut child = repo
        .command()
        .args(["update-index", "--index-info"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "100644 {MISSING} 2\tconflict").unwrap();
    drop(input);
    assert!(child.wait().unwrap().success());
    assert!(matches!(capture(repo.path()), Err("git_conflict")));
}

#[test]
fn replacement_refs_and_local_programs_cannot_change_the_blob() {
    let repo = Repo::new();
    repo.stage("data", "original");
    repo.stage("other", "replacement");
    repo.stage(".gitattributes", "data diff=fixture filter=fixture\n");
    let oid = String::from_utf8(repo.git(&["rev-parse", ":data"])).unwrap();
    let other = String::from_utf8(repo.git(&["rev-parse", ":other"])).unwrap();
    repo.git(&[
        "update-ref",
        &format!("refs/replace/{}", oid.trim()),
        other.trim(),
    ]);
    for key in [
        "diff.external",
        "diff.fixture.textconv",
        "filter.fixture.clean",
        "filter.fixture.smudge",
        "core.fsmonitor",
    ] {
        repo.git(&["config", key, "printf invoked > unexpected"]);
    }
    let snapshot = repo.snapshot();
    snapshot.verify(repo.path()).unwrap();
    assert_eq!(
        entry(&snapshot, b"data").after.as_deref().unwrap(),
        b"original"
    );
    assert!(!repo.path().join("unexpected").exists());
}

#[test]
fn metadata_limit_reports_failure_instead_of_a_partial_manifest() {
    let repo = Repo::new();
    repo.stage("data", "");
    let git = Git::new(repo.path());
    assert_eq!(
        git.output(&["ls-files", "--stage", "-z"], 1),
        Err("git_metadata_limit")
    );
}
