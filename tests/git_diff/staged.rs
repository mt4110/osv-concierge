use super::*;

#[test]
fn compares_head_with_only_the_staged_part_of_the_same_file() {
    let repo = Repo::new();
    let path = "apps/demo/package-lock.json";
    repo.lock(path, json!({
        "": {"version":"1.0.0"},
        "node_modules/a": {"version":"1.0.0","resolved":"https://old.example/a.tgz","integrity":"sha512-old"},
        "node_modules/b": {"version":"1.0.0","hasInstallScript":true},
        "node_modules/gone": {"version":"1.0.0","integrity":"sha512-old"}
    }));
    repo.write(".gitignore", "ignored-dir/\n");
    repo.git(["add", "--", path, ".gitignore"]);
    repo.git(["commit", "-qm", "baseline"]);
    repo.lock(
        path,
        json!({
            "": {"version":"1.0.1"},
            "node_modules/a": {
                "version":"1.0.0",
                "resolved":"https://token-not-for-output@new.example/a.tgz",
                "integrity":"sha512-token-not-for-output",
                "hasInstallScript":true
            },
            "node_modules/b": {"version":"1.0.0"},
            "node_modules/new": {"version":"1.1.0","integrity":"sha512-new"}
        }),
    );
    repo.write(".gitignore", "ignored-dir/\n# token-not-for-output\n");
    repo.git(["add", "--", path, ".gitignore"]);

    // The working tree now disagrees with both the index and HEAD.
    repo.write(path, "invalid unstaged JSON");
    repo.write("package-lock.json", "untracked broken lockfile");
    repo.write(".gitignore", "package-lock.json\n");
    let staged_before = repo.git(["ls-files", "--stage", "-z"]).stdout;
    let report = json_output(repo.command("apps/demo").output().unwrap());
    assert_eq!(report["schema"], 1);
    assert_eq!(
        report["configuration_changes"],
        json!([{"path":".gitignore","change":"modified"}])
    );
    assert_eq!(
        report["lockfiles"],
        json!([{
            "path":path,
            "change":"modified",
            "packages":[
                {"path":"node_modules/a","change":"modified","resolved":"modified","integrity":"modified",
                    "has_install_script":{"before":false,"after":true}},
                {"path":"node_modules/b","change":"modified","has_install_script":{"before":true,"after":false}},
                {"path":"node_modules/gone","change":"removed","version":"removed","integrity":"removed"},
                {"path":"node_modules/new","change":"added","version":"added","integrity":"added"}
            ]
        }])
    );
    assert_eq!(
        staged_before,
        repo.git(["ls-files", "--stage", "-z"]).stdout
    );
    assert_eq!(
        fs::read_to_string(repo.0.join(path)).unwrap(),
        "invalid unstaged JSON"
    );
}

#[test]
fn initial_commit_uses_empty_baseline_and_reports_staged_configuration() {
    let repo = Repo::new();
    assert_eq!(repo.inspect()["lockfiles"], json!([]));
    repo.lock(
        "package-lock.json",
        json!({
            "": {"name":"root"},
            "node_modules/@scope/dep": {
                "version":"2.0.0",
                "resolved":"https://registry.example/dep.tgz?token=token-not-for-output",
                "integrity":"sha512-token-not-for-output",
                "hasInstallScript":true
            }
        }),
    );
    repo.write("nested/.npmrc", "_authToken=token-not-for-output");
    repo.write("nested/.gitignore", "package-lock.json");
    repo.write("nested/osv-scanner.toml", "token-not-for-output");
    repo.write("install/package-lock.json", "intent to add only");
    repo.git([
        "add",
        "--",
        "package-lock.json",
        "nested/.npmrc",
        "nested/osv-scanner.toml",
    ]);
    repo.git(["add", "-N", "--", "install/package-lock.json"]);
    let report = repo.inspect();
    assert_eq!(
        report["lockfiles"],
        json!([{
            "path":"package-lock.json",
            "change":"added",
            "packages":[{
                "path":"node_modules/@scope/dep","change":"added","version":"added",
                "resolved":"added","integrity":"added","has_install_script":{"before":false,"after":true}
            }]
        }])
    );
    assert_eq!(
        report["configuration_changes"],
        json!([
            {"path":"nested/.npmrc","change":"added"},
            {"path":"nested/osv-scanner.toml","change":"added"}
        ])
    );
    repo.git(["commit", "-qm", "initial"]);
    assert_eq!(repo.inspect()["lockfiles"], json!([]));
}

#[test]
fn respects_the_index_selected_by_git() {
    let repo = Repo::new();
    repo.lock(
        "package-lock.json",
        json!({"node_modules/a":{"version":"1.0.0"}}),
    );
    repo.git(["add", "--", "package-lock.json"]);
    let default = repo.inspect();
    let alternate = repo.0.join("alternate-index");
    let out = repo
        .isolated(Command::new("git"))
        .args(["read-tree", "--empty"])
        .env("GIT_INDEX_FILE", &alternate)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let actual = json_output(
        repo.command(".")
            .env("GIT_INDEX_FILE", alternate)
            .output()
            .unwrap(),
    );
    assert_eq!(actual["lockfiles"], json!([]));
    assert_eq!(repo.inspect(), default);
}

#[test]
fn shrinkwrap_v2_and_path_moves_are_reported() {
    let repo = Repo::new();
    repo.write("npm-shrinkwrap.json", r#"{"lockfileVersion":2,"packages":{"node_modules/a":{"hasInstallScript":true}},"dependencies":{}}"#);
    repo.git(["add", "--", "npm-shrinkwrap.json"]);
    repo.git(["commit", "-qm", "baseline"]);
    repo.git(["mv", "--", "npm-shrinkwrap.json", "package-lock.json"]);
    let report = repo.inspect();
    assert_eq!(
        report["lockfiles"],
        json!([
            {"path":"npm-shrinkwrap.json","change":"removed","packages":[
                {"path":"node_modules/a","change":"removed","has_install_script":{"before":true,"after":false}}
            ]},
            {"path":"package-lock.json","change":"added","packages":[
                {"path":"node_modules/a","change":"added","has_install_script":{"before":false,"after":true}}
            ]}
        ])
    );
}

#[test]
fn rejects_unreadable_meaning_without_printing_contents() {
    let repo = Repo::new();
    for (contents, reason) in [
        ("{ token-not-for-output", "invalid JSON"),
        (
            r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"hasInstallScript":true,"hasInstallScript":false}}}"#,
            "duplicate JSON key",
        ),
        (
            r#"{"lockfileVersion":1,"dependencies":{}}"#,
            "unsupported npm lockfile version",
        ),
        (
            r#"{"lockfileVersion":3}"#,
            "npm lockfile has no packages map",
        ),
        (
            "version https://git-lfs.github.com/spec/v1\noid sha256:token-not-for-output\n",
            "Git LFS pointer",
        ),
    ] {
        repo.write("package-lock.json", contents);
        repo.git(["add", "--", "package-lock.json"]);
        repo.rejected(reason);
    }
}

#[test]
fn rejects_conflicted_lockfile_in_git_index() {
    let repo = Repo::new();
    repo.lock(
        "package-lock.json",
        json!({"node_modules/a":{"version":"1.0.0"}}),
    );
    repo.git(["add", "--", "package-lock.json"]);
    repo.git(["commit", "-qm", "base"]);
    repo.git(["branch", "other"]);
    repo.lock(
        "package-lock.json",
        json!({"node_modules/a":{"version":"1.0.1"}}),
    );
    repo.git(["commit", "-qam", "main version"]);
    repo.git(["switch", "-q", "other"]);
    repo.lock(
        "package-lock.json",
        json!({"node_modules/a":{"version":"2.0.0"}}),
    );
    repo.git(["commit", "-qam", "other version"]);
    let merge = repo
        .isolated(Command::new("git"))
        .args([
            "-c",
            "user.name=Concierge Tests",
            "-c",
            "user.email=concierge@example.invalid",
            "merge",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(merge.status.code(), Some(1), "{merge:?}");
    repo.rejected("unresolved Git index entry");
}

#[cfg(unix)]
#[test]
fn does_not_follow_lockfile_symlinks() {
    let repo = Repo::new();
    repo.write("target.json", "token-not-for-output");
    std::os::unix::fs::symlink("target.json", repo.0.join("package-lock.json")).unwrap();
    repo.git(["add", "--", "package-lock.json"]);
    repo.rejected("lockfile is a symbolic link");
}

#[cfg(unix)]
#[test]
fn keeps_non_utf8_path_bytes_unambiguous() {
    use std::os::unix::ffi::OsStrExt;
    let repo = Repo::new();
    repo.lock(
        "input.json",
        json!({"node_modules/a":{"integrity":"sha512-a"}}),
    );
    let oid = repo.git(["hash-object", "-w", "input.json"]).stdout;
    let cacheinfo = [
        b"100644,".as_slice(),
        oid.strip_suffix(b"\n").unwrap(),
        b",pkg-\xff/package-lock.json",
    ]
    .concat();
    // Some filesystems reject this name, but Git's index can represent it.
    repo.git([
        OsStr::new("update-index"),
        OsStr::new("--add"),
        OsStr::new("--cacheinfo"),
        OsStr::from_bytes(&cacheinfo),
    ]);
    let item = &repo.inspect()["lockfiles"][0];
    assert!(item.get("path").is_none());
    assert_eq!(
        item["path_hex"],
        "706b672dff2f7061636b6167652d6c6f636b2e6a736f6e"
    );
    assert_eq!(item["packages"][0]["path"], "node_modules/a");
}

#[test]
fn fails_outside_a_repository() {
    Repo::temp_dir().rejected("git diff --cached failed");
}
