use super::*;
use std::{
    fs,
    os::unix::{fs::symlink, net::UnixListener},
};
use tempfile::tempdir;

#[test]
fn captures_ordinary_files_in_byte_order_ignoring_git_exclusions() {
    let work = tempdir().unwrap();
    let root = work.path();
    fs::create_dir(root.join(".git")).unwrap();
    fs::write(root.join(".git/index"), b"staged contents").unwrap();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join(".gitignore"), b"src/").unwrap();
    fs::write(root.join("src/working.rs"), b"worktree contents").unwrap();
    fs::write(root.join("src-local.rs"), b"").unwrap();

    let snapshot = Snapshot::capture(root).unwrap();
    assert_eq!(snapshot.excluded, 1);
    assert_eq!(snapshot.files.len(), 3);
    assert_eq!(snapshot.files[0].path, b".gitignore");
    assert_eq!(snapshot.files[1].path, b"src-local.rs");
    assert_eq!(snapshot.files[1].bytes.as_deref(), Some(b"".as_slice()));
    assert_eq!(snapshot.files[2].path, b"src/working.rs");
    assert_eq!(
        snapshot.files[2].bytes.as_deref(),
        Some(b"worktree contents".as_slice())
    );
    snapshot
        .verify_changes(root, |_| panic!("unchanged file"))
        .unwrap();
}

#[test]
fn excludes_protected_subtrees_and_refuses_input_aliases_and_special_files() {
    let work = tempdir().unwrap();
    let root = work.path();
    fs::create_dir_all(root.join("deep/.private_docs")).unwrap();
    fs::create_dir_all(root.join("deep/below/PRIVATE_DOCS")).unwrap();
    for path in [
        "target",
        "deep/node_modules",
        "deep/below/.next",
        ".local-dist",
    ] {
        fs::create_dir_all(root.join(path)).unwrap();
        fs::write(root.join(path).join("generated.rs"), b"generated").unwrap();
    }
    let private = root.join("deep/.private_docs/hidden.txt");
    fs::write(&private, b"private material").unwrap();
    fs::write(
        root.join("deep/below/PRIVATE_DOCS/hidden.rs"),
        b"private material",
    )
    .unwrap();
    symlink("deep/.private_docs", root.join("linked-dir")).unwrap();
    symlink(&private, root.join("linked-file")).unwrap();
    fs::hard_link(&private, root.join("hardlink")).unwrap();
    let _socket = UnixListener::bind(root.join("socket")).unwrap();
    fs::write(root.join("binary"), b"\xff\0").unwrap();
    fs::write(
        root.join("pointer.txt"),
        b"version https://git-lfs.github.com/spec/v1\n",
    )
    .unwrap();

    let snapshot = Snapshot::capture(root).unwrap();
    assert_eq!(snapshot.excluded, 6);
    assert_eq!(snapshot.files.len(), 6);
    for (path, reason) in [
        (b"binary".as_slice(), "binary_input"),
        (b"hardlink", "hardlink_input"),
        (b"linked-dir", "symlink_input"),
        (b"linked-file", "symlink_input"),
        (b"pointer.txt", "lfs_pointer"),
        (b"socket", "special_input"),
    ] {
        let file = snapshot
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap();
        assert_eq!(file.gap, Some(reason));
        assert!(file.bytes.is_none());
    }
    assert!(matches!(
        Snapshot::capture(&root.join("linked-dir")),
        Err(ROOT)
    ));
    assert!(matches!(
        Snapshot::capture(&root.join("deep/.private_docs")),
        Err(ROOT)
    ));
    fs::write(&private, b"new private material").unwrap();
    let mut changed = Vec::new();
    snapshot
        .verify_changes(root, |index| changed.push(index))
        .unwrap();
    // The hardlink entry itself was observed, but its contents were never read.
    assert_eq!(changed, [1]);
}

#[test]
fn reports_each_resource_boundary_without_scanning_beyond_it() {
    let work = tempdir().unwrap();
    let root = work.path();
    fs::write(root.join("a"), b"abc").unwrap();
    fs::write(root.join("b"), b"abcde").unwrap();
    fs::write(root.join("c"), b"abc").unwrap();
    fs::create_dir(root.join("d")).unwrap();
    fs::write(root.join("d/child"), b"ignored").unwrap();

    let limits = Limits {
        entries: 4,
        depth: 0,
        file: 4,
        bytes: 5,
    };
    let snapshot = Snapshot::capture_with(root, limits).unwrap();
    let gaps: Vec<_> = snapshot.files.iter().map(|f| f.gap).collect();
    assert_eq!(
        gaps,
        [
            None,
            Some("file_size_limit"),
            Some("snapshot_size_limit"),
            Some("traversal_depth_limit")
        ]
    );
    let limits = Limits {
        entries: 3,
        ..limits
    };
    assert!(matches!(
        Snapshot::capture_with(root, limits),
        Err("worktree_entry_limit")
    ));
}

#[test]
fn rechecks_modified_replaced_deleted_and_added_inputs() {
    let work = tempdir().unwrap();
    let away = tempdir().unwrap();
    let root = work.path();
    for name in ["a", "b", "c", "d"] {
        fs::write(root.join(name), b"same").unwrap();
    }
    let snapshot = Snapshot::capture(root).unwrap();
    fs::write(root.join("a"), b"edit").unwrap();
    fs::rename(root.join("b"), away.path().join("b")).unwrap();
    fs::write(root.join("b"), b"same").unwrap();
    fs::rename(root.join("c"), away.path().join("c")).unwrap();

    let mut changed = Vec::new();
    assert_eq!(
        snapshot.verify_changes(root, |index| changed.push(index)),
        Ok(())
    );
    assert_eq!(changed, [0, 1, 2]);
    fs::write(root.join("aa"), b"new").unwrap();
    changed.clear();
    assert_eq!(
        snapshot.verify_changes(root, |index| changed.push(index)),
        Err(CHANGED)
    );
    assert_eq!(changed, [0, 1, 2]);
}

#[test]
fn detects_replaced_root_and_leaves_an_empty_tree_empty() {
    let work = tempdir().unwrap();
    let root = work.path().join("root");
    fs::create_dir(&root).unwrap();
    let snapshot = Snapshot::capture(&root).unwrap();
    assert!(snapshot.files.is_empty());
    fs::rename(&root, work.path().join("moved")).unwrap();
    fs::create_dir(&root).unwrap();
    assert_eq!(
        snapshot.verify_changes(&root, |_| panic!("no files")),
        Err(CHANGED)
    );
}
