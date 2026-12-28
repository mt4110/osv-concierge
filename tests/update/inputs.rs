use super::*;

#[test]
fn rejects_nested_candidate_reference_before_running_docker() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(
        temp.path().join("plan.json"),
        br#"{"schema":1,"package":"a","advisory":"CVE-2099-1","candidates":["../other.json"]}"#,
    )
    .unwrap();
    let result = invoke(temp.path(), "invalid-image", "/unavailable.sock");
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("invalid or duplicate candidate"));
}

#[test]
fn rejects_source_symlink_before_running_docker() {
    let temp = tempfile::tempdir().unwrap();
    copy_fixture(temp.path());
    std::os::unix::fs::symlink("package.json", temp.path().join("source/extra")).unwrap();
    let result = invoke(temp.path(), "invalid-image", "/unavailable.sock");
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unsupported source file"));
}

#[test]
fn rejects_non_digest_runner_image_without_fallback() {
    let result = invoke(Path::new(FIXTURE), "node:latest", "/unavailable.sock");
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("local sha256 image ID"));
}
