//! Explicit opt-in only. See docs/update-validation.md for prerequisites.
use super::*;
use serde_json::Value;
use std::{env, path::PathBuf};

#[test]
#[ignore = "requires a local Node/npm Docker image"]
fn npm_review_uses_cached_lockfile_blobs_and_checks_a_local_tcp_test() {
    use sha2::{Digest, Sha512};

    let (image, socket) = test_runner();
    let temp = tempfile::tempdir().unwrap();
    let bundle = temp.path().join("bundle");
    let cache = temp.path().join("cache");
    copy_fixture(&bundle);
    for entry in fs::read_dir(bundle.join("source/vendor/npm")).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        let hex: String = Sha512::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let prefix = cache
            .join("_cacache/content-v2/sha512")
            .join(&hex[..2])
            .join(&hex[2..4]);
        fs::create_dir_all(&prefix).unwrap();
        fs::write(prefix.join(&hex[4..]), bytes).unwrap();
    }
    let test = bundle.join("source/test.cjs");
    let script = fs::read_to_string(&test).unwrap();
    fs::write(
        &test,
        format!(
            "{script}\n{}",
            r#"
const net = require('node:net');
const server = net.createServer(socket => socket.end('ok'));
server.listen(0, '127.0.0.1', () => {
  const client = net.connect(server.address().port, '127.0.0.1');
  let response = '';
  client.on('data', data => response += data.toString());
  client.on('end', () => {
    assert.equal(response, 'ok');
    server.close();
  });
});
"#
        ),
    )
    .unwrap();
    let before = snapshot(&bundle);
    let invoke = || {
        Command::new(EXE)
            .args(["review-update", "next"])
            .arg(&bundle)
            .args([
                "--test-image",
                image.as_str(),
                "--socket",
                socket.as_str(),
                "--npm-cache",
            ])
            .arg(&cache)
            .output()
            .unwrap()
    };
    let result = invoke();
    assert!(result.status.success(), "{result:?}");
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["decision"], "recommend");
    assert!(
        report["validation"]["tool_versions"]
            .as_str()
            .unwrap()
            .starts_with("osv-concierge-native/")
    );
    assert_eq!(report["validation"]["recommended"], "b-good.json");
    assert_eq!(
        report["validation"]["candidates"][0]["blockers"][0],
        "candidate_test_not_passed"
    );
    let tests = report["test_diagnostics"].as_array().unwrap();
    assert!(
        tests
            .iter()
            .all(|entry| entry["loopback_verified"] == true && entry["install_passed"] == true)
    );
    assert!(
        tests
            .iter()
            .any(|entry| entry["reason"] == "npm_script_failed")
    );
    assert_eq!(snapshot(&bundle), before);

    let plan = bundle.join("plan.json");
    let mut selected: Value = serde_json::from_slice(&fs::read(&plan).unwrap()).unwrap();
    selected["candidates"] = serde_json::json!(["b-good.json"]);
    fs::write(plan, serde_json::to_vec(&selected).unwrap()).unwrap();
    let baseline: Value =
        serde_json::from_slice(&fs::read(bundle.join("source/package-lock.json")).unwrap())
            .unwrap();
    let file = bundle.join("b-good.json");
    let mut wrong: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    for field in ["resolved", "integrity"] {
        wrong["packages"]["node_modules/concierge-fixture"][field] =
            baseline["packages"]["node_modules/concierge-fixture"][field].clone();
    }
    fs::write(file, serde_json::to_vec(&wrong).unwrap()).unwrap();
    let result = invoke();
    assert_eq!(result.status.code(), Some(4), "{result:?}");
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["decision"], "hold");
    assert_eq!(
        report["test_diagnostics"][1]["reason"],
        "installed_version_mismatch"
    );
}

fn test_runner() -> (String, String) {
    (
        env::var("CONCIERGE_TEST_IMAGE").expect("set local validation image ID"),
        env::var("CONCIERGE_TEST_SOCKET").expect("set local Docker Unix socket"),
    )
}

fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn read(root: &Path, files: &mut Vec<(PathBuf, Vec<u8>)>) {
        for entry in fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                read(&path, files);
            } else {
                let contents = fs::read(&path).unwrap();
                files.push((path, contents));
            }
        }
    }
    let mut files = Vec::new();
    read(root, &mut files);
    files.sort_unstable();
    files
}

#[test]
#[ignore = "requires a pinned Node/npm and OSV-Scanner Docker image and local Unix socket"]
fn compares_real_offline_scans_and_isolated_tests() {
    let (image, socket) = test_runner();
    let temp = tempfile::tempdir().unwrap();
    copy_fixture(temp.path());
    let before = snapshot(temp.path());

    let result = invoke(temp.path(), &image, &socket);
    assert!(result.status.success(), "{result:?}");
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["recommended"], "b-good.json");
    assert_eq!(report["baseline"]["scan"]["exit_code"], 1);
    assert_eq!(report["baseline"]["test"]["status"], "passed");
    assert_eq!(report["candidates"].as_array().unwrap().len(), 3);
    assert_eq!(report["candidates"][0]["test"]["status"], "failed");
    assert_eq!(report["candidates"][1]["test"]["status"], "passed");
    assert_eq!(
        report["candidates"][2]["blockers"][0],
        "target_advisory_remains"
    );
    assert!(report["candidates"][2]["test"].is_null());
    assert_eq!(report["skipped"][0]["reason"], "outside_top_three");
    assert_eq!(snapshot(temp.path()), before);
}

#[test]
#[ignore = "requires a pinned Node/npm and OSV-Scanner Docker image and local Unix socket"]
fn baseline_failure_disables_recommendations() {
    let (image, socket) = test_runner();
    let temp = tempfile::tempdir().unwrap();
    copy_fixture(temp.path());
    fs::write(temp.path().join("source/test.cjs"), "process.exit(42);\n").unwrap();
    let result = invoke(temp.path(), &image, &socket);
    assert_eq!(result.status.code(), Some(4), "{result:?}");
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(report["recommended"].is_null());
    assert_eq!(report["baseline"]["test"]["status"], "failed");
    assert!(
        report["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .all(|candidate| candidate["test"].is_null()
                && candidate["blockers"][0] == "baseline_test_not_passed")
    );
}
