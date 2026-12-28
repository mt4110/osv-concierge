//! Cross-boundary tests for the local builder and the Docker-free reader.
use super::*;
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{env, io::Write, process::Stdio};

pub(super) const TARGET: &str = "arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api";

fn build(dir: &Path, out: &Path, service: &str, image: &str, socket: &str) -> Output {
    Command::new(EXE)
        .arg("build-proof")
        .arg(dir)
        .args([image, service])
        .arg(out)
        .arg(socket)
        .output()
        .unwrap()
}

fn trace(out: &Path, pin: &str, capture: &Value, at: u64) -> Output {
    trace_with(out, pin, capture, at, None)
}
pub(super) fn trace_with(
    out: &Path,
    pin: &str,
    capture: &Value,
    at: u64,
    key: Option<&Path>,
) -> Output {
    let mut cmd = Command::new(EXE);
    cmd.env_clear()
        .arg("trace-ecs")
        .arg(out)
        .args([pin, "-", &at.to_string(), "30"]);
    if let Some(key) = key {
        cmd.arg("--verify-key").arg(key);
    }
    let mut proc = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    proc.stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(capture).unwrap())
        .unwrap();
    proc.wait_with_output().unwrap()
}

pub(super) fn reject(output: Output, message: &str) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "{output:?}"
    );
}

#[test]
fn rejects_invalid_target_or_existing_destination_before_docker() {
    let temp = tempfile::tempdir().unwrap();
    let existing = temp.path().join("proof.json");
    fs::write(&existing, b"untouched").unwrap();
    reject(
        build(Path::new(FIXTURE), temp.path(), TARGET, "bad", "/no-socket"),
        "new output directory",
    );
    reject(
        build(
            Path::new(FIXTURE),
            &temp.path().join("new"),
            "invalid",
            "bad",
            "/no-socket",
        ),
        "invalid ECS target",
    );
    reject(
        build(
            Path::new(FIXTURE),
            &Path::new(FIXTURE).join("new"),
            TARGET,
            "bad",
            "/no-socket",
        ),
        "outside",
    );
    assert_eq!(fs::read(existing).unwrap(), b"untouched");
}

#[test]
#[ignore = "requires a pinned local OCI runner with a containerd-backed Docker Unix socket"]
fn build_test_and_trace_real_manifests_through_synthetic_ecs() {
    let image = env::var("CONCIERGE_TEST_IMAGE").unwrap();
    let socket = env::var("CONCIERGE_TEST_SOCKET").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let out = temp.path().join("proof");
    let built = build(Path::new(FIXTURE), &out, TARGET, &image, &socket);
    assert!(built.status.success(), "{built:?}");
    let summary: Value = serde_json::from_slice(&built.stdout).unwrap();
    let pin = summary["proof_sha256"].as_str().unwrap();
    let at = summary["built_at"].as_u64().unwrap();
    let file = out.join("proof.json");
    let bytes = fs::read(&file).unwrap();
    assert_eq!(digest(&bytes), pin);
    let proof: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(proof["validation"]["recommended"], "b-good.json");
    assert_eq!(
        proof["candidate"]["package_lock_sha256"],
        digest(include_bytes!("../fixtures/update/b-good.json"))
    );
    let mut capture: Value =
        serde_json::from_str(include_str!("../../examples/ecs/capture.json")).unwrap();
    for snapshot in capture["snapshots"].as_array_mut().unwrap() {
        snapshot["at"] = json!(at + snapshot["at"].as_u64().unwrap() - 100);
        for task in snapshot["details"][0]["tasks"].as_array_mut().unwrap() {
            let image = &mut task["containers"][0]["imageDigest"];
            let role = if *image == format!("sha256:{}", "a".repeat(64)) {
                "baseline"
            } else {
                "candidate"
            };
            *image = proof[role]["manifest_sha256"].clone();
        }
    }
    let full = trace(&out, pin, &capture, at + 35);
    assert_eq!(full.status.code(), Some(3), "{full:?}");
    let result: Value = serde_json::from_slice(&full.stdout).unwrap();
    assert_eq!(result["status"], "reopened");
    assert_eq!(result["history"][1]["status"], "fixed");
    assert_eq!(result["history"][2]["status"], "unknown");
    assert_eq!(result["history"][3]["status"], "unknown");
    assert_eq!(result["recommended"], summary["candidate_manifest"]);
    capture["snapshots"].as_array_mut().unwrap().truncate(2);
    assert_eq!(trace(&out, pin, &capture, at + 10).status.code(), Some(0));
    for field in ["config_sha256", "package_lock_sha256"] {
        capture["snapshots"][1]["details"][0]["tasks"][0]["containers"][0]["imageDigest"] =
            proof["candidate"][field].clone();
        assert_eq!(trace(&out, pin, &capture, at + 10).status.code(), Some(4));
    }
    let mut forged = proof.clone();
    forged["candidate"]["manifest_sha256"] = json!(digest(b"other image"));
    let forged = serde_json::to_vec(&forged).unwrap();
    fs::write(&file, &forged).unwrap();
    reject(trace(&out, pin, &capture, at + 35), "pin mismatch");
    reject(
        trace(&out, &digest(&forged), &capture, at + 35),
        "manifest does not match",
    );
    fs::write(&file, bytes).unwrap();
    fs::rename(out.join("candidate.tar"), out.join("saved.tar")).unwrap();
    fs::rename(out.join("baseline.tar"), out.join("candidate.tar")).unwrap();
    fs::rename(out.join("saved.tar"), out.join("baseline.tar")).unwrap();
    reject(
        trace(&out, pin, &capture, at + 35),
        "archive digest mismatch",
    );
}

#[test]
#[ignore = "requires a pinned local OCI runner with a containerd-backed Docker Unix socket"]
fn final_image_failure_never_issues_a_proof() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("bundle");
    copy_fixture(&dir);
    // Pass in the validation sandbox, then fail only for the packaged candidate.
    let mut test = fs::OpenOptions::new()
        .append(true)
        .open(dir.join("source/test.cjs"))
        .unwrap();
    test.write_all(br#"
if (process.cwd() === '/opt/concierge' && require('concierge-fixture/package.json').version === '1.0.2') {
  process.exit(79);
}
"#).unwrap();
    let out = temp.path().join("proof");
    reject(
        build(
            &dir,
            &out,
            TARGET,
            &env::var("CONCIERGE_TEST_IMAGE").unwrap(),
            &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
        ),
        "candidate.tar: built image test failed",
    );
    assert!(!out.join("proof.json").exists());
}
