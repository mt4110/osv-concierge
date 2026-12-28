use super::*;
use concierge_core::{
    digest::digest,
    update::proof::{self, Image, Inputs},
};
use std::collections::BTreeMap;

const TARGET: &str = "arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api";
const ECS: &[u8] = include_bytes!("../../../../examples/ecs/capture.json");

fn inputs(runner: &mut Scripted) -> Result<Inputs, String> {
    ValidatedPlan::parse(br#"{"schema":1,"package":"concierge-fixture","advisory":"CVE-2099-0001","candidates":["patch.json"]}"#)?
        .prepare(BASE,|_|Ok(PATCH.to_vec()))?.for_build(runner,b"same-db")
}

fn record() -> Vec<u8> {
    inputs(&mut Scripted::default())
        .unwrap()
        .build(
            TARGET,
            None,
            None,
            |name, job| {
                let baseline = name == "baseline.tar";
                assert_eq!(job.lockfile, if baseline { BASE } else { PATCH });
                Ok(Image {
                    manifest_sha256: format!(
                        "sha256:{}",
                        if baseline { "a" } else { "b" }.repeat(64)
                    ),
                    config_sha256: digest(b"config"),
                    application_layer_sha256: digest(name.as_bytes()),
                    archive_sha256: digest(name.as_bytes()),
                    platform: "linux/arm64".into(),
                    input_sha256: job.input_sha256.into(),
                    source_sha256: digest(job.lockfile),
                    installed_sha256: None,
                    package_lock_sha256: digest(job.lockfile),
                    test_exit: 0,
                    test_stdout_sha256: digest(b"ok"),
                    test_stderr_sha256: digest(b""),
                })
            },
            || Ok(99),
        )
        .unwrap()
        .encode()
        .unwrap()
}

#[test]
fn failed_test_cannot_produce_build_inputs() {
    let mut runner = Scripted {
        test_failure: Some(Failure::Timeout),
        ..Scripted::default()
    };
    assert!(inputs(&mut runner).is_err());
}

#[test]
fn pin_checked_before_reading_archives() {
    let proof = record();
    assert!(
        proof::trace(&proof, &digest(b"unrelated"), ECS, 135, 30, |_, _| panic!(
            "read before authentication"
        ))
        .is_err()
    );
}

#[test]
fn separate_scope_and_observation_time_from_build_clock() {
    let bytes = record();
    let pin = digest(&bytes);
    let out = proof::trace(&bytes, &pin, ECS, 135, 30, |_, _| Ok(())).unwrap();
    let json = serde_json::to_value(out).unwrap();
    assert_eq!(json["status"], "reopened");
    assert_eq!(json["validation"]["recommended"], "patch.json");
    assert_eq!(json["recommended"], json["candidate"]["manifest_sha256"]);
    for (path, value) in [
        ("/containerName", json!("other")),
        ("/snapshots/0/at", json!(98)),
    ] {
        let mut capture: Value = serde_json::from_slice(ECS).unwrap();
        *capture.pointer_mut(path).unwrap() = value;
        assert!(
            proof::trace(
                &bytes,
                &pin,
                &serde_json::to_vec(&capture).unwrap(),
                135,
                30,
                |_, _| Ok(())
            )
            .is_err()
        );
    }
}

#[test]
fn inconsistent_evidence_is_rejected_even_if_repinned() {
    let original: Value = serde_json::from_slice(&record()).unwrap();
    for (field, value) in [
        (
            "/candidate/input_sha256",
            json!(digest(b"different source")),
        ),
        ("/candidate/package_lock_sha256", json!(digest(BASE))),
        ("/candidate/test_exit", json!(22)),
        ("/validation/recommended", json!("other.json")),
        ("/validation/candidates/0/test/status", json!("failed")),
        ("/validation/candidates/0/scan/exit_code", json!(1)),
        ("/validation/baseline/test/output/exit_code", json!(1)),
        ("/candidate_scan", original["baseline_scan"].clone()),
    ] {
        let mut bad = original.clone();
        *bad.pointer_mut(field).unwrap() = value;
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert!(
            proof::trace(&bytes, &digest(&bytes), ECS, 135, 30, |_, _| Ok(())).is_err(),
            "{field}"
        );
    }
}

#[test]
fn recheck_installed_tree_and_image_source() {
    let bytes = record();
    proof::trace(&bytes, &digest(&bytes), ECS, 135, 30, |name, expected| {
        let (lock, version) = if name == "baseline.tar" {
            (BASE, "1.0.0")
        } else {
            (PATCH, "1.0.1")
        };
        let path = "node_modules/concierge-fixture/package.json".to_string();
        let pkg =
            serde_json::to_vec(&json!({"name":"concierge-fixture","version":version})).unwrap();
        let mut tree = BTreeMap::from([(path.clone(), pkg.clone())]);
        let input = digest(lock);
        expected.verify(lock, &input, &tree)?;
        assert!(expected.verify(lock, &digest(b"different"), &tree).is_err());
        tree.insert("node_modules/extra/package.json".into(), pkg);
        assert!(expected.verify(lock, &input, &tree).is_err());
        let wrong = BTreeMap::from([(
            path,
            br#"{"name":"concierge-fixture","version":"9.9.9"}"#.to_vec(),
        )]);
        assert!(expected.verify(lock, &input, &wrong).is_err());
        assert!(expected.verify(lock, &input, &BTreeMap::new()).is_err());
        Ok(())
    })
    .unwrap();
}
