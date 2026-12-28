use concierge_core::{
    digest::digest,
    release::{Evidence, Kind, valid_binary},
};
use serde_json::{Value, json};
const CAP: &[u8] = include_bytes!("../../../examples/ecs/capture.json");
fn proof() -> Evidence {
    let hash = digest(b"test");
    Evidence {
        schema: 2,
        kind: Kind::Rust,
        procedure: Kind::Rust.procedure().into(),
        service: "arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api".into(),
        built_at: 99,
        signer_sha256: hash.clone(),
        architecture: "arm64".into(),
        binary: "cli".into(),
        source_sha256: hash.clone(),
        lock_sha256: hash.clone(),
        dependencies_sha256: hash.clone(),
        tools_sha256: hash.clone(),
        validation_sha256: hash.clone(),
        build_sha256: hash.clone(),
        runtime_image: None,
        artifact_sha256: hash.clone(),
        files: 1,
        layer_sha256: hash.clone(),
        config_sha256: hash.clone(),
        manifest_sha256: format!("sha256:{}", "b".repeat(64)),
        archive_sha256: hash.clone(),
        smoke_sha256: hash,
    }
}
#[test]
fn identity_is_distinct_from_advisory_status() {
    let e = proof();
    let v = serde_json::to_value(e.trace(CAP, 135, 30).unwrap()).unwrap();
    let states: Vec<_> = v["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["status"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        ["different", "matched", "unknown", "unknown", "different"]
    );
    assert_eq!(e.trace(CAP, 161, 30).unwrap().status, "unknown");
    assert!(e.trace(CAP, 129, 30).is_err());
    assert!(e.trace(CAP, 135, 0).is_err());
    let mut e = e;
    e.built_at = 101;
    assert!(e.trace(CAP, 135, 30).is_err());
    e.built_at = 99;
    e.service.push('x');
    assert!(e.trace(CAP, 135, 30).is_err());
}
#[test]
fn reject_inconsistent_release_fields_and_identities() {
    let e = proof();
    let original = serde_json::to_vec(&e).unwrap();
    assert!(Evidence::open(&original, &digest(&original), &e.signer_sha256).is_ok());
    assert!(Evidence::open(&original, &digest(b"wrong"), &e.signer_sha256).is_err());
    assert!(Evidence::open(&original, &digest(&original), &digest(b"wrong")).is_err());
    for (field, value) in [
        ("schema", json!(1)),
        ("kind", json!("next")),
        ("files", json!(2)),
        ("artifact_sha256", json!("bad")),
        ("smoke_sha256", Value::Null),
        ("binary", json!("../other")),
        ("extra", json!("ignored")),
    ] {
        let mut v = serde_json::to_value(&e).unwrap();
        v[field] = value;
        let raw = serde_json::to_vec(&v).unwrap();
        assert!(
            Evidence::open(&raw, &digest(&raw), &e.signer_sha256).is_err(),
            "{field}"
        )
    }
    for name in ["", ".", "a/b", "--help", "name\n"] {
        assert!(!valid_binary(name))
    }
}
