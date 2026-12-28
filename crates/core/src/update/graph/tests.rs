use super::*;
use serde_json::{Value, json};
const BASE: &[u8] =
    include_bytes!("../../../../../tests/fixtures/graph/npm/source/package-lock.json");
const MANIFEST: &[u8] =
    include_bytes!("../../../../../tests/fixtures/graph/npm/source/package.json");
const CARGO: &str = include_str!("../../../../../tests/fixtures/graph/cargo/source/Cargo.lock");
const P: &str = "concierge-fixture";
const T: &str = "concierge-addon";
const CHILD: &str = "node_modules/concierge-addon";
const PARENT: &str = "node_modules/concierge-fixture";

fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}
fn resolve(base: &[u8], name: &str, v: &str) -> Option<Vec<u8>> {
    npm::resolve(
        base,
        MANIFEST,
        &Versions::from([(name.into(), v.into())]),
        |n| {
            Ok(match n {
                T => vec!["2.0.2".into()],
                "concierge-extra" => vec!["1.0.0".into()],
                _ => vec![],
            })
        },
        |n| {
            Ok(match n {
                P => include_bytes!(
                    "../../../../../tests/fixtures/graph/npm/npm/concierge-fixture/registry.json"
                )
                .to_vec(),
                T => include_bytes!(
                    "../../../../../tests/fixtures/graph/npm/npm/concierge-addon/registry.json"
                )
                .to_vec(),
                "concierge-extra" => include_bytes!(
                    "../../../../../tests/fixtures/graph/npm/npm/concierge-extra/registry.json"
                )
                .to_vec(),
                _ => panic!("unexpected package"),
            })
        },
    )
    .unwrap()
}

fn assess(base: &[u8], after: &[u8]) -> Assessment {
    compare(Kind::Next, base, after, &[T.into()]).unwrap()
}

#[test]
fn parent_unlocks_child_and_additional_dependency_ranks_lower() {
    assert!(resolve(BASE, T, "2.0.2").is_none());
    let small = assess(BASE, &resolve(BASE, P, "1.0.2").unwrap());
    let large = assess(BASE, &resolve(BASE, P, "1.1.0").unwrap());
    assert!(small.blockers.is_empty() && large.blockers.is_empty());
    assert_eq!(small.paths_after[T], [P, T]);
    assert_eq!(small.versions()[T], "2.0.2");
    assert_eq!(small.versions()[P], "1.0.2");
    assert!(small.rank < large.rank);
    assert!(
        large
            .changes
            .iter()
            .any(|c| c.package == P && c.added_edges == ["concierge-extra"])
    );
    let scripts = assess(BASE, &resolve(BASE, P, "1.0.1").unwrap());
    assert!(
        scripts
            .blockers
            .iter()
            .any(|s| s.contains("install script"))
    );
    assert!(
        scripts
            .changes
            .iter()
            .any(|c| c.warnings.contains(&"install script added".into()))
    );
}

#[test]
fn reuse_git_source_and_integrity_policy_for_same_version() {
    let mut data: Value = serde_json::from_slice(BASE).unwrap();
    data["packages"][CHILD]["integrity"] = json!("sha512-substitute");
    data["packages"][CHILD]["resolved"] = json!("https://other.invalid/changed.tgz");
    let risk = assess(BASE, &bytes(&data));
    for msg in [
        "integrity changed without a version change",
        "resolved source changed without a version change",
        "untrusted npm source",
    ] {
        assert!(risk.blockers.iter().any(|s| s.contains(msg)));
    }
}

#[test]
fn prune_orphan_but_reject_unrelated_and_root_drift() {
    let mut data: Value = serde_json::from_slice(BASE).unwrap();
    data["packages"][PARENT]["dependencies"]["old"] = json!("1.0.0");
    data["packages"]["node_modules/old"] = json!({"version":"1.0.0"});
    data["packages"]["node_modules/independent"] = json!({"version":"1.0.0"});
    let base = bytes(&data);
    let resolved = resolve(&base, P, "1.0.2").unwrap();
    let changes = assess(&base, &resolved);
    assert!(changes.blockers.is_empty());
    assert!(
        changes
            .changes
            .iter()
            .any(|c| c.package == "old" && c.after.is_none())
    );
    let mut update: Value = serde_json::from_slice(&resolved).unwrap();
    update["packages"]["node_modules/independent"]["version"] = json!("2.0.0");
    update["packages"][""]["dependencies"][P] = json!("*");
    let risk = assess(&base, &bytes(&update));
    assert!(risk.blockers.iter().any(|s| s.contains("outside affected")));
    assert!(risk.blockers.contains("root_or_lock_metadata_changed"));
}

#[test]
fn nested_resolution_scoped_to_parent_and_duplicate_unrelated_names() {
    let mut data: Value = serde_json::from_slice(BASE).unwrap();
    let nested = format!("{PARENT}/{CHILD}");
    data["packages"][&nested] = data["packages"]
        .as_object_mut()
        .unwrap()
        .remove(CHILD)
        .unwrap();
    for p in ["node_modules/x", "node_modules/x/node_modules/x"] {
        data["packages"][p] = json!({"version":"1.0.0"});
    }
    let base = bytes(&data);
    let after = resolve(&base, P, "1.0.2").unwrap();
    assert!(assess(&base, &after).blockers.is_empty());
    assert_eq!(
        installed(&after, Kind::Next, &[T.into()]).unwrap()[T].1,
        nested
    );
    data["packages"][CHILD] = data["packages"][&nested].clone();
    assert!(compare(Kind::Next, &bytes(&data), &after, &[T.into()]).is_err());
}

#[test]
fn missing_target_and_legacy_or_inconsistent_graph_are_not_clean() {
    let mut data: Value = serde_json::from_slice(BASE).unwrap();
    data["packages"].as_object_mut().unwrap().remove(CHILD);
    assert!(Graph::parse(&bytes(&data), Kind::Next).is_err());
    data["packages"][PARENT]["dependencies"] = json!({});
    assert!(compare(Kind::Next, BASE, &bytes(&data), &[T.into()]).is_err());
    data["lockfileVersion"] = json!(2);
    assert!(Graph::parse(&bytes(&data), Kind::Next).is_err());
    assert!(Graph::parse(b"[]", Kind::Next).is_err());
}

#[test]
fn cargo_rejects_checksum_substitution_registry_switch_and_downgrade() {
    let check = |s: &str| {
        compare(
            Kind::Rust,
            CARGO.as_bytes(),
            s.as_bytes(),
            &["hashbrown".into()],
        )
    };
    let swapped = CARGO.replace("841d1cc9", "141d1cc9");
    let risk = check(&swapped).unwrap();
    assert_eq!(
        risk.paths_before["hashbrown"],
        ["qa-cli", "indexmap", "hashbrown"]
    );
    assert!(
        risk.blockers
            .iter()
            .any(|s| s.contains("integrity changed without"))
    );
    assert!(check(&CARGO.replace("github.com", "untrusted.invalid")).is_err());
    assert!(
        check(&CARGO.replace("0.16.1", "0.16.0"))
            .unwrap()
            .blockers
            .iter()
            .any(|s| s.contains("downgrade"))
    );
}

#[test]
fn cargo_build_hooks_include_custom_paths_and_implicit_build_rs() {
    let inspect = |extra: &str, default| {
        crate_code(
            format!("[package]\nname='lib'\nversion='1.2.3'\n{extra}").as_bytes(),
            "lib",
            "1.2.3",
            default,
        )
        .unwrap()
    };
    assert_eq!(inspect("", true), (true, false));
    assert_eq!(inspect("build=false", true), (false, false));
    assert_eq!(
        inspect("build='src/custom.rs'\n[lib]\nproc-macro=true", false),
        (true, true)
    );
    assert!(crate_code(b"[package]\nname='other'", "lib", "1.2.3", false).is_err());
}
