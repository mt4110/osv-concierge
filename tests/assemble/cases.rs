use super::*;

#[test]
fn reproduces_the_original_case() {
    let out = assemble(EXAMPLE);
    assert!(out.status.success(), "{out:?}");
    let expected = cli()
        .args(["replay", "examples/rollback.json"])
        .output()
        .unwrap();
    let actual = replay(&out.stdout);
    assert_eq!(actual.status.code(), Some(3));
    assert_eq!(actual.status, expected.status);
    assert_eq!(actual.stdout, expected.stdout);
}

#[test]
fn detects_modified_file() {
    let bundle = Bundle::new();
    fs::write(bundle.file("scan-baseline.json"), b"token-not-for-output").unwrap();
    rejected(&bundle, "baseline scan: SHA-256 mismatch");
}

#[test]
fn rejects_wrong_test_target() {
    let bundle = Bundle::new();
    bundle.edit("manifest.json", |v| {
        v["candidates"][0]["test"] = v["candidates"][1]["test"].clone();
    });
    rejected(&bundle, "candidate 1 test: artifact digest mismatch");
}

#[test]
fn separates_missing_test_from_a_pass() {
    let bundle = Bundle::new();
    bundle.edit_evidence("test-candidate-1.json", "/candidates/0/test", |v| {
        v.as_object_mut().unwrap().remove("at");
    });
    rejected(&bundle, "candidate 1 test: invalid JSON schema");
    bundle.edit_evidence("test-candidate-1.json", "/candidates/0/test", |v| {
        v["at"] = Value::Null;
    });
    rejected(&bundle, "candidate 1 test: invalid timestamp");
    bundle.edit_evidence("test-candidate-1.json", "/candidates/0/test", |v| {
        v["result"] = json!("not_run");
    });
    let out = assemble(&bundle.0);
    assert!(out.status.success(), "{out:?}");
    let result: Value = serde_json::from_slice(&replay(&out.stdout).stdout).unwrap();
    assert!(result["recommended"].is_null());
    assert_eq!(result["history"][1]["status"], "unknown");
}

#[test]
fn rejects_different_evidence_conditions() {
    for key in ["service", "scope", "database", "scanner_version"] {
        let bundle = Bundle::new();
        bundle.edit_evidence("scan-candidate-1.json", "/candidates/0/scan", |v| {
            v[key] = json!("token-not-for-output")
        });
        rejected(&bundle, "candidate 1 scan");
    }
    let bundle = Bundle::new();
    bundle.edit_evidence("test-candidate-2.json", "/candidates/1/test", |v| {
        v["definition_digest"] = json!(format!("sha256:{}", "f".repeat(64)));
    });
    rejected(&bundle, "test definition mismatch");
    let bundle = Bundle::new();
    bundle.edit_evidence("history.json", "/observations", |v| {
        v["service"] = json!("other")
    });
    rejected(&bundle, "observations: service mismatch");
}

#[test]
fn rejects_malformed_and_duplicate_keys_including_osv_metadata() {
    let bundle = Bundle::new();
    bundle.replace_evidence(
        "test-candidate-1.json",
        b"{ token-not-for-output",
        "/candidates/0/test",
    );
    rejected(&bundle, "candidate 1 test: invalid JSON");
    let bytes = fs::read_to_string(bundle.file("scan-baseline.json")).unwrap();
    let duplicated = bytes.replacen(
        "\"report\": {",
        r#""report": {"metadata":{"token-not-for-output":1,"token-not-\u0066or-output":2},"#,
        1,
    );
    assert_ne!(bytes, duplicated);
    bundle.replace_evidence(
        "scan-baseline.json",
        duplicated.as_bytes(),
        "/baseline/scan",
    );
    rejected(&bundle, "baseline scan: duplicate JSON key");
}

#[test]
fn rejects_duplicate_instance_and_conflicting_times() {
    let bundle = Bundle::new();
    bundle.edit_evidence("history.json", "/observations", |v| {
        v["observations"][1]["running"][1]["instance"] =
            v["observations"][1]["running"][0]["instance"].clone();
    });
    rejected(&bundle, "duplicate instance");
    for (time, reason) in [
        (100, None),
        (101, Some("observation precedes")),
        (136, Some("invalid timestamp")),
    ] {
        let bundle = Bundle::new();
        bundle.edit_evidence("test-candidate-1.json", "/candidates/0/test", |v| {
            v["at"] = json!(time)
        });
        if let Some(reason) = reason {
            rejected(&bundle, reason);
        } else {
            assert!(assemble(&bundle.0).status.success());
        }
    }
}

#[test]
fn passes_through_incomplete_and_unidentified_observations() {
    let bundle = Bundle::new();
    for unknown in [false, true] {
        bundle.edit_evidence("history.json", "/observations", |v| {
            v["observations"].as_array_mut().unwrap().truncate(2);
            v["observations"][1]["complete"] = json!(unknown);
            if unknown {
                v["observations"][1]["running"][1]["digest"] =
                    json!(format!("sha256:{}", "f".repeat(64)));
            }
        });
        let out = assemble(&bundle.0);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(replay(&out.stdout).status.code(), Some(4));
    }
}

#[test]
fn rejects_paths_links_and_special_files() {
    let bundle = Bundle::new();
    for path in [
        "/etc/passwd",
        "../outside.json",
        "sub/scan.json",
        "sub\\scan.json",
        "..",
    ] {
        bundle.edit("manifest.json", |v| {
            v["baseline"]["scan"]["file"] = json!(path)
        });
        rejected(&bundle, "baseline scan: invalid file name");
    }
    bundle.edit("manifest.json", |v| {
        v["baseline"]["scan"]["file"] = json!("other.json")
    });
    symlink(bundle.file("scan-baseline.json"), bundle.file("other.json")).unwrap();
    rejected(
        &bundle,
        "baseline scan: expected a regular file with one link",
    );
    bundle.edit("manifest.json", |v| {
        v["baseline"]["scan"]["file"] = json!("hard.json")
    });
    fs::hard_link(bundle.file("scan-baseline.json"), bundle.file("hard.json")).unwrap();
    rejected(
        &bundle,
        "baseline scan: expected a regular file with one link",
    );
    bundle.edit("manifest.json", |v| {
        v["baseline"]["scan"]["file"] = json!("socket.json")
    });
    let _socket = std::os::unix::net::UnixListener::bind(bundle.file("socket.json")).unwrap();
    rejected(
        &bundle,
        "baseline scan: expected a regular file with one link",
    );
}

#[test]
fn rejects_symlink_manifest() {
    let bundle = Bundle::new();
    let original = bundle.file("original.json");
    fs::rename(bundle.file("manifest.json"), &original).unwrap();
    symlink(original, bundle.file("manifest.json")).unwrap();
    rejected(&bundle, "manifest: expected a regular file with one link");
}

#[test]
fn bounds_the_aggregate_input() {
    let bundle = Bundle::new();
    for (name, pointer) in [
        ("scan-baseline.json", "/baseline/scan"),
        ("scan-candidate-1.json", "/candidates/0/scan"),
    ] {
        let mut data = fs::read(bundle.file(name)).unwrap();
        data.resize(LIMIT as usize / 2, b' ');
        bundle.replace_evidence(name, &data, pointer);
    }
    rejected(&bundle, "input exceeds 16 MiB total");
}
