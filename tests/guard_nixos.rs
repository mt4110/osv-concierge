//! Replay only. The scanner must not require Nix, network or a mutable host store.
#![cfg(unix)]
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const CURRENT: &str = "/nix/store/00000000000000000000000000000000-nixos-system-private-host-26.11";
const OLD: &str = "/nix/store/11111111111111111111111111111111-nixos-system-other-host-25.11";
const NEW: &str = "/nix/store/22222222222222222222222222222222-server-1.0";
const PREVIOUS: &str = "/nix/store/33333333333333333333333333333333-server-1.0";
const NAR: &str = "sha256-fYWm3n1O9xD4FP0kos7cSXZ2cZiBtEvyFT3kUhIjnDo=";
const REV: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn inputs() -> (Value, Value) {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let capture = json!({
        "schema":1,"captured_at":time,"system":{"nixosVersion":"26.11","nixpkgsRevision":REV},
        "current":{"root":CURRENT,"generation":3,"requisites":format!("{CURRENT} {NEW}")},
        "old":{"root":OLD,"generation":2,"requisites":format!("{OLD} {PREVIOUS}")},
        "user":{"root":PREVIOUS,"generation":null,"requisites":PREVIOUS},
        "store":{
            (CURRENT):{"narHash":NAR,"references":[NEW]},
            (OLD):{"narHash":NAR,"references":[PREVIOUS]},
            (NEW):{"narHash":NAR,"references":[NEW]},
            (PREVIOUS):{"narHash":NAR,"references":[]}
        }
    });
    let feed = json!({
        "schema":1,"source_sha256":digest(b"advisories"),"checked_at":time,
        "advisories":[{"package":"server","versions":["1.0"],"id":"sample-1"}],
        "fixes":[{"id":"sample-1","store_path":NEW,"nar_hash":NAR,"nixpkgs_revision":REV,"evidence_sha256":digest(b"patch review")}]
    });
    (capture, feed)
}
fn scan(c: &Value, db: &Value, code: i32) -> Value {
    scan_review(c, db, None, code)
}
fn scan_review(c: &Value, db: &Value, review: Option<&Value>, code: i32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_osv-concierge"));
    cmd.current_dir(dir.path())
        .env_clear()
        .args(["guard", "--json"]);
    for (name, input) in [("closure", c), ("db", db)]
        .into_iter()
        .chain(review.map(|r| ("review", r)))
    {
        let bytes = input.to_string();
        fs::write(dir.path().join(name), &bytes).unwrap();
        cmd.arg(format!("--nix-{name}"))
            .arg(name)
            .arg(format!("--nix-{name}-sha256"))
            .arg(digest(bytes.as_bytes()));
    }
    let output = cmd.output().unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("/nix/store/") && !text.contains("private-host"));
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["exit_code"], code);
    v
}
#[test]
fn identical_versions_do_not_transfer_a_fix_across_outputs_or_roots() {
    let (mut c, db) = inputs();
    let v = scan(&c, &db, 4);
    assert_eq!(v["unique_paths"], 4);
    assert_eq!(v["coverage"], "partial");
    assert_eq!(v["items"][1]["findings"], json!([]));
    for (i, status) in ["fixed", "candidate", "candidate"].iter().enumerate() {
        assert_eq!(v["inventories"][i]["matches"][0]["status"], *status);
    }
    // Same path can belong to multiple scopes. Do not subtract old/user from current.
    c["store"][CURRENT]["references"] = json!([NEW, PREVIOUS]);
    c["current"]["requisites"] = json!(format!("{CURRENT} {NEW} {PREVIOUS}"));
    let v = scan(&c, &db, 3);
    assert_eq!(v["items"][1]["findings"].as_array().unwrap().len(), 1);
}
#[test]
fn stale_and_mismatched_proofs_never_clear_candidates() {
    let (mut c, mut db) = inputs();
    for field in ["nixpkgs_revision", "nar_hash", "store_path"] {
        let mut wrong = db.clone();
        wrong["fixes"][0][field] = match field {
            "nixpkgs_revision" => json!("b".repeat(40)),
            "nar_hash" => json!(NAR.replace("fY", "gY")),
            _ => json!(PREVIOUS),
        };
        assert_eq!(
            scan(&c, &wrong, 3)["inventories"][0]["matches"][0]["status"],
            "candidate"
        );
    }
    db["checked_at"] = json!(db["checked_at"].as_u64().unwrap() - 7 * 86400);
    c["captured_at"] = json!(c["captured_at"].as_u64().unwrap() - 86400);
    let v = scan(&c, &db, 3);
    assert_eq!(v["items"][0]["gap"], "nix_capture_stale");
    assert_eq!(v["items"][1]["gap"], "nix_db_stale");
    assert_eq!(v["inventories"][0]["matches"][0]["status"], "candidate");
}
#[test]
fn incomplete_or_contaminated_graphs_fail_before_matching() {
    let (c, db) = inputs();
    for (pointer, value) in [
        ("/current/requisites", json!(CURRENT)),
        (
            "/current/requisites",
            json!(format!("{CURRENT} {NEW} {NEW}")),
        ),
        ("/old/generation", json!(3)),
        ("/user/root", json!("../../escape")),
        ("/old/requisites", json!(format!("{OLD} {NEW}"))),
    ] {
        let mut bad = c.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert_eq!(scan(&bad, &db, 2)["inventories"], json!([]));
    }
    let mut bad = c.clone();
    bad["store"].as_object_mut().unwrap().remove(NEW);
    assert_eq!(
        scan(&bad, &db, 2)["items"][0]["gap"],
        "nix_closure_incomplete"
    );
    bad = c.clone();
    bad["old"] = Value::Null;
    assert_eq!(
        scan(&bad, &db, 2)["items"][0]["gap"],
        "nix_closure_incomplete"
    );
}
#[test]
fn pin_mismatch_and_mixed_scopes_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("snapshot"), inputs().0.to_string()).unwrap();
    for suffix in [
        vec![],
        vec!["--staged"],
        vec!["--nix-db", "feed"],
        vec!["--guest-id", "id"],
        vec!["--artifact", "test"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .current_dir(dir.path())
            .env_clear()
            .args([
                "guard",
                "--json",
                "--nix-closure",
                "snapshot",
                "--nix-closure-sha256",
                &digest(b"original"),
            ])
            .args(&suffix)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        if suffix.is_empty() {
            assert!(
                String::from_utf8(out.stdout)
                    .unwrap()
                    .contains("nix_digest_mismatch")
            );
        } else {
            assert!(!out.stderr.is_empty());
        }
    }
}

#[test]
fn unsupported_or_future_db_is_not_a_negative_scan() {
    let (mut c, mut db) = inputs();
    let mut bad = db.clone();
    bad["advisories"][0]["versions"] = json!([]);
    assert_eq!(scan(&c, &bad, 2)["advisories_evaluated"], false);
    db["checked_at"] = json!(u64::MAX);
    let result = scan(&c, &db, 4);
    assert_eq!(result["items"][1]["gap"], "nix_db_future");
    assert_eq!(result["advisories_evaluated"], false);
    c["captured_at"] = json!(u64::MAX);
    let result = scan(&c, &db, 4);
    assert_eq!(result["items"][0]["gap"], "nix_capture_future");
    assert_eq!(result["inventories"], json!([]));
}

mod anchore {
    use super::*;
    use concierge_core::{
        digest::artifact_id,
        guard::nixos::{
            Database,
            anchore::{GRYPE, Package, RECHECK, SYFT, Scan},
            inspect,
        },
    };

    fn bundle(c: &Value) -> Value {
        let pin = digest(c.to_string().as_bytes());
        let target = format!("nix-{}", &pin[7..]);
        let hash = "7d85a6de7d4ef710f814fd24a2cedc497676719881b44bf2153de45212239c3a";
        let package = json!({
            "name":"server","version":"1.0","id":"p","type":"nix","foundBy":"nix-cataloger",
            "locations":[{"path":NEW}],"metadataType":"nix-store-entry",
            "metadata":{"path":NEW,"outputHash":format!("sha256:{hash}")},
            "purl":format!("pkg:nix/server@1.0?outputhash=sha256%3A{hash}")
        });
        let config = json!({
            "db":{"auto-update":false,"validate-by-hash-on-start":true,"validate-age":true},
            "check-for-app-update":false,"externalSources":{"enable":false},
            "match":{"stock":{"using-cpes":true}},"only-fixed":false,"only-notfixed":false,
            "exclude":[],"vex-documents":[],"ignore":[]
        });
        let id = "CVE-2020-1234";
        json!({
            "schema":2,"closure_sha256":pin,"db_sha256":digest(b"archive"),
            "syft":{
                "descriptor":{"name":"syft","version":SYFT,"configuration":{"catalogers":{"used":["nix-cataloger"]}}},
                "source":{"type":"directory","name":target,"metadata":{"path":target}},
                "artifacts":[package]
            },
            "grype":{
                "descriptor":{"name":"grype","version":GRYPE,"configuration":config,
                    "db":{"status":{"schemaVersion":"v6.1.11","valid":true,"from":"manual import","built":"2020-01-01T00:00:00Z"}}},
                "source":{"type":"directory","target":target},
                "matches":[{"artifact":package,
                    "vulnerability":{"id":id,"namespace":"nvd:cpe","fix":{"state":"fixed"}},
                    "matchDetails":[{"type":"cpe-match","matcher":"stock-matcher","found":{"vulnerabilityID":id},
                        "searchedBy":{"namespace":"nvd:cpe","package":{"name":"server","version":"1.0"}}}]}]
            }
        })
    }

    #[test]
    fn offline_bundle_is_bound_to_the_graph_and_specific_artifact() {
        let (mut c, _) = inputs();
        let db = bundle(&c);
        let v = scan(&c, &db, 3);
        assert_eq!(v["inventories"][0]["matches"][0]["status"], "candidate");
        assert_eq!(v["anchore"]["unmatched_current_paths"], 1);
        for (pointer, value) in [
            ("/grype/source/target", json!("another")),
            ("/grype/matches/0/artifact/id", json!("foreign")),
            (
                "/grype/descriptor/configuration/db/auto-update",
                json!(true),
            ),
            ("/grype/descriptor/configuration/exclude", json!(["**"])),
            ("/grype/descriptor/db/status/valid", json!(false)),
            ("/syft/descriptor/version", json!("unknown")),
            (
                "/grype/matches/0/matchDetails/0/searchedBy/package/version",
                json!("2.0"),
            ),
        ] {
            let mut bad = db.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert_eq!(scan(&c, &bad, 2)["items"][1]["gap"], "nix_anchore_invalid");
        }
        c["store"][NEW]["narHash"] = json!(NAR.replace("fY", "gY"));
        for wrong in [db, bundle(&c)] {
            assert_eq!(
                scan(&c, &wrong, 2)["items"][1]["gap"],
                "nix_anchore_binding"
            );
        }
    }

    #[test]
    fn a_normalized_version_remains_visible_and_cannot_be_exempted() {
        let (c, _) = inputs();
        let mut db = bundle(&c);
        for key in ["/syft/artifacts/0", "/grype/matches/0/artifact"] {
            let pkg = db.pointer_mut(key).unwrap();
            pkg["version"] = json!("1");
            pkg["purl"] = json!(pkg["purl"].as_str().unwrap().replace("@1.0?", "@1?"));
        }
        db["grype"]["matches"][0]["matchDetails"][0]["searchedBy"]["package"]["version"] =
            json!("1");
        let v = scan(&c, &db, 3);
        assert_eq!(v["anchore"]["version_discrepancies"], 1);
        assert_eq!(
            v["inventories"][0]["matches"][0]["status"],
            "version_unverified"
        );
        let mut r = decisions();
        r["decisions"].as_array_mut().unwrap().truncate(1);
        r["scan_sha256"] = json!(digest(db.to_string().as_bytes()));
        let v = scan_review(&c, &db, Some(&r), 2);
        assert_eq!(v["items"][1]["gap"], "nix_review_invalid");
    }

    fn assess_at(now: u64, capture_age: u64, db_age: u64, review: &Value) -> Value {
        let (mut c, _) = inputs();
        c["captured_at"] = json!(now - capture_age);
        let raw = c.to_string();
        let records = review.to_string();
        let packages = [
            NEW,
            PREVIOUS,
            "/nix/store/44444444444444444444444444444444-other-1.0",
        ]
        .into_iter()
        .map(|path| Package {
            path: path.into(),
            nar: NAR.into(),
            name: "server".into(),
            version: "1.0".into(),
            version_exact: true,
            ids: ["CVE-2020-1234".into(), "CVE-2020-2345".into()].into(),
        })
        .collect();
        let s = Scan {
            closure_sha256: artifact_id(&[1; 32]),
            archive_sha256: digest(b"archive"),
            built: now - db_age,
            packages,
        };
        serde_json::to_value(inspect(
            Ok(([1; 32], raw.as_bytes())),
            Ok((
                [2; 32],
                Database::Anchore(&s, Some(([3; 32], records.as_bytes()))),
            )),
            now,
        ))
        .unwrap()
    }

    fn decisions() -> Value {
        let record = |id: &str, reason: &str| {
            json!({"id":id,"reason":reason,"store_path":NEW,"nar_hash":NAR,
            "nixpkgs_revision":REV,"evidence_sha256":digest(b"evidence")})
        };
        json!({"scan_sha256":artifact_id(&[2;32]),"decisions":[
            record("CVE-2020-1234","patched"), record("CVE-2020-2345","platform_mismatch")]})
    }

    #[test]
    fn decisions_are_current_only_and_expire_at_each_boundary() {
        let r = decisions();
        let now = RECHECK - 1;
        let v = assess_at(now, 86399, 5 * 86400 - 1, &r);
        assert_eq!(v["exit_code"], 4);
        assert_eq!(v["anchore"]["outside_closures"], 1);
        assert_eq!(v["inventories"][0]["matches"][0]["status"], "fixed");
        assert_eq!(
            v["inventories"][0]["matches"][1]["status"],
            "false_positive"
        );
        for i in [1, 2] {
            assert_eq!(v["inventories"][i]["matches"][0]["status"], "candidate");
        }
        for v in [
            assess_at(RECHECK, 0, 0, &r),
            assess_at(now, 86400, 0, &r),
            assess_at(now, 0, 5 * 86400, &r),
        ] {
            assert_eq!(v["exit_code"], 3);
            for i in [0, 1] {
                assert_eq!(v["inventories"][0]["matches"][i]["status"], "candidate");
            }
        }
    }

    #[test]
    fn foreign_or_conflicting_reviews_fail_before_any_exemption() {
        for (field, value) in [
            ("/scan_sha256", json!(digest(b"other"))),
            ("/decisions/1/store_path", json!(PREVIOUS)),
            ("/decisions/1/nar_hash", json!(NAR.replace("fY", "gY"))),
            ("/decisions/1/nixpkgs_revision", json!("b".repeat(40))),
            ("/decisions/1/id", json!("CVE-2020-1234")),
            ("/decisions/1/reason", json!("ignore")),
            ("/decisions/1/evidence_sha256", json!("missing")),
        ] {
            let mut r = decisions();
            *r.pointer_mut(field).unwrap() = value;
            let v = assess_at(RECHECK - 1, 0, 0, &r);
            assert_eq!(v["exit_code"], 2);
            assert_eq!(v["items"][1]["gap"], "nix_review_invalid");
            assert_eq!(v["inventories"][0]["matches"], json!([]));
        }
    }
}
