use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn fixture() -> Value {
    serde_json::from_str(include_str!("../examples/rollback.json")).unwrap()
}
fn run(case: &Value, code: i32) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(["replay", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(case).unwrap())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    if code == 2 {
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
        return Value::Null;
    }
    serde_json::from_slice(&out.stdout).unwrap()
}
fn fixed() -> Value {
    let mut v = fixture();
    v["observations"].as_array_mut().unwrap().truncate(2);
    v
}
#[test]
fn rollback_after_coverage_gap() {
    let out = run(&fixture(), 3);
    let states: Vec<_> = out["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["status"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["pending", "fixed", "unknown", "reopened"]);
    assert_eq!(out["status"], "reopened");
    assert_eq!(
        out["recommended"],
        fixture()["candidates"][0]["artifact"]["digest"]
    );
}
#[test]
fn only_fully_covered_and_fresh_counts() {
    let mut v = fixed();
    v["as_of"] = json!(140);
    assert_eq!(run(&v, 0)["status"], "fixed");
    v["as_of"] = json!(141);
    assert_eq!(run(&v, 4)["status"], "unknown");
    v["observations"] = json!([]);
    run(&v, 4);
}
#[test]
fn unverified_instances_do_not_close() {
    for (key, value) in [
        ("complete", json!(false)),
        ("expected", json!(3)),
        (
            "running",
            json!([
                {"instance":"one","digest":format!("sha256:{}", "f".repeat(64))},
                {"instance":"two","digest":format!("sha256:{}", "b".repeat(64))}
            ]),
        ),
    ] {
        let mut v = fixed();
        v["observations"][1][key] = value;
        run(&v, 4);
    }
    let mut v = fixed();
    v["observations"][1]["expected"] = json!(0);
    v["observations"][1]["running"] = json!([]);
    run(&v, 4);
}
#[test]
fn evidence_requirements() {
    for (path, value) in [
        ("/tests", json!("not_run")),
        ("/tests", json!("failed")),
        ("/artifact/complete", json!(false)),
        ("/artifact/database", json!("unrelated")),
        (
            "/artifact/report/results/0/packages/0/package/name",
            json!("another"),
        ),
    ] {
        let mut v = fixed();
        *v["candidates"][0].pointer_mut(path).unwrap() = value;
        assert!(run(&v, 4)["recommended"].is_null());
    }
}
#[test]
fn hidden_advisory_or_alias_does_not_clear() {
    let mut v = fixed();
    let path = "/candidates/0/artifact/report/results/0/packages/0";
    v.pointer_mut(path).unwrap()["package"]["version"] = json!("1.0.0");
    assert_eq!(run(&v, 3)["status"], "pending");
    let mut v = fixed();
    v.pointer_mut(path).unwrap()["vulnerabilities"] =
        json!([{"id":"OTHER","aliases":["CVE-2099-0001"]}]);
    assert_eq!(run(&v, 3)["status"], "pending");
}
#[test]
fn new_risk_blocks_recommendation() {
    let mut v = fixed();
    v["candidates"][0]["artifact"]["report"]["results"][0]["packages"][0]["vulnerabilities"] =
        json!([{"id":"NEW"}]);
    assert!(run(&v, 4)["recommended"].is_null());
}
#[test]
fn prefer_less_churn_independent_of_order() {
    let mut v = fixed();
    let candidates = v["candidates"].as_array_mut().unwrap();
    candidates[1]["tests"] = json!("passed");
    candidates[1]["artifact"]["report"]["results"][0]["packages"]
        .as_array_mut()
        .unwrap()
        .push(json!({"package":{"name":"extra","version":"1.0.0","ecosystem":"npm"}}));
    let expected = candidates[0]["artifact"]["digest"].clone();
    candidates.reverse();
    assert_eq!(run(&v, 0)["recommended"], expected);
}
#[test]
fn reject_inconsistent_cases() {
    for (path, value) in [
        ("/schema", json!(2)),
        ("/observations/1/at", json!(100)),
        ("/as_of", json!(109)),
        ("/advisory", json!("absent")),
        ("/baseline/digest", json!("latest")),
        ("/baseline/complete", json!(false)),
        (
            "/candidates/0/artifact/digest",
            fixture()["baseline"]["digest"].clone(),
        ),
        ("/baseline/report/results", json!([])),
        (
            "/baseline/report/results/0/packages/0/vulnerabilities",
            json!([]),
        ),
    ] {
        let mut v = fixed();
        *v.pointer_mut(path).unwrap() = value;
        run(&v, 2);
    }
}
#[test]
fn diff_real_scanner_output_in_both_directions() {
    for (a, b, code, key) in [
        ("1.0.0", "1.0.1", 0, "disappeared"),
        ("1.0.1", "1.0.0", 3, "appeared"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .args([
                "diff",
                &format!("examples/{a}.json"),
                &format!("examples/{b}.json"),
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code));
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result[key][0]["id"], "GHSA-demo-demo-demo");
    }
}

#[test]
fn duplicate_instance_cannot_prove_two_replicas() {
    let mut v = fixed();
    v["observations"][1]["running"][1]["instance"] = json!("task-1");
    run(&v, 2);
}

#[test]
fn partial_observation_with_affected_instance_is_actionable() {
    let mut v = fixture();
    v["observations"][3]["complete"] = json!(false);
    let out = run(&v, 3);
    assert_eq!(out["status"], "reopened");
    assert_eq!(out["history"][3]["coverage_complete"], false);
}
