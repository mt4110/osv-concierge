//! End-to-end replay of synthetic ECS API responses. No credentials or SDK.
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

mod partial;

const CASE: &str = "examples/ecs/case.json";
const CAPTURE: &str = "examples/ecs/capture.json";

fn stable() -> Value {
    let mut capture: Value =
        serde_json::from_str(include_str!("../../examples/ecs/capture.json")).unwrap();
    capture["snapshots"] = json!([capture["snapshots"][1]]);
    capture
}

fn invoke(case: &str, capture: &str, input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(["replay", case, "--ecs", capture])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn check(out: Output, code: i32) -> Value {
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    for bytes in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(bytes);
        for secret in ["private-marker", "page-2", "task/prod/", "ecs-svc/"] {
            assert!(!text.contains(secret));
        }
    }
    if code == 2 {
        assert!(out.stdout.is_empty() && !out.stderr.is_empty());
        return Value::Null;
    }
    assert!(out.stderr.is_empty());
    serde_json::from_slice(&out.stdout).unwrap()
}

fn replay(capture: &Value, code: i32) -> Value {
    check(
        invoke(CASE, "-", &serde_json::to_vec(capture).unwrap()),
        code,
    )
}

fn unknown(capture: &Value, reason: &str) {
    let result = replay(capture, 4);
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["history"][0]["coverage_complete"], false);
    assert!(
        result["ecs"][0]["issues"]
            .as_array()
            .unwrap()
            .contains(&json!(reason)),
        "{result}"
    );
}

#[test]
fn full_timeline_keeps_reopening_after_incomplete_observations() {
    let result = check(invoke(CASE, CAPTURE, b""), 3);
    assert_eq!(result["status"], "reopened");
    let history = result["history"].as_array().unwrap();
    let states: Vec<_> = history
        .iter()
        .map(|event| event["status"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        ["pending", "fixed", "unknown", "unknown", "reopened"]
    );
    assert_eq!(history[0]["verified"], 1);
    assert_eq!(history[0]["affected"], 1);
    assert_eq!(history[1]["coverage_complete"], true);
    assert_eq!(history[2]["coverage_complete"], false);
    assert_eq!(history[4]["affected"], 1);
    assert_eq!(history[4]["coverage_complete"], false);
    assert_eq!(result["ecs"][1]["issues"], json!([]));
    assert_eq!(result["ecs"][4]["listed"], 1);
}

#[test]
fn fully_described_pages_match_even_with_sidecars_and_separate_batches() {
    let mut input = stable();
    let details = &mut input["snapshots"][0]["details"];
    let task = details[0]["tasks"].as_array_mut().unwrap().pop().unwrap();
    details
        .as_array_mut()
        .unwrap()
        .push(json!({"tasks":[task],"failures":[]}));
    details[0]["tasks"][0]["containers"].as_array_mut().unwrap().insert(0,
        json!({"name":"proxy","lastStatus":"RUNNING","imageDigest":format!("sha256:{}","a".repeat(64))}));
    let result = replay(&input, 0);
    assert_eq!(result["history"][0]["verified"], 2);
    assert_eq!(result["status"], "fixed");
}

#[test]
fn token_chain_and_id_sets_must_match_even_when_totals_look_right() {
    for (path, value) in [
        ("/pages/0/requestToken", json!("unexpected")),
        ("/pages/1/requestToken", json!("gap")),
        ("/pages/1/response/nextToken", json!("page-2")),
        ("/pages/0/response/nextToken", Value::Null),
    ] {
        let mut input = stable();
        *input["snapshots"][0].pointer_mut(path).unwrap() = value;
        unknown(&input, "incomplete_pages");
    }
    let mut input = stable();
    let pages = &mut input["snapshots"][0]["pages"];
    pages[1]["response"]["taskArns"] = pages[0]["response"]["taskArns"].clone();
    unknown(&input, "duplicate_listing");
    let mut input = stable();
    input["snapshots"][0]["pages"][0]["response"]["taskArns"][0] =
        json!("arn:aws:ecs:ap-northeast-1:123456789012:task/prod/11111111111111111111111111111111");
    unknown(&input, "task_set_mismatch");
}

#[test]
fn missing_responses_failures_and_unstable_service_do_not_close() {
    for (path, value, reason) in [
        ("/after", Value::Null, "service_incomplete"),
        ("/before/services", json!([]), "service_incomplete"),
        (
            "/before/failures",
            json!([{"reason":"private-marker"}]),
            "service_incomplete",
        ),
        (
            "/details/0/failures",
            json!([{"detail":"private-marker"}]),
            "task_failures",
        ),
        ("/details", json!([]), "task_set_mismatch"),
        ("/pages", json!([]), "incomplete_pages"),
        (
            "/after/services/0/deployments/0/id",
            json!("other"),
            "generation_changed",
        ),
        (
            "/before/services/0/deployments/0/rolloutState",
            json!("IN_PROGRESS"),
            "unstable_service",
        ),
        (
            "/after/services/0/runningCount",
            json!(3),
            "unstable_service",
        ),
        (
            "/before/services/0/pendingCount",
            json!(1),
            "unstable_service",
        ),
        (
            "/after/services/0/desiredCount",
            json!(3),
            "capacity_changed",
        ),
        (
            "/details/0/tasks/0/startedBy",
            json!("old"),
            "task_generation_mismatch",
        ),
        (
            "/details/0/tasks/0/lastStatus",
            json!("PENDING"),
            "task_not_running",
        ),
        (
            "/details/0/tasks/0/containers/0/lastStatus",
            json!("STOPPED"),
            "container_not_running",
        ),
    ] {
        let mut input = stable();
        *input["snapshots"][0].pointer_mut(path).unwrap() = value;
        unknown(&input, reason);
    }
}

#[test]
fn zero_replicas_are_not_a_fix() {
    let mut input = stable();
    let s = &mut input["snapshots"][0];
    for side in ["before", "after"] {
        let service = &mut s[side]["services"][0];
        for field in ["desiredCount", "runningCount"] {
            service[field] = json!(0);
            service["deployments"][0][field] = json!(0);
        }
    }
    s["pages"] = json!([{"requestToken":null,"response":{"taskArns":[]}}]);
    s["details"] = json!([]);
    unknown(&input, "zero_desired");
}

#[test]
fn scope_conflicts_and_duplicate_tasks_are_errors() {
    for (path, value) in [
        ("/serviceName", "private-marker"),
        ("/containerName", "other"),
        (
            "/clusterArn",
            "arn:aws:ecs:ap-northeast-1:123456789012:cluster/dev",
        ),
        ("/snapshots/0/before/services/0/serviceArn", "other"),
        ("/snapshots/0/after/services/0/clusterArn", "other"),
        ("/snapshots/0/details/0/tasks/0/group", "service:other"),
        ("/snapshots/0/details/0/tasks/0/clusterArn", "other"),
        (
            "/snapshots/0/details/0/tasks/0/taskArn",
            "arn:aws:ecs:us-east-1:999999999999:task/prod/11111111111111111111111111111111",
        ),
    ] {
        let mut input = stable();
        *input.pointer_mut(path).unwrap() = json!(value);
        replay(&input, 2);
    }
    let mut input = stable();
    let tasks = &mut input["snapshots"][0]["details"][0]["tasks"];
    tasks[1] = tasks[0].clone();
    replay(&input, 2);
}

#[test]
fn require_one_named_container_and_a_manifest_digest() {
    let mut input = stable();
    let container = &mut input["snapshots"][0]["details"][0]["tasks"][0]["containers"][0];
    container["image"] = json!("demo:latest");
    container.as_object_mut().unwrap().remove("imageDigest");
    unknown(&input, "missing_digest");
    let mut input = stable();
    input["snapshots"][0]["details"][0]["tasks"][0]["containers"][0]["name"] = json!("other");
    unknown(&input, "missing_container");
    let mut input = stable();
    let list = &mut input["snapshots"][0]["details"][0]["tasks"][0]["containers"];
    let duplicate = list[0].clone();
    list.as_array_mut().unwrap().push(duplicate);
    replay(&input, 2);
}

#[test]
fn replay_validates_time_and_unknown_artifacts() {
    let mut input = stable();
    input["snapshots"][0]["at"] = json!(136);
    replay(&input, 2);
    input["snapshots"][0]["at"] = json!(104);
    assert_eq!(replay(&input, 4)["observation_fresh"], false);
    input["snapshots"][0]["at"] = json!(105);
    assert_eq!(replay(&input, 0)["observation_fresh"], true);
    input["snapshots"][0]["details"][0]["tasks"][0]["containers"][0]["imageDigest"] =
        json!(format!("sha256:{}", "f".repeat(64)));
    assert_eq!(replay(&input, 4)["history"][0]["unverified"], 1);
    let duplicate = input["snapshots"][0].clone();
    input["snapshots"].as_array_mut().unwrap().push(duplicate);
    replay(&input, 2);
}

#[test]
fn reject_ambiguous_input_before_output() {
    let raw = include_str!("../../examples/ecs/capture.json").replacen(
        "\"schema\": 1",
        "\"schema\": 1, \"schema\": 1",
        1,
    );
    check(invoke(CASE, "-", raw.as_bytes()), 2);
    let mut case: Value =
        serde_json::from_str(include_str!("../../examples/ecs/case.json")).unwrap();
    case["observations"] = json!([{"at":90,"complete":false,"expected":2,"running":[]}]);
    check(invoke("-", CAPTURE, &serde_json::to_vec(&case).unwrap()), 2);
    check(invoke("-", "-", b""), 2);
}
