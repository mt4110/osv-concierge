use super::*;

#[test]
fn running_old_image_survives_individual_failures_and_generation_change() {
    let mut input = stable();
    let snapshot = &mut input["snapshots"][0];
    let batch = &mut snapshot["details"][0];
    let missing = batch["tasks"].as_array_mut().unwrap().pop().unwrap();
    batch["failures"] = json!([{"arn":missing["taskArn"],"reason":"private-marker"}]);
    let old = &mut batch["tasks"][0];
    old["containers"][0]["imageDigest"] = json!(format!("sha256:{}", "a".repeat(64)));
    old["desiredStatus"] = json!("STOPPED");
    snapshot["after"]["services"][0]["deployments"][0]["id"] = json!("next");
    let result = replay(&input, 3);
    assert_eq!(result["status"], "pending");
    assert_eq!(result["history"][0]["affected"], 1);
    assert_eq!(result["history"][0]["coverage_complete"], false);
    let issues = result["ecs"][0]["issues"].as_array().unwrap();
    for reason in [
        "task_failures",
        "generation_changed",
        "task_draining",
        "task_set_mismatch",
    ] {
        assert!(issues.contains(&json!(reason)));
    }
}

#[test]
fn absent_failure_arrays_and_secondary_deployments_are_incomplete() {
    let mut input = stable();
    input["snapshots"][0]["details"][0]
        .as_object_mut()
        .unwrap()
        .remove("failures");
    unknown(&input, "task_failures");
    let mut input = stable();
    let deployments = input["snapshots"][0]["before"]["services"][0]["deployments"]
        .as_array_mut()
        .unwrap();
    deployments.push(json!({"id":"older","status":"ACTIVE"}));
    unknown(&input, "unstable_service");
    let mut input = stable();
    input["snapshots"][0]["after"]["services"][0]["deployments"][0]
        .as_object_mut()
        .unwrap()
        .remove("rolloutState");
    unknown(&input, "unstable_service");
}

#[test]
fn missing_page_record_cannot_certify_the_first_page() {
    let mut input = stable();
    input["snapshots"][0]["pages"][0]
        .as_object_mut()
        .unwrap()
        .remove("requestToken");
    replay(&input, 2);
    let mut input = stable();
    input["snapshots"][0]["pages"][1]["response"]["NextToken"] = json!("private-marker");
    unknown(&input, "incomplete_pages");
}

#[test]
fn empty_capture_is_unknown() {
    let mut input = stable();
    input["snapshots"] = json!([]);
    let result = replay(&input, 4);
    assert_eq!(result["history"], json!([]));
    assert_eq!(result["status"], "unknown");
}
