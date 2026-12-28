//! ECS only supplies observations. The resulting decisions must match ordinary replay.
use concierge_core::{ecs, replay};
use serde_json::{Value, json};

const CASE: &[u8] = include_bytes!("../../../examples/ecs/case.json");
const CAPTURE: &[u8] = include_bytes!("../../../examples/ecs/capture.json");

#[test]
fn matches_equivalent_schema_one_history() {
    let mut input: Value = serde_json::from_slice(CASE).unwrap();
    let old = input["baseline"]["digest"].clone();
    let new = input["candidates"][0]["artifact"]["digest"].clone();
    input["observations"] = json!([
        {"at":100,"expected":2,"complete":true,"running":[{"instance":"a","digest":old},{"instance":"b","digest":new}]},
        {"at":110,"expected":2,"complete":true,"running":[{"instance":"a","digest":new},{"instance":"b","digest":new}]},
        {"at":115,"expected":2,"complete":false,"running":[{"instance":"a","digest":new},{"instance":"b","digest":new}]},
        {"at":120,"expected":2,"complete":false,"running":[{"instance":"a","digest":new}]},
        {"at":130,"expected":2,"complete":false,"running":[{"instance":"b","digest":old}]}
    ]);
    let ordinary = replay::replay(&serde_json::from_value(input).unwrap()).unwrap();
    let ecs = ecs::replay_saved(CASE, CAPTURE).unwrap();
    assert_eq!(
        serde_json::to_value(ecs.replay).unwrap(),
        serde_json::to_value(ordinary).unwrap()
    );
}
