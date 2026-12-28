//! Generate synthetic ECS snapshots for the bundled proof fixtures only.
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{fs, path::Path};

pub fn example(summary: &Value, dest: &Path) -> Value {
    let kind = summary["kind"].as_str().unwrap();
    let (start, new, later): (&[u8], &[u8], &[u8]) = match kind {
        "rust" => (
            include_bytes!("../../tests/fixtures/runtime/cargo/crates.io-osv.zip"),
            include_bytes!("../../tests/fixtures/rescan/rust/new.zip"),
            include_bytes!("../../tests/fixtures/rescan/rust/later.zip"),
        ),
        "next" => (
            include_bytes!("../../tests/fixtures/automatic/npm/npm-osv.zip"),
            include_bytes!("../../tests/fixtures/rescan/next/new.zip"),
            include_bytes!("../../tests/fixtures/rescan/next/later.zip"),
        ),
        _ => panic!("unsupported demo kind"),
    };
    let t = summary["built_at"].as_u64().unwrap();
    let template: Value = serde_json::from_str(include_str!("../ecs/capture.json")).unwrap();
    let mut rounds = Vec::new();
    fs::create_dir(dest).unwrap();
    for (name, db) in [("start.zip", start), ("new.zip", new), ("later.zip", later)] {
        fs::write(dest.join(name), db).unwrap();
    }
    for (i, index) in [0usize, 0, 0, 2, 1, 4, 1].into_iter().enumerate() {
        let mut capture = template.clone();
        let mut snap = template["snapshots"][index].clone();
        let at = t + 10 * i as u64;
        snap["at"] = json!(at);
        for details in snap["details"].as_array_mut().unwrap() {
            for task in details["tasks"].as_array_mut().unwrap() {
                let id = &mut task["containers"][0]["imageDigest"];
                *id = summary[if *id == format!("sha256:{}", "a".repeat(64)) {
                    "baseline_manifest"
                } else {
                    "candidate_manifest"
                }]
                .clone();
            }
        }
        capture["snapshots"] = json!([snap]);
        let bytes = serde_json::to_vec(&capture).unwrap();
        let file = format!("ecs-{i}.json");
        fs::write(dest.join(&file), &bytes).unwrap();
        let (db, db_at, name) = match i {
            0 => (start, t, "start.zip"),
            6 => (later, t + 60, "later.zip"),
            _ => (new, t + 10, "new.zip"),
        };
        rounds.push(json!({"at":at,"capture":file,"capture_sha256":digest(&bytes),"database":name,"database_sha256":digest(db),"database_at":db_at}));
    }
    json!({"schema":1,"as_of":t+60,"max_age":30,"max_database_age":90,"rounds":rounds})
}
