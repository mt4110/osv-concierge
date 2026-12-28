//! 64 + 2 + 1 observations on two successive synthetic DBs.
#[path = "rescan.rs"]
mod fixture;
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{fs, path::Path};

pub fn generate(summary: &Value, dest: &Path) {
    fs::create_dir(dest).unwrap();
    let source = dest.join("fixtures");
    let timeline = fixture::example(summary, &source);
    let t = summary["built_at"].as_u64().unwrap();
    for (batch, start, count) in [(1, 10, 64), (2, 74, 2), (3, 120, 1)] {
        let dir = dest.join(format!("batch-{batch}"));
        fs::create_dir(&dir).unwrap();
        let mut rounds = Vec::new();
        for i in 0..count {
            let idx = match (batch, i) {
                (1, 63) => 4,
                (1, _) => 1,
                (2, _) => 5,
                _ => 6,
            };
            let mut row = timeline["rounds"][idx].clone();
            let mut capture: Value = serde_json::from_slice(
                &fs::read(source.join(row["capture"].as_str().unwrap())).unwrap(),
            )
            .unwrap();
            let at = t + start + i;
            capture["snapshots"][0]["at"] = json!(at);
            let bytes = serde_json::to_vec(&capture).unwrap();
            let name = format!("capture-{i}.json");
            fs::write(dir.join(&name), &bytes).unwrap();
            row["capture"] = json!(name);
            row["capture_sha256"] = json!(digest(&bytes));
            row["at"] = json!(at);
            row["database"] = json!("database.zip");
            if batch == 3 {
                row["database_at"] = json!(t + 120);
            }
            rounds.push(row);
        }
        let h = json!({"schema":1,"max_age":30,"max_database_age":90,"rounds":rounds,"as_of":t+start+count-1});
        fs::write(
            dir.join("history.json"),
            serde_json::to_vec_pretty(&h).unwrap(),
        )
        .unwrap();
    }
}
