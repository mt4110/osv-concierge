//! Produce a synthetic timeline solely for the bundled local demonstration.
use serde_json::{Value, json};
use std::{env, fs};

fn main() {
    let summary: Value = serde_json::from_slice(
        &fs::read(
            env::args_os()
                .nth(1)
                .expect("pass build-proof, build-remediation or build-release summary.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let release = summary.get("release");
    let built = release.unwrap_or(&summary)["built_at"].as_u64().unwrap();
    let mut capture: Value = serde_json::from_str(include_str!("ecs/capture.json")).unwrap();
    for snapshot in capture["snapshots"].as_array_mut().unwrap() {
        snapshot["at"] = json!(built + snapshot["at"].as_u64().unwrap() - 100);
        for batch in snapshot["details"].as_array_mut().unwrap() {
            for task in batch["tasks"].as_array_mut().unwrap() {
                let digest = &mut task["containers"][0]["imageDigest"];
                let key = if *digest == format!("sha256:{}", "a".repeat(64)) {
                    "baseline_manifest"
                } else {
                    "candidate_manifest"
                };
                if let Some(release) = release {
                    if key == "candidate_manifest" {
                        *digest = release["manifest_sha256"].clone()
                    }
                } else {
                    *digest = summary[key].clone()
                }
            }
        }
    }
    eprintln!("SYNTHETIC observations for the demo only. No ECS service was queried.");
    println!("{}", serde_json::to_string_pretty(&capture).unwrap());
}
