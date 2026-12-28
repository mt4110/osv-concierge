//! Review new direct dependencies at the same time as their architectural boundary.
use serde_json::Value;
use std::process::Command;

#[test]
fn workspace_keeps_io_out_of_core_and_the_cli_thin() {
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--offline",
            "--locked",
            "--no-deps",
            "--format-version",
            "1",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let graph: Value = serde_json::from_slice(&output.stdout).unwrap();
    for package in graph["packages"].as_array().unwrap() {
        let name = package["name"].as_str().unwrap();
        let allowed: &[&str] = match name {
            "concierge-core" => &["toml", "semver", "serde", "serde_json", "sha2"],
            "concierge-dist" => &["flate2", "serde_json", "sha2", "tar", "tempfile"],
            "concierge-local" => &[
                "concierge-core",
                "base64",
                "ed25519-dalek",
                "flate2",
                "getrandom",
                "zeroize",
                "rustix",
                "semver",
                "serde_json",
                "sha2",
                "tar",
                "zip",
                "tempfile",
            ],
            "osv-concierge" => &["concierge-core", "concierge-local", "serde", "serde_json"],
            _ => panic!("document the role of {name} in docs/architecture.md"),
        };
        for dependency in package["dependencies"].as_array().unwrap() {
            let target = dependency["name"].as_str().unwrap();
            // Test fixtures can use other libraries, but cannot reverse workspace edges.
            if dependency["kind"] == "dev" && dependency["path"].is_null() {
                continue;
            }
            assert!(
                allowed.contains(&target),
                "review {name} -> {target} against docs/architecture.md"
            );
        }
    }
}
