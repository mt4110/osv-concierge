//! Write only to a new directory. No Docker, AWS or application execution.
#[path = "support/rescan.rs"]
mod fixture;
use std::{env, fs, path::PathBuf};
fn main() {
    let mut args = env::args_os().skip(1);
    let summary = fs::read(args.next().expect("pass summary.json")).unwrap();
    let dir = PathBuf::from(args.next().expect("pass a new history directory"));
    let mut history = fixture::example(&serde_json::from_slice(&summary).unwrap(), &dir);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("--rollback")) {
        history["rounds"].as_array_mut().unwrap().pop();
        history["as_of"] = history["rounds"][5]["at"].clone();
    }
    fs::write(
        dir.join("history.json"),
        serde_json::to_vec_pretty(&history).unwrap(),
    )
    .unwrap();
    eprintln!("Synthetic OSV and ECS fixtures only. No production service was queried.");
}
