#![cfg(unix)]
//! Read existing signed proof fixtures. No build command or private key.
#[path = "../examples/support/rescan.rs"]
mod fixture;
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn load(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

struct Demo {
    dir: tempfile::TempDir,
    signed: PathBuf,
    history: PathBuf,
    plan: PathBuf,
    pin: String,
    timeline: Value,
}
impl Demo {
    fn open(kind: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let signed = PathBuf::from(env::var("CONCIERGE_TEST_RESCAN_DIR").unwrap()).join(kind);
        let plan = PathBuf::from(env::var("CONCIERGE_TEST_RESCAN_INPUT").unwrap()).join(kind);
        let summary = load(signed.join("summary.json"));
        let history = dir.path().join("history");
        let timeline = fixture::example(&summary, &history);
        Self {
            dir,
            signed,
            history,
            plan,
            pin: summary["proof_sha256"].as_str().unwrap().into(),
            timeline,
        }
    }
    fn run(&self, name: &str, n: usize, plan: bool, code: i32) -> Value {
        let mut h = self.timeline.clone();
        h["rounds"].as_array_mut().unwrap().truncate(n);
        h["as_of"] = h["rounds"][n - 1]["at"].clone();
        fs::write(
            self.history.join("history.json"),
            serde_json::to_vec(&h).unwrap(),
        )
        .unwrap();
        let out = self.dir.path().join(name);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_osv-concierge"));
        cmd.arg("rescan-remediation")
            .arg(self.signed.join("proof"))
            .arg(&self.pin)
            .arg(self.signed.join("verify.pub"))
            .arg(&self.history)
            .arg(&out)
            .arg(env::var("CONCIERGE_TEST_SOCKET").unwrap());
        if plan {
            cmd.arg("--plan").arg(&self.plan);
        }
        let Output {
            status,
            stdout,
            stderr,
        } = cmd.output().unwrap();
        assert_eq!(
            status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&stderr)
        );
        if name == "bad-source" {
            assert!(String::from_utf8_lossy(&stderr).contains("not a signed source snapshot"));
        }
        if code == 2 {
            assert!(stdout.is_empty() && !out.exists());
            return Value::Null;
        }
        let report = load(out.join("report.json"));
        assert_eq!(report, serde_json::from_slice::<Value>(&stdout).unwrap());
        assert_eq!(report["report_signed"], false);
        for row in report["checks"].as_array().unwrap() {
            let db = row["database_sha256"].as_str().unwrap();
            for slot in ["baseline", "candidate"] {
                let scan = fs::read(out.join(format!("{}-{slot}.osv.json", &db[7..]))).unwrap();
                assert_eq!(row[slot]["scan_sha256"], digest(&scan));
            }
        }
        report
    }
}

fn replay(kind: &str) {
    let demo = Demo::open(kind);
    let lock = demo.plan.join("source").join(if kind == "rust" {
        "Cargo.lock"
    } else {
        "package-lock.json"
    });
    let original = fs::read(&lock).unwrap();
    let report = demo.run("rollback", 6, true, 3);
    let rows = report["checks"].as_array().unwrap();
    let states: Vec<_> = rows
        .iter()
        .flat_map(|r| r["issues"].as_array().unwrap())
        .filter(|i| i["advisory"] == "DEMO-rescan")
        .map(|i| i["state"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        ["new", "continuing", "unknown", "resolved", "reopened"]
    );
    assert_eq!(rows[3]["complete"], false);
    assert!(!rows[3]["coverage"]["issues"].as_array().unwrap().is_empty());
    assert_eq!(rows[4]["coverage"]["issues"], json!([]));
    let new = rows[1]["baseline"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "DEMO-rescan")
        .unwrap();
    assert_eq!(new["change"], "new");
    assert_eq!(new["runtime"]["execution"], "observed");
    let plan = &report["plans"]["baseline"];
    assert_eq!(plan["database_sha256"], rows[5]["database_sha256"]);
    assert_eq!(
        plan["manifest_sha256"],
        rows[5]["baseline"]["manifest_sha256"]
    );
    let best = &plan["candidates"][0];
    let bytes = fs::read(
        demo.dir
            .path()
            .join("rollback")
            .join(best["file"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(digest(&bytes), best["sha256"]);
    let later = demo.run("later", 7, true, 3);
    let finding = &later["checks"][6]["candidate"]["findings"][0];
    assert_eq!(finding["id"], "DEMO-later");
    assert_eq!(finding["change"], "new");
    assert!(later["plans"].get("baseline").is_none());
    if kind == "rust" {
        assert!(finding["runtime"].is_null());
    } else {
        assert_eq!(
            later["plans"]["candidate"]["candidates"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    assert_eq!(fs::read(&lock).unwrap(), original);
}

#[test]
#[ignore = "local scanner and saved Next.js runtime pair"]
fn next_history() {
    replay("next");
}

#[test]
#[ignore = "local scanner and saved Cargo runtime pair"]
fn rust_history() {
    replay("rust");
}

#[test]
#[ignore = "local scanner and saved Cargo runtime pair"]
fn no_source_required_unknown_freshness_and_tamper_rejection() {
    let mut demo = Demo::open("rust");
    let other = demo.dir.path().join("other");
    fs::create_dir(&other).unwrap();
    let source = other.join("source");
    fs::create_dir(&source).unwrap();
    for name in ["Cargo.toml", "Cargo.lock"] {
        fs::copy(demo.plan.join("source").join(name), source.join(name)).unwrap();
    }
    fs::write(source.join("unexpected.txt"), b"different snapshot").unwrap();
    demo.plan = other;
    demo.run("bad-source", 2, true, 2);
    demo.plan = demo.dir.path().join("missing");
    let clear = demo.run("fixed", 5, false, 0);
    assert_eq!(clear["status"], "clear");
    let detected = demo.run("active", 6, false, 3);
    assert_eq!(detected["plans"]["baseline"]["stage"], "source_required");
    demo.timeline["max_database_age"] = json!(1);
    let stale = demo.run("stale", 5, false, 4);
    assert_eq!(stale["checks"][4]["database_fresh"], false);
    assert_eq!(stale["status"], "unknown");
    demo.timeline["rounds"][0]["capture_sha256"] = json!(digest(b"wrong"));
    demo.run("bad-capture", 1, false, 2);
    demo.timeline["rounds"][0]["database_sha256"] = json!(digest(b"wrong"));
    demo.run("bad-db", 1, false, 2);
    demo.pin = digest(b"wrong");
    demo.run("bad-pin", 1, false, 2);
}
