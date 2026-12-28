//! In-memory contract tests. No filesystem reads or process execution at runtime.
use concierge_core::update::{Capture, Failure, Runner, ValidatedPlan};
#[path = "update_workflow/proof.rs"]
mod proof;
use serde_json::{Value, json};

const BASE: &[u8] = include_bytes!("../../../tests/fixtures/update/source/package-lock.json");
const PATCH: &[u8] = include_bytes!("../../../tests/fixtures/update/a-failing.json");
const AFFECTED: &[u8] = include_bytes!("../../../examples/1.0.0.json");
const CLEAN: &[u8] = include_bytes!("../../../examples/1.0.1.json");

fn capture(code: i32, stdout: &[u8]) -> Capture {
    Capture {
        code: Some(code),
        stdout: stdout.to_vec(),
        stderr: vec![],
        failure: None,
    }
}

struct Scripted {
    baseline: Capture,
    candidate: Capture,
    test_failure: Option<Failure>,
    calls: Vec<&'static str>,
}

impl Default for Scripted {
    fn default() -> Self {
        Self {
            baseline: capture(1, AFFECTED),
            candidate: capture(0, CLEAN),
            test_failure: None,
            calls: vec![],
        }
    }
}

impl Runner for Scripted {
    fn image(&self) -> &str {
        "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    }
    fn versions(&self) -> Result<String, String> {
        Ok("fixture".into())
    }
    fn scan(&mut self, db: &[u8], lock: &[u8]) -> Result<Capture, String> {
        assert_eq!(db, b"same-db");
        let capture_slot = if lock == BASE {
            self.calls.push("baseline scan");
            &mut self.baseline
        } else {
            assert_eq!(lock, PATCH);
            self.calls.push("patch scan");
            &mut self.candidate
        };
        Ok(std::mem::replace(capture_slot, capture(2, b"")))
    }
    fn test(
        &mut self,
        lock: &[u8],
        package: &str,
        version: &str,
    ) -> Result<(String, Capture), String> {
        assert_eq!(package, "concierge-fixture");
        let mut result = capture(0, b"private test output");
        if lock == BASE {
            assert_eq!(version, "1.0.0");
            self.calls.push("baseline test");
        } else {
            assert_eq!(lock, PATCH);
            assert_eq!(version, "1.0.1");
            self.calls.push("patch test");
            result.failure = self.test_failure;
        }
        Ok((concierge_core::digest::digest(lock), result))
    }
}

fn evaluate(runner: &mut Scripted) -> Result<Value, String> {
    let plan = ValidatedPlan::parse(br#"{"schema":1,"package":"concierge-fixture","advisory":"CVE-2099-0001","candidates":["patch.json"]}"#)?;
    let prepared = plan.prepare(BASE, |name| {
        assert_eq!(name, "patch.json");
        Ok(PATCH.to_vec())
    })?;
    let output = prepared.evaluate(runner, b"same-db")?;
    let report = serde_json::to_value(output).unwrap();
    assert!(!report.to_string().contains("private"));
    Ok(report)
}

#[test]
fn clean_scan_and_both_tests_are_required_in_order() {
    let mut runner = Scripted::default();
    let report = evaluate(&mut runner).unwrap();
    assert_eq!(
        runner.calls,
        ["baseline scan", "baseline test", "patch scan", "patch test"]
    );
    assert_eq!(report["recommended"], "patch.json");
}

#[test]
fn invalid_baseline_stops_before_running_tests() {
    let mut runner = Scripted {
        baseline: capture(0, AFFECTED),
        ..Scripted::default()
    };
    assert!(
        evaluate(&mut runner)
            .unwrap_err()
            .contains("baseline OSV scan")
    );
    assert_eq!(runner.calls, ["baseline scan"]);
}

#[test]
fn incomplete_scans_never_start_the_candidate_test() {
    let mut stderr = capture(0, CLEAN);
    stderr.stderr = b"private scanner error".to_vec();
    let mut limited = capture(0, CLEAN);
    limited.failure = Some(Failure::OutputLimit);
    for candidate in [
        stderr,
        limited,
        capture(1, CLEAN),
        capture(1, AFFECTED),
        capture(0, b"{}"),
    ] {
        let mut runner = Scripted {
            candidate,
            ..Scripted::default()
        };
        let report = evaluate(&mut runner).unwrap();
        assert!(report["recommended"].is_null());
        assert_eq!(
            report["candidates"][0]["blockers"],
            json!(["scan_failed_or_incomplete"])
        );
        assert_eq!(
            runner.calls,
            ["baseline scan", "baseline test", "patch scan"]
        );
    }
}

#[test]
fn new_advisory_blocks_even_if_the_target_disappeared() {
    let mut dirty: Value = serde_json::from_slice(CLEAN).unwrap();
    dirty["results"][0]["packages"][0]["vulnerabilities"] = json!([{"id":"OTHER"}]);
    let mut runner = Scripted {
        candidate: capture(1, &serde_json::to_vec(&dirty).unwrap()),
        ..Scripted::default()
    };
    let report = evaluate(&mut runner).unwrap();
    assert_eq!(
        report["candidates"][0]["blockers"],
        json!(["new_finding_coordinate"])
    );
    assert!(report["recommended"].is_null());
    assert!(!runner.calls.contains(&"patch test"));
}

#[test]
fn timeout_overrides_zero_exit() {
    let mut runner = Scripted {
        test_failure: Some(Failure::Timeout),
        ..Scripted::default()
    };
    let report = evaluate(&mut runner).unwrap();
    assert_eq!(report["candidates"][0]["test"]["status"], "timeout");
    assert!(report["recommended"].is_null());
}
