#![cfg(unix)]
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};

const CLI: &str = env!("CARGO_BIN_EXE_osv-concierge");
const SERVICE: &str = "arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api";

fn success(out: Output) -> Value {
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}
fn rejected(out: Output) {
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
}
fn build(kind: &str, input: &Path, dir: &Path) -> Output {
    success(
        Command::new(CLI)
            .arg("keygen")
            .arg(dir.join("keys"))
            .output()
            .unwrap(),
    );
    let mut cmd = Command::new(CLI);
    cmd.args(["build-remediation", kind])
        .arg(input)
        .arg(env::var("CONCIERGE_TEST_IMAGE").unwrap())
        .arg(SERVICE)
        .arg(dir.join("proof"))
        .arg(dir.join("keys/signing.key"));
    if kind == "rust" {
        cmd.arg("qa-cli");
    }
    cmd.arg(env::var("CONCIERGE_TEST_SOCKET").unwrap())
        .output()
        .unwrap()
}

#[test]
#[ignore = "local pinned Docker image, cached itoa versions and musl toolchain"]
fn real_rust_update_replay_and_substitutions() {
    exercise("rust", Path::new("tests/fixtures/remediation"), false)
}

#[test]
#[ignore = "local pinned Rust image with cached itoa versions"]
fn rust_review_checks_loopback_and_keeps_a_failed_candidate_on_hold() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle");
    copy(Path::new("tests/fixtures/remediation"), &bundle);
    let tests = bundle.join("source/tests");
    fs::create_dir(&tests).unwrap();
    let fixture = tests.join("loopback.rs");
    let loopback = r#"
        #[test]
        fn loopback() {
            use std::net::{TcpListener, TcpStream};
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            assert!(listener.accept().unwrap().1.ip().is_loopback());
        }

        #[test]
        fn orphan_is_reaped() {
            use std::{path::Path, process::Command, thread::sleep, time::{Duration, Instant}};
            let child = Command::new("/bin/sh")
                .args(["-ec", "sleep 0.1 </dev/null >/dev/null 2>&1 & echo $!"])
                .output().unwrap();
            assert!(child.status.success());
            let pid: u32 = String::from_utf8(child.stdout).unwrap().trim().parse().unwrap();
            let process = format!("/proc/{pid}");
            let deadline = Instant::now() + Duration::from_secs(3);
            while Path::new(&process).exists() {
                assert!(Instant::now() < deadline, "orphaned test child was not reaped");
                sleep(Duration::from_millis(20));
            }
        }
    "#;
    fs::write(&fixture, loopback).unwrap();
    let invoke = || {
        Command::new(CLI)
            .args(["review-update", "rust"])
            .arg(&bundle)
            .arg("--socket")
            .arg(env::var("CONCIERGE_TEST_SOCKET").unwrap())
            .arg("--test-image")
            .arg(env::var("CONCIERGE_TEST_RUST_IMAGE").unwrap())
            .output()
            .unwrap()
    };
    let result = success(invoke());
    assert_eq!(result["decision"], "recommend");
    assert!(
        result["validation"]["tool_versions"]
            .as_str()
            .unwrap()
            .starts_with("osv-concierge-native/")
    );
    assert_eq!(result["test_environment"]["kind"], "docker_loopback");
    assert_eq!(result["test_diagnostics"].as_array().unwrap().len(), 2);
    for test in result["test_diagnostics"].as_array().unwrap() {
        assert_eq!(test["loopback_verified"], true);
        assert!(test["counts"]["passed"].as_u64().unwrap() >= 2);
    }

    let regression = r#"
        #[test]
        fn candidate_regression() {
            assert!(!include_str!("../Cargo.lock").contains("version = \"1.0.19\""));
        }
    "#;
    fs::write(&fixture, format!("{loopback}{regression}")).unwrap();
    let out = invoke();
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["decision"], "hold");
    assert_eq!(result["test_diagnostics"][0]["reason"], "passed");
    assert_eq!(result["test_diagnostics"][1]["reason"], "tests_failed");
    assert_eq!(
        result["test_diagnostics"][1]["failed_tests"],
        json!(["candidate_regression"])
    );
    assert_eq!(
        result["validation"]["candidates"][0]["blockers"],
        json!(["candidate_test_not_passed"])
    );
    assert!(
        !fs::read_to_string(bundle.join("source/Cargo.lock"))
            .unwrap()
            .contains("version = \"1.0.19\"")
    );
}

#[test]
#[ignore = "local scanner and cached itoa + ryu versions, musl"]
fn automatic_cargo_pair() {
    exercise("rust", Path::new("tests/fixtures/automatic/cargo"), true)
}

#[test]
#[ignore = "trusted two-package Next.js fixture with local registry and runner"]
fn automatic_next_pair() {
    exercise(
        "next",
        Path::new(&env::var("CONCIERGE_TEST_AUTO_NEXT").unwrap()),
        true,
    )
}

#[test]
#[ignore = "offline scanner, cached indexmap and hashbrown, musl"]
fn graph_cargo_pair() {
    exercise("rust", Path::new("tests/fixtures/graph/cargo"), true)
}

#[test]
#[ignore = "Next.js app with graph fixture and standalone tracing"]
fn graph_next_pair() {
    exercise(
        "next",
        Path::new(&env::var("CONCIERGE_TEST_GRAPH_NEXT").unwrap()),
        true,
    )
}

fn preview(input: &Path, kind: &str, out: &Path) -> Output {
    Command::new(CLI)
        .args(["plan-remediation", kind])
        .arg(input)
        .arg(env::var("CONCIERGE_TEST_IMAGE").unwrap())
        .arg(out)
        .arg(env::var("CONCIERGE_TEST_SOCKET").unwrap())
        .output()
        .unwrap()
}

fn check_npm_graph(plan: &Value) {
    let trials = plan["generation"]["graph"]["trials"].as_array().unwrap();
    let by_version = |v: &str| {
        trials
            .iter()
            .find(|t| t["requested"]["concierge-fixture"] == v)
            .unwrap()
    };
    assert_eq!(by_version("1.0.1")["rejection"], "policy_blocked");
    assert_eq!(by_version("1.0.2")["candidate"], "auto-01.json");
    assert_eq!(by_version("1.1.0")["candidate"], "auto-02.json");
    assert_eq!(by_version("1.1.0")["assessment"]["rank"][1], 1);
    assert_eq!(
        by_version("1.0.2")["assessment"]["paths_after"]["concierge-addon"],
        json!(["concierge-fixture", "concierge-addon"])
    );
}

#[test]
#[ignore = "local pinned scanner, offline graph fixture"]
fn graph_npm_preview() {
    let dir = tempfile::tempdir().unwrap();
    let plan = success(preview(
        Path::new("tests/fixtures/graph/npm"),
        "next",
        &dir.path().join("plans"),
    ));
    check_npm_graph(&plan);
}

#[test]
#[ignore = "pinned scanner, musl and matching LLVM tools"]
fn runtime_rust_pair() {
    measured(
        "rust",
        Path::new("tests/fixtures/runtime/cargo"),
        true,
        Some("observed"),
    );
}

#[test]
#[ignore = "pinned scanner, musl and matching LLVM tools"]
fn runtime_unexercised_branch_still_needs_a_fix() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("app");
    copy(Path::new("tests/fixtures/runtime/cargo"), &dir);
    fs::write(
        dir.join("source/src/main.rs"),
        r#"fn main() {
        if std::env::args().nth(1).as_deref()==Some("--version") {
            println!("qa-cli 1");
        } else {
            let m=indexmap::IndexMap::from([("version",1)]);
            println!("{}",m["version"]);
        }
    }"#,
    )
    .unwrap();
    measured("rust", &dir, true, Some("not_observed"));
}

#[test]
#[ignore = "Next.js runtime fixture with both JS and JSON targets"]
fn runtime_next_pair() {
    measured(
        "next",
        Path::new(&env::var("CONCIERGE_TEST_RUNTIME_NEXT").unwrap()),
        true,
        Some("observed"),
    );
}

fn exercise(kind: &str, input: &Path, auto: bool) {
    measured(kind, input, auto, None)
}

fn measured(kind: &str, input: &Path, auto: bool, runtime: Option<&str>) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let lock = input.join(if kind == "rust" {
        "source/Cargo.lock"
    } else {
        "source/package-lock.json"
    });
    let original = fs::read(&lock).unwrap();
    let plans = dir.join("plans");
    let plan = auto.then(|| success(preview(input, kind, &plans)));
    let summary = success(build(kind, input, dir));
    assert_eq!(fs::read(&lock).unwrap(), original);
    if let Some(plan) = plan {
        let graph = plan["generation"]["graph"].is_object();
        assert_eq!(
            summary["schema"],
            if runtime.is_some() {
                6
            } else if graph {
                5
            } else {
                4
            }
        );
        if let Some(expected) = runtime {
            for slot in ["baseline", "candidate"] {
                let p = &summary["runtime"][slot];
                assert_eq!(p["manifest_sha256"], summary[format!("{slot}_manifest")]);
                let name = if kind == "rust" {
                    "hashbrown"
                } else {
                    "concierge-fixture"
                };
                let target = &p["packages"][name];
                assert_eq!(target["execution"], expected);
                assert_eq!(
                    target["inclusion"],
                    if expected == "observed" {
                        "present"
                    } else {
                        "coverage_map_only"
                    }
                );
                assert_eq!(target["hit"].as_u64().unwrap() > 0, expected == "observed");
                if kind == "next" {
                    assert_eq!(p["packages"]["concierge-addon"]["execution"], "unknown");
                    assert_eq!(p["packages"]["concierge-addon"]["inclusion"], "present");
                }
            }
        } else {
            assert!(summary.get("runtime").is_none());
        }
        assert_eq!(summary["generation"], plan["generation"]);
        assert_eq!(
            summary["generation"]["findings"].as_object().unwrap().len(),
            if graph && (kind == "rust" || runtime.is_none()) {
                1
            } else {
                2
            }
        );
        assert_eq!(
            summary["recommended_versions"].as_object().unwrap().len(),
            2
        );
        let pick = summary["validation"]["recommended"].as_str().unwrap();
        assert_eq!(
            fs::read(plans.join(pick)).unwrap(),
            fs::read(dir.join("proof/candidate.lock")).unwrap()
        );
        assert!(!input.join(pick).exists());
        assert!(!plans.join("proof.sig").exists());
        if graph {
            let trials = plan["generation"]["graph"]["trials"].as_array().unwrap();
            let selected = trials.iter().find(|t| t["candidate"] == pick).unwrap();
            assert_eq!(
                selected["assessment"]["changes"].as_array().unwrap().len(),
                2
            );
            if kind == "rust" {
                assert!(
                    trials
                        .iter()
                        .any(|t| t["introduced"]["indexmap"] == json!(["DEMO-indexmap"]))
                );
                assert_eq!(
                    selected["assessment"]["paths_after"]["hashbrown"],
                    json!(["qa-cli", "indexmap", "hashbrown"])
                );
                assert_eq!(summary["recommended_versions"]["indexmap"], "2.14.2");
            } else {
                if runtime.is_none() {
                    check_npm_graph(&plan);
                }
                assert_eq!(
                    summary["recommended_versions"],
                    json!({"concierge-addon":"2.0.2","concierge-fixture":"1.0.2"})
                );
            }
        } else if kind == "rust" {
            assert_eq!(
                summary["recommended_versions"],
                json!({"itoa":"1.0.19","ryu":"1.0.23"})
            );
        } else {
            assert_eq!(
                summary["recommended_versions"],
                json!({"concierge-addon":"2.0.2","concierge-fixture":"1.0.2"})
            );
        }
    } else {
        assert_eq!(summary["schema"], 3);
        assert_eq!(summary["validation"]["recommended"], "candidate.lock");
    }
    let p = dir.join("proof");
    let pin = summary["proof_sha256"].as_str().unwrap();
    let key = dir.join("keys/verify.pub");
    let verify = |hash: &str| {
        Command::new(CLI)
            .env_clear()
            .arg("verify-remediation")
            .arg(&p)
            .arg(hash)
            .arg(&key)
            .output()
            .unwrap()
    };
    assert_eq!(success(verify(pin))["signature"], "verified");
    rejected(verify(&digest(b"wrong pin")));
    let t = summary["built_at"].as_u64().unwrap();
    let cap = dir.join("capture.json");
    let mut capture: Value =
        serde_json::from_str(include_str!("../examples/ecs/capture.json")).unwrap();
    for s in capture["snapshots"].as_array_mut().unwrap() {
        s["at"] = json!(s["at"].as_u64().unwrap() + t - 100);
        for batch in s["details"].as_array_mut().unwrap() {
            for task in batch["tasks"].as_array_mut().unwrap() {
                let id = &mut task["containers"][0]["imageDigest"];
                *id = summary[if *id == format!("sha256:{}", "a".repeat(64)) {
                    "baseline_manifest"
                } else {
                    "candidate_manifest"
                }]
                .clone();
            }
        }
    }
    let trace = |data: &Value, at: u64| {
        fs::write(&cap, serde_json::to_vec(data).unwrap()).unwrap();
        Command::new(CLI)
            .env_clear()
            .arg("trace-remediation")
            .arg(&p)
            .arg(pin)
            .arg(&key)
            .arg(&cap)
            .arg(at.to_string())
            .arg("30")
            .output()
            .unwrap()
    };
    for (count, status, exit) in [
        (1, "pending", 3),
        (2, "fixed", 0),
        (3, "unknown", 4),
        (4, "unknown", 4),
        (5, "reopened", 3),
    ] {
        let mut history = capture.clone();
        history["snapshots"].as_array_mut().unwrap().truncate(count);
        let out = trace(&history, t + 30);
        assert_eq!(out.status.code(), Some(exit), "{out:?}");
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["deployment"]["status"], status);
        if runtime.is_some() {
            assert_eq!(result["runtime"], summary["runtime"]);
            let matches = result["deployment"]["runtime_matches"].as_array().unwrap();
            assert_eq!(matches.len(), count);
            assert_eq!(matches[0]["baseline"], 1);
            if count >= 2 {
                assert_eq!(matches[1]["candidate"], 2);
            }
            if count >= 3 {
                assert_eq!(matches[2]["complete"], false);
            }
            if count == 5 {
                assert_eq!(matches[4]["baseline"], 1);
            }
        }
        if auto {
            assert_eq!(
                result["deployment"]["advisories"],
                summary["generation"]["findings"]
            )
        }
    }
    assert_eq!(trace(&capture, t + 61).status.code(), Some(4));
    let mut old = capture.clone();
    old["snapshots"][0]["at"] = json!(t - 1);
    rejected(trace(&old, t + 35));
    if runtime.is_some() {
        let path = p.join("candidate.runtime.json");
        let bytes = fs::read(&path).unwrap();
        fs::copy(p.join("baseline.runtime.json"), &path).unwrap();
        rejected(verify(pin));
        rejected(trace(&capture, t + 35));
        fs::write(&path, bytes).unwrap();
    }
    for name in [
        "baseline.lock",
        "candidate.lock",
        "candidate.osv.json",
        "baseline.osv.json",
        "proof.sig",
        "baseline.tar",
        "candidate.tar",
        "proof.json",
    ]
    .into_iter()
    .chain(
        ["baseline.runtime.json", "candidate.runtime.json"]
            .into_iter()
            .filter(|_| runtime.is_some()),
    ) {
        let file = p.join(name);
        let bytes = fs::read(&file).unwrap();
        let mut altered = bytes.clone();
        altered[0] ^= 1;
        fs::write(&file, &altered).unwrap();
        if name == "proof.json" {
            rejected(verify(&digest(&altered)))
        }
        rejected(verify(pin));
        rejected(trace(&capture, t + 35));
        fs::write(&file, bytes).unwrap();
    }
    success(verify(pin));
}

#[test]
#[ignore = "trusted Next.js remediation bundle and local Docker"]
fn real_next_update_and_standalone_payload() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let input = env::var("CONCIERGE_TEST_NEXT_REMEDIATION").unwrap();
    let lock = Path::new(&input).join("source/package-lock.json");
    let original = fs::read(&lock).unwrap();
    let summary = success(build("next", Path::new(&input), dir));
    assert_eq!(fs::read(&lock).unwrap(), original);
    let result = success(
        Command::new(CLI)
            .env_clear()
            .arg("verify-remediation")
            .arg(dir.join("proof"))
            .arg(summary["proof_sha256"].as_str().unwrap())
            .arg(dir.join("keys/verify.pub"))
            .output()
            .unwrap(),
    );
    let proof = &result["remediation"];
    assert_eq!(proof["candidate"]["kind"], "next");
    assert_ne!(
        proof["baseline"]["artifact_sha256"],
        proof["candidate"]["artifact_sha256"]
    );
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let entry = e.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &dest)
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

#[test]
#[ignore = "offline graph archives and OSV scanner"]
fn graph_substitution_falls_back_then_refuses_all() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("input");
    copy(Path::new("tests/fixtures/graph/npm"), &input);
    let pkg = input.join("npm/concierge-fixture");
    fs::write(pkg.join("1.0.2.tgz"), b"substitution").unwrap();
    let report = success(preview(&input, "next", &temp.path().join("fallback")));
    assert_eq!(report["candidates"], 1);
    let trials = report["generation"]["graph"]["trials"].as_array().unwrap();
    assert!(
        trials
            .iter()
            .any(|t| t["requested"]["concierge-fixture"] == "1.0.2"
                && !t["code_blockers"].as_array().unwrap().is_empty())
    );
    assert!(trials.iter().any(
        |t| t["requested"]["concierge-fixture"] == "1.1.0" && t["candidate"] == "auto-01.json"
    ));
    fs::write(pkg.join("1.1.0.tgz"), b"substitution").unwrap();
    let output = preview(&input, "next", &temp.path().join("blocked"));
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(!temp.path().join("blocked/auto-01.json").exists());
    rejected(build("next", &input, temp.path()));
    assert!(!temp.path().join("proof").exists());
}

#[test]
#[ignore = "local offline OSV scanner"]
fn automatic_npm_preview_rejects_changed_tarball() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let input = dir.join("input");
    copy(Path::new("tests/fixtures/automatic/npm"), &input);
    let plan = success(preview(&input, "next", &dir.join("ok")));
    assert_eq!(plan["candidates"], 2);
    assert_eq!(
        plan["generation"]["attempts"][0]["reason"],
        "osv_findings_remain"
    );
    assert_eq!(
        plan["generation"]["attempts"][1]["candidate"],
        "auto-01.json"
    );
    fs::write(input.join("npm/concierge-addon/2.0.2.tgz"), b"replacement").unwrap();
    let output = preview(&input, "next", &dir.join("bad"));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("integrity mismatch"),
        "{output:?}"
    );
    rejected(output);
    assert!(!dir.join("bad").exists());
    rejected(preview(&input, "next", &input.join("unsafe")));
}
