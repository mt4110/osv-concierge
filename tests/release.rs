#![cfg(unix)]
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};

const EXE: &str = env!("CARGO_BIN_EXE_osv-concierge");
const SERVICE: &str = "arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api";

fn reject(out: Output, reason: &str) {
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(reason),
        "{out:?}"
    );
}
fn keys(dir: &Path) {
    assert!(
        Command::new(EXE)
            .arg("keygen")
            .arg(dir)
            .status()
            .unwrap()
            .success()
    )
}
fn build(dir: &Path, source: &Path, kind: &str, param: &str, socket: &str) -> Output {
    Command::new(EXE)
        .args(["build-release", kind])
        .arg(source)
        .arg(SERVICE)
        .arg(dir.join("proof"))
        .arg(dir.join("keys/signing.key"))
        .args([param, socket])
        .output()
        .unwrap()
}
fn verify(dir: &Path, pin: &str, source: Option<&Path>) -> Output {
    Command::new(EXE)
        .env_clear()
        .arg("verify-release")
        .arg(dir.join("proof"))
        .arg(pin)
        .arg(dir.join("keys/verify.pub"))
        .args(source)
        .output()
        .unwrap()
}

#[test]
fn reject_unsafe_inputs_before_any_build() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let source = dir.join("src");
    fs::create_dir(&source).unwrap();
    keys(&dir.join("keys"));
    let socket = dir.join("sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let run = |name: &str| build(dir, &source, "rust", name, socket.to_str().unwrap());
    reject(run("../bin"), "invalid release recipe");
    reject(run("bin"), "manifest and lockfile required");
    fs::write(source.join("Cargo.toml"), "").unwrap();
    fs::write(source.join("Cargo.lock"), "").unwrap();
    std::os::unix::fs::symlink("../keys", source.join("alias")).unwrap();
    reject(run("bin"), "link, special file");
    assert!(!dir.join("proof").exists());
}

fn exercise(kind: &str, source: &Path, param: &str, edit_source: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    keys(&dir.join("keys"));
    let built = build(
        dir,
        source,
        kind,
        param,
        &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
    );
    assert!(built.status.success(), "{built:?}");
    let summary: Value = serde_json::from_slice(&built.stdout).unwrap();
    let pin = summary["proof_sha256"].as_str().unwrap();
    let e = &summary["release"];
    let result = verify(dir, pin, Some(source));
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["source_checked"],
        true
    );
    assert_eq!(e["kind"], kind);
    if kind == "rust" {
        assert_eq!(e["files"], 1)
    } else {
        assert!(e["files"].as_u64().unwrap() > 3)
    }
    let at = e["built_at"].as_u64().unwrap();
    let mut cap: Value =
        serde_json::from_str(include_str!("../examples/ecs/capture.json")).unwrap();
    cap["snapshots"] = json!([cap["snapshots"][1]]);
    cap["snapshots"][0]["at"] = json!(at);
    let capture = dir.join("capture.json");
    let trace = |cap: &Value| {
        fs::write(&capture, serde_json::to_vec(cap).unwrap()).unwrap();
        Command::new(EXE)
            .env_clear()
            .arg("trace-release")
            .arg(dir.join("proof"))
            .arg(pin)
            .arg(dir.join("keys/verify.pub"))
            .arg(&capture)
            .args([&at.to_string(), "30"])
            .output()
            .unwrap()
    };
    for task in cap["snapshots"][0]["details"][0]["tasks"]
        .as_array_mut()
        .unwrap()
    {
        task["containers"][0]["imageDigest"] = e["manifest_sha256"].clone();
    }
    let matched = trace(&cap);
    assert!(matched.status.success(), "{matched:?}");
    cap["snapshots"][0]["details"][0]["tasks"][0]["containers"][0]["imageDigest"] =
        e["artifact_sha256"].clone();
    assert_eq!(trace(&cap).status.code(), Some(3));
    if edit_source {
        fs::write(source.join("src/main.rs"), "fn main(){}").unwrap();
        reject(
            verify(dir, pin, Some(source)),
            "source or dependencies changed",
        );
    }
    reject(verify(dir, &digest(b"another"), None), "pin mismatch");
    let proof = dir.join("proof/proof.json");
    let original = fs::read(&proof).unwrap();
    let mut forged = e.clone();
    forged["artifact_sha256"] = json!(digest(b"other"));
    let forged = serde_json::to_vec(&forged).unwrap();
    fs::write(&proof, &forged).unwrap();
    reject(
        verify(dir, &digest(&forged), None),
        "signature verification failed",
    );
    fs::write(proof, original).unwrap();
    fs::write(dir.join("proof/image.tar"), b"replacement").unwrap();
    reject(verify(dir, pin, None), "archive digest mismatch");
    reject(trace(&cap), "archive digest mismatch");
}

fn fixture(dir: &Path, code: &str) {
    fs::create_dir(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname='probe'\nversion='1.0.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        dir.join("Cargo.lock"),
        "version = 4\n[[package]]\nname = \"probe\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    fs::write(dir.join("src/main.rs"), code).unwrap();
}

#[test]
#[ignore = "local Docker plus Linux musl target"]
fn signed_rust_binary_and_substitution() {
    let src = tempfile::tempdir().unwrap();
    fixture(src.path(), r#"fn main(){println!("probe 1.0.0")}"#);
    exercise("rust", src.path(), "probe", true);
}

#[test]
#[ignore = "local Docker plus Linux musl target"]
fn rejected_validation_and_failed_executable_cannot_be_signed() {
    for (code, expected) in [
        (
            r#"fn main(){} #[test] fn failed(){panic!("fail")}"#,
            "cargo test",
        ),
        ("fn main(){std::process::exit(1)}", "final image"),
    ] {
        let src = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        keys(&dir.path().join("keys"));
        fixture(src.path(), code);
        reject(
            build(
                dir.path(),
                src.path(),
                "rust",
                "probe",
                &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
            ),
            expected,
        );
        assert!(!dir.path().join("proof/proof.sig").exists());
        assert!(!dir.path().join("proof/proof.json").exists());
    }
}

#[test]
#[ignore = "trusted Next.js project and local Node runtime image"]
fn signed_next_standalone_and_substitution() {
    exercise(
        "next",
        Path::new(&env::var("CONCIERGE_TEST_NEXT").unwrap()),
        &env::var("CONCIERGE_TEST_IMAGE").unwrap(),
        false,
    )
}
