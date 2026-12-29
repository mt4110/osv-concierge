use super::{
    proof::{TARGET, reject, trace_with},
    *,
};
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{
    env,
    os::unix::fs::{MetadataExt, symlink},
};

fn keys(dir: &Path) -> Output {
    Command::new(EXE).arg("keygen").arg(dir).output().unwrap()
}

#[test]
fn keys_are_private_and_never_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("keys");
    let generated = keys(&dir);
    assert!(generated.status.success());
    let info: Value = serde_json::from_slice(&generated.stdout).unwrap();
    assert_eq!(info.as_object().unwrap().len(), 1);
    let public = fs::read(dir.join("verify.pub")).unwrap();
    assert_eq!(info["signer_sha256"], digest(&public[8..]));
    let secret = dir.join("signing.key");
    assert_eq!(fs::metadata(&secret).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
    reject(keys(&dir), "new, private directory");
    assert_eq!(fs::read(dir.join("verify.pub")).unwrap(), public);
    let bad_key = tmp.path().join("link");
    symlink(&secret, &bad_key).unwrap();
    let attempt = |key: &Path| {
        Command::new(EXE)
            .args(["build-proof", FIXTURE, "bad", TARGET])
            .arg(tmp.path().join("out"))
            .arg("--sign-key")
            .arg(key)
            .output()
            .unwrap()
    };
    reject(attempt(&bad_key), "invalid secret key");
    reject(
        attempt(&dir.join("verify.pub")),
        "invalid secret key format",
    );
    let copy = tmp.path().join("bundle");
    copy_fixture(&copy);
    fs::copy(&secret, copy.join("source/stray")).unwrap();
    reject(
        invoke(&copy, "bad", "/absent"),
        "source contains a signing key",
    );
}

fn build(root: &Path, recipe: &Path) -> Output {
    let image = env::var("CONCIERGE_TEST_IMAGE").unwrap();
    Command::new(EXE)
        .args(["build-proof", FIXTURE, &image, TARGET])
        .arg(root.join("out"))
        .arg(env::var("CONCIERGE_TEST_SOCKET").unwrap())
        .arg("--sign-key")
        .arg(root.join("keys/signing.key"))
        .arg("--dockerfile")
        .arg(recipe)
        .args(["--base", &image])
        .output()
        .unwrap()
}

#[test]
#[ignore = "requires local Docker with Buildx and OCI support"]
fn signed_multistage_build_enforces_identity_pin_and_archives() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let dir = root.join("out");
    let key = root.join("keys/verify.pub");
    assert!(keys(&root.join("keys")).status.success());
    assert!(keys(&root.join("another")).status.success());
    let recipe = Path::new(FIXTURE).join("App.Dockerfile");
    let built = build(root, &recipe);
    assert!(built.status.success(), "{built:?}");
    let summary: Value = serde_json::from_slice(&built.stdout).unwrap();
    let pin = summary["proof_sha256"].as_str().unwrap();
    let verify = |pin: &str, key: &Path| {
        Command::new(EXE)
            .env_clear()
            .arg("verify-proof")
            .arg(&dir)
            .arg(pin)
            .arg(key)
            .output()
            .unwrap()
    };
    let result = verify(pin, &key);
    assert!(result.status.success(), "{result:?}");
    let verified: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(verified["signature"], "verified");
    assert_eq!(verified["signer_sha256"], summary["signer_sha256"]);
    assert_eq!(
        verified["recipe"]["dockerfile_sha256"],
        digest(&fs::read(&recipe).unwrap())
    );
    assert_eq!(
        verified["candidate_manifest"],
        summary["candidate_manifest"]
    );
    let at = summary["built_at"].as_u64().unwrap();
    let mut cap: Value =
        serde_json::from_str(include_str!("../../examples/ecs/capture.json")).unwrap();
    cap["snapshots"] = json!([cap["snapshots"][1]]);
    cap["snapshots"][0]["at"] = json!(at + 5);
    for t in cap["snapshots"][0]["details"][0]["tasks"]
        .as_array_mut()
        .unwrap()
    {
        t["containers"][0]["imageDigest"] = summary["candidate_manifest"].clone();
    }
    let trace = trace_with(&dir, pin, &cap, at + 10, Some(&key));
    assert!(trace.status.success(), "{trace:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&trace.stdout).unwrap()["status"],
        "fixed"
    );
    reject(
        trace_with(&dir, pin, &cap, at + 10, None),
        "requires matching signature",
    );
    reject(verify(&digest(b"other build"), &key), "pin mismatch");
    reject(
        verify(pin, &root.join("another/verify.pub")),
        "signature verification failed",
    );
    fs::copy(&key, dir.join("untrusted.pub")).unwrap();
    reject(verify(pin, &dir.join("untrusted.pub")), "outside the proof");
    let sig = dir.join("proof.sig");
    let original = fs::read(&sig).unwrap();
    let mut modified = original.clone();
    modified[33] ^= 1;
    fs::write(&sig, &modified).unwrap();
    reject(verify(pin, &key), "signature verification failed");
    reject(
        trace_with(&dir, pin, &cap, at + 10, Some(&key)),
        "signature verification failed",
    );
    fs::write(&sig, &original[..63]).unwrap();
    reject(verify(pin, &key), "signature length");
    fs::rename(&sig, dir.join("short.sig")).unwrap();
    reject(verify(pin, &key), "missing or invalid signature");
    fs::write(&sig, original).unwrap();
    let file = dir.join("proof.json");
    let bytes = fs::read(&file).unwrap();
    let mut forged: Value = serde_json::from_slice(&bytes).unwrap();
    forged["candidate"]["manifest_sha256"] = json!(digest(b"replacement"));
    let forged = serde_json::to_vec(&forged).unwrap();
    fs::write(&file, &forged).unwrap();
    reject(
        verify(&digest(&forged), &key),
        "signature verification failed",
    );
    fs::write(&file, bytes).unwrap();
    fs::write(dir.join("Dockerfile"), "FROM other").unwrap();
    reject(verify(pin, &key), "Dockerfile does not match");
    fs::copy(recipe, dir.join("Dockerfile")).unwrap();
    fs::rename(dir.join("baseline.tar"), dir.join("old.tar")).unwrap();
    fs::rename(dir.join("candidate.tar"), dir.join("baseline.tar")).unwrap();
    fs::rename(dir.join("old.tar"), dir.join("candidate.tar")).unwrap();
    reject(verify(pin, &key), "archive digest mismatch");
}

#[test]
#[ignore = "requires local Docker with Buildx and OCI support"]
fn dockerfile_changing_tested_source_cannot_be_signed() {
    reject_change("test.cjs", "image source differs");
}
#[test]
#[ignore = "requires local Docker with Buildx and OCI support"]
fn same_version_different_installed_content_cannot_be_signed() {
    reject_change(
        "node_modules/concierge-fixture/package.json",
        "installed files differ",
    );
}
fn reject_change(file: &str, reason: &str) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    assert!(keys(&root.join("keys")).status.success());
    let recipe = root.join("Dockerfile");
    let content = include_str!("../fixtures/update/App.Dockerfile")
        // Only this deliberately modified fixture needs to write root-owned files.
        .replace(
            "USER node",
            &format!("USER 0:0\nRUN echo ' ' >> {file}\nUSER node"),
        );
    fs::write(&recipe, content).unwrap();
    reject(build(root, &recipe), reason);
    for f in ["proof.sig", "proof.json"] {
        assert!(!root.join("out").join(f).exists())
    }
}
