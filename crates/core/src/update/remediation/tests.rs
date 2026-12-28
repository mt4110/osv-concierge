use super::*;
use alloc::collections::BTreeMap;
use core::cell::RefCell;
use serde_json::{Value, json};

const BASE: &[u8] = include_bytes!("../../../../../tests/fixtures/remediation/source/Cargo.lock");
const FIX: &[u8] = include_bytes!("../../../../../tests/fixtures/remediation/candidate.lock");
const PLAN: &[u8] = include_bytes!("../../../../../tests/fixtures/remediation/plan.json");
const SERVICE: &str = "arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api";

#[derive(Default)]
struct Fake {
    scans: usize,
    change_on_rescan: bool,
    files: RefCell<BTreeMap<String, Vec<u8>>>,
}
fn result(code: i32, stdout: Vec<u8>) -> Capture {
    Capture {
        code: Some(code),
        stdout,
        stderr: vec![],
        failure: None,
    }
}
impl Runner for Fake {
    fn image(&self) -> &str {
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
    fn versions(&self) -> Result<String, String> {
        Ok("osv-scanner version: 2.test".into())
    }
    fn scan(&mut self, db: &[u8], lock: &[u8]) -> Result<Capture, String> {
        assert_eq!(db, b"db");
        self.scans += 1;
        let base = lock == BASE;
        let version = if base { "1.0.17" } else { "1.0.19" };
        let affected = base || self.scans == 4 && self.change_on_rescan;
        let ids = if affected {
            json!([{"id":"GHSA-test","aliases":["CVE-2099-0001"]}])
        } else {
            json!([])
        };
        let data = json!({"results":[{"packages":[
            {"package":{"ecosystem":"crates.io","name":"itoa","version":version},"vulnerabilities":ids},
            {"package":{"ecosystem":"crates.io","name":"qa-cli","version":"0.1.0"}}
        ]}]});
        Ok(result(
            i32::from(affected),
            serde_json::to_vec(&data).unwrap(),
        ))
    }
    fn test(&mut self, lock: &[u8], _: &str, _: &str) -> Result<(String, Capture), String> {
        Ok((
            input_id(&digest(lock), &digest(lock), self.image()),
            result(0, b"ok".to_vec()),
        ))
    }
}
impl Builder for Fake {
    fn build(&mut self, slot: &str, job: Job<'_>) -> Result<Evidence, String> {
        self.files
            .borrow_mut()
            .insert(format!("{slot}.lock"), job.lockfile.to_vec());
        let id = || digest(job.lockfile);
        Ok(Evidence {
            schema: 2,
            kind: Kind::Rust,
            procedure: Kind::Rust.procedure().into(),
            service: SERVICE.into(),
            built_at: 100,
            signer_sha256: digest(b"key"),
            architecture: "amd64".into(),
            binary: "qa-cli".into(),
            source_sha256: id(),
            lock_sha256: id(),
            dependencies_sha256: id(),
            tools_sha256: self.image().into(),
            validation_sha256: id(),
            build_sha256: id(),
            runtime_image: None,
            artifact_sha256: id(),
            files: 1,
            layer_sha256: id(),
            config_sha256: id(),
            manifest_sha256: id(),
            archive_sha256: id(),
            smoke_sha256: id(),
        })
    }
    fn save_scan(&self, slot: &str, bytes: &[u8]) -> Result<(), String> {
        self.files
            .borrow_mut()
            .insert(format!("{slot}.osv.json"), bytes.to_vec());
        Ok(())
    }
}
impl Fake {
    fn issue(&mut self) -> Result<Proof, String> {
        build(Kind::Rust, PLAN, BASE, |_| Ok(FIX.to_vec()), b"db", self)
    }
    fn open(&self, p: &Value) -> Result<Verified, String> {
        let bytes = serde_json::to_vec(p).unwrap();
        Proof::open(&bytes, &digest(&bytes), &digest(b"key"), |name| {
            Ok(self.files.borrow()[name].clone())
        })
    }
}

#[test]
fn requires_new_scans_and_rejects_a_changed_result() {
    let mut f = Fake {
        change_on_rescan: true,
        ..Default::default()
    };
    assert!(f.issue().is_err());
    assert_eq!(f.scans, 4);
}

#[test]
fn semantic_checks_even_with_a_recomputed_pin() {
    let mut f = Fake::default();
    let p = serde_json::to_value(f.issue().unwrap()).unwrap();
    assert!(f.open(&p).is_ok());
    for path in [
        "/validation/recommended",
        "/validation/baseline/scan/stdout_sha256",
        "/candidate/source_sha256",
        "/candidate/service",
        "/validation/candidates/0/test/input_sha256",
        "/candidate/tools_sha256",
        "/candidate/lock_sha256",
        "/baseline/signer_sha256",
        "/candidate_rescan_sha256",
    ] {
        let mut forged = p.clone();
        *forged.pointer_mut(path).unwrap() = json!(digest(b"swap"));
        assert!(f.open(&forged).is_err(), "{path}");
    }
    let mut swapped = p.clone();
    swapped["candidate"]["artifact_sha256"] = p["baseline"]["artifact_sha256"].clone();
    assert!(f.open(&swapped).is_err());
    f.files
        .borrow_mut()
        .insert("baseline.lock".into(), FIX.to_vec());
    assert!(f.open(&p).is_err());
}

#[test]
fn rejects_non_registry_targets_extra_changes_and_invalid_paths() {
    let changed = core::str::from_utf8(FIX)
        .unwrap()
        .replace("qa-cli", "different");
    let parsed = |b: &[u8]| Lock::parse(b, "itoa", Some(Kind::Rust));
    assert!(
        !parsed(BASE)
            .unwrap()
            .compatible(&parsed(changed.as_bytes()).unwrap())
    );
    assert!(Lock::parse(BASE, "qa-cli", Some(Kind::Rust)).is_err());
    assert!(parsed(changed.replace("github.com", "other.invalid").as_bytes()).is_err());
    assert!(
        plan::generated(
            &PLAN.iter().copied().chain([0]).collect::<Vec<_>>(),
            Kind::Rust
        )
        .is_err()
    );
    let bad = core::str::from_utf8(PLAN)
        .unwrap()
        .replace("candidate.lock", "../evil.lock");
    assert!(plan::generated(bad.as_bytes(), Kind::Rust).is_err());
}

#[test]
fn npm_requires_one_direct_compatible_dependency() {
    let lock = include_bytes!("../../../../../tests/fixtures/update/b-good.json");
    let manifest = include_bytes!("../../../../../tests/fixtures/update/source/package.json");
    assert!(check_npm(manifest, lock, "concierge-fixture", "1.0.2").is_ok());
    assert!(check_npm(manifest, lock, "concierge-fixture", "2.0.0").is_err());
    assert!(check_npm(b"{}", lock, "concierge-fixture", "1.0.2").is_err());
}
