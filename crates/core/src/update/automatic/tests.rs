use super::*;
use serde_json::{Value, json};

const NPM: &[u8] =
    include_bytes!("../../../../../tests/fixtures/automatic/npm/source/package-lock.json");
const CARGO: &[u8] =
    include_bytes!("../../../../../tests/fixtures/automatic/cargo/source/Cargo.lock");
const REGISTRY: &[u8] =
    include_bytes!("../../../../../tests/fixtures/automatic/npm/npm/concierge-addon/registry.json");
const A: &str = "concierge-addon";
const B: &str = "concierge-fixture";

#[derive(Default)]
struct Cache {
    extra_change: bool,
    incomplete: bool,
    missing: bool,
    never: bool,
}
impl Generator for Cache {
    fn available(&mut self, names: &[String]) -> Result<BTreeMap<String, Vec<String>>, String> {
        assert_eq!(names, [A, B]);
        let mut versions = BTreeMap::from([
            (
                A.into(),
                vec![
                    "2.1.0".into(),
                    "2.0.1".into(),
                    "2.0.1".into(),
                    "2.0.2-beta.1".into(),
                    "2.0.2".into(),
                ],
            ),
            (
                B.into(),
                (1..20).rev().map(|i| format!("1.0.{i}")).collect(),
            ),
        ]);
        if self.missing {
            versions.remove(B);
        }
        Ok(versions)
    }
    fn resolve(&self, _: &Versions, versions: &Versions) -> Result<Option<Vec<u8>>, String> {
        if self.never {
            return Ok(None);
        }
        let mut value: Value = serde_json::from_slice(NPM).unwrap();
        for (n, v) in versions {
            value["packages"][format!("node_modules/{n}")]["version"] = json!(v);
        }
        if self.extra_change {
            value["name"] = json!("unrelated");
        }
        Ok(Some(serde_json::to_vec(&value).unwrap()))
    }
    fn scan(&self, _: &[u8], lock: &[u8]) -> Result<Capture, String> {
        let value: Value = serde_json::from_slice(lock).unwrap();
        let mut entries = Vec::new();
        let mut affected = false;
        for n in [A, B] {
            if self.incomplete && lock != NPM && n == B {
                continue;
            }
            let version = &value["packages"][format!("node_modules/{n}")]["version"];
            let ids = match version.as_str().unwrap() {
                "2.0.0" => json!([{"id":"A-1"},{"id":"A-2"}]),
                "1.0.0" | "1.0.1" => json!([{"id":"B-1"}]),
                _ => json!([]),
            };
            affected |= !ids.as_array().unwrap().is_empty();
            entries.push(json!({"package":{"name":n,"version":version,"ecosystem":"npm"},"vulnerabilities":ids}));
        }
        Ok(Capture {
            code: Some(i32::from(affected)),
            failure: None,
            stderr: vec![],
            stdout: serde_json::to_vec(&json!({"results":[{"packages":entries}]})).unwrap(),
        })
    }
}

#[test]
fn best_first_search_moves_only_affected_package_and_caps_tests() {
    let generated = generate(Kind::Next, NPM, b"", &mut Cache::default()).unwrap();
    let g = &generated.generation;
    assert_eq!(g.findings[A].len(), 2);
    assert_eq!(g.attempts[0].remaining.keys().collect::<Vec<_>>(), [B]);
    assert_eq!(g.attempts[1].versions[A], "2.0.1");
    assert_eq!(g.attempts[1].versions[B], "1.0.2");
    assert_eq!(g.attempts[1].candidate.as_deref(), Some("auto-01.json"));
    assert_eq!(generated.locks().count(), 3);
    let repeat = generate(Kind::Next, NPM, b"", &mut Cache::default()).unwrap();
    assert!(generated.locks().eq(repeat.locks()))
}

#[test]
fn no_partial_plan_on_incomplete_scan_or_missing_versions() {
    for mut cache in [
        Cache {
            incomplete: true,
            ..Default::default()
        },
        Cache {
            missing: true,
            ..Default::default()
        },
    ] {
        assert!(generate(Kind::Next, NPM, b"", &mut cache).is_err())
    }
    for mut cache in [
        Cache {
            never: true,
            ..Default::default()
        },
        Cache {
            extra_change: true,
            ..Default::default()
        },
    ] {
        let result = generate(Kind::Next, NPM, b"", &mut cache).unwrap();
        assert_eq!(result.generation.attempts.len(), MAX_ATTEMPTS);
        assert_eq!(result.locks().count(), 0);
    }
}

#[test]
fn all_cargo_targets_must_advance_without_collateral_changes() {
    let parse = |bytes: &[u8]| {
        Lock::multi(bytes, &["itoa".into(), "ryu".into()], Some(Kind::Rust)).unwrap()
    };
    let base = parse(CARGO);
    let partial = core::str::from_utf8(CARGO)
        .unwrap()
        .replace("1.0.17", "1.0.19");
    assert!(!base.upgrades(&parse(partial.as_bytes())));
    let both = partial.replace("1.0.20", "1.0.23");
    assert!(base.upgrades(&parse(both.as_bytes())));
    assert!(!base.upgrades(&parse(both.replace("qa-cli", "other").as_bytes())));
}

#[test]
fn registry_and_plan_are_strict() {
    let (_, sri) = npm_dist(REGISTRY, A, "2.0.2").unwrap();
    assert!(sri.starts_with("sha512-"));
    assert!(npm_dist(REGISTRY, B, "2.0.2").is_err());
    let wrong = core::str::from_utf8(REGISTRY)
        .unwrap()
        .replace("registry.npmjs.org", "example.invalid");
    assert!(npm_dist(wrong.as_bytes(), A, "2.0.2").is_err());
    assert!(enabled(br#"{"schema":2,"mode":"auto"}"#).unwrap());
    assert!(enabled(br#"{"schema":2,"mode":"auto","candidates":[]}"#).is_err());
    assert!(enabled(br#"{"schema":1,"schema":2,"mode":"auto"}"#).is_err());
}

impl crate::update::Runner for Cache {
    fn image(&self) -> &str {
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
    fn versions(&self) -> Result<String, String> {
        Ok("osv-scanner version: 2.test".into())
    }
    fn scan(&mut self, db: &[u8], lock: &[u8]) -> Result<Capture, String> {
        Generator::scan(self, db, lock)
    }
    fn test(&mut self, lock: &[u8], _: &str, _: &str) -> Result<(String, Capture), String> {
        let value: Value = serde_json::from_slice(lock).unwrap();
        let fails = value["packages"]["node_modules/concierge-fixture"]["version"] == "1.0.2";
        Ok((
            digest(lock),
            Capture {
                code: Some(if fails { 22 } else { 0 }),
                stdout: vec![],
                stderr: vec![],
                failure: None,
            },
        ))
    }
}

#[test]
fn failed_first_test_selects_second_and_validates_every_signed_coordinate() {
    let mut cache = Cache::default();
    let generated = generate(Kind::Next, NPM, b"db", &mut cache).unwrap();
    let mut record = generated.generation;
    let inputs = generated.prepared.for_build(&mut cache, b"db").unwrap();
    let validation = &inputs.validation;
    assert_eq!(validation.recommended.as_deref(), Some("auto-02.json"));
    let names = [A.into(), B.into()];
    let base = Lock::multi(NPM, &names, Some(Kind::Next)).unwrap();
    let chosen = Lock::multi(&inputs.candidate.bytes, &names, Some(Kind::Next)).unwrap();
    let verify = |g: &Generation| {
        g.check(
            validation,
            &base,
            &chosen,
            &inputs.baseline.report,
            &inputs.candidate.report,
        )
    };
    verify(&record).unwrap();
    let original = record.attempts[2].versions[B].clone();
    record.attempts[2]
        .versions
        .insert(B.into(), "1.0.12".into());
    assert!(verify(&record).is_err());
    record.attempts[2].versions.insert(B.into(), original);
    verify(&record).unwrap();
    record.findings.remove(B);
    assert!(verify(&record).is_err());
}
