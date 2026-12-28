use super::*;
use crate::release::Kind;
use serde_json::{Value, json};

fn pkg(ecosystem: &str, name: &str, version: &str) -> Package {
    Package {
        ecosystem: ecosystem.into(),
        name: name.into(),
        version: version.into(),
    }
}

fn record(id: &str, ecosystem: &str, name: &str, version: &str) -> Value {
    json!({
        "schema_version": "1.7.0", "id": id,
        "affected": [{"package":{"name":name, "ecosystem":ecosystem}, "versions":[version]}]
    })
}

fn push(m: &mut Matcher<'_>, value: &Value) -> Result<(), &'static str> {
    m.push(
        value["id"].as_str().unwrap(),
        &serde_json::to_vec(value).unwrap(),
    )
}

#[test]
fn overlapping_entries_deduplicate_by_package_version_and_id_but_retain_aliases() {
    let packages = BTreeSet::from([
        pkg("npm", "demo", "1.0.0"),
        pkg("npm", "demo", "2.0.0"),
        pkg("npm", "other", "1.0.0"),
    ]);
    let mut m = Matcher::new(Kind::Next, &packages, false).unwrap();
    let mut item = record("GHSA-test", "npm", "demo", "1.0.0");
    item["aliases"] = json!(["CVE-2025-12345"]);
    item["affected"].as_array_mut().unwrap().push(json!({
        "package":{"name":"demo","ecosystem":"npm"},
        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]
    }));
    push(&mut m, &item).unwrap();
    let report = m.finish().unwrap();
    // Inventory uses sets. Check the report itself for duplicate advisories too.
    let entries = &report.results[0].packages;
    assert_eq!(entries.len(), packages.len());
    assert_eq!(
        entries
            .iter()
            .map(|e| e.vulnerabilities.len())
            .sum::<usize>(),
        1
    );
    let inventory = report.inventory().unwrap();
    assert!(inventory.packages == packages);
    assert_eq!(inventory.findings.len(), 1);
    let hit = inventory.findings.first().unwrap();
    assert_eq!(hit.id, "GHSA-test");
    assert!(hit.package == pkg("npm", "demo", "1.0.0"));
    let aliases = report.affected("npm", "demo", &BTreeSet::from(["CVE-2025-12345".into()]));
    assert_eq!(
        aliases,
        BTreeSet::from(["GHSA-test".into(), "CVE-2025-12345".into()])
    );
}

#[test]
fn ignore_withdrawn_or_cross_ecosystem_matches_and_reject_an_unrelated_feed() {
    let packages = BTreeSet::from([pkg("crates.io", "demo", "1.0.0")]);
    let mut m = Matcher::new(Kind::Rust, &packages, false).unwrap();
    push(&mut m, &record("GHSA-other", "npm", "demo", "1.0.0")).unwrap();
    assert!(m.finish().is_err());
    let mut m = Matcher::new(Kind::Rust, &packages, false).unwrap();
    let mut withdrawn = record("GHSA-gone", "crates.io", "demo", "1.0.0");
    withdrawn["withdrawn"] = json!("2025-03-08T10:00:00Z");
    push(&mut m, &withdrawn).unwrap();
    push(&mut m, &record("GHSA-other", "npm", "demo", "1.0.0")).unwrap();
    push(&mut m, &record("GHSA-ok", "crates.io", "demo", "1.0.1")).unwrap();
    let inventory = m.finish().unwrap().inventory().unwrap();
    assert!(inventory.packages == packages);
    assert!(inventory.findings.is_empty());
}

#[test]
fn controls_must_match_the_real_advisory_and_do_not_add_synthetic_packages() {
    for (kind, eco, name, v, id) in [
        (
            Kind::Next,
            "npm",
            "lodash",
            "4.17.15",
            "GHSA-35jh-r3h4-6jhm",
        ),
        (
            Kind::Rust,
            "crates.io",
            "time",
            "0.1.44",
            "RUSTSEC-2020-0071",
        ),
    ] {
        let packages = BTreeSet::from([pkg(eco, "actual", "1.0.0")]);
        let mut withdrawn = record(id, eco, name, v);
        withdrawn["withdrawn"] = json!("2025-03-08T10:00:00Z");
        for bad in [
            withdrawn,
            record(id, eco, name, "99.0.0"),
            record(id, eco, "other", v),
            record("GHSA-decoy", eco, name, v),
        ] {
            let mut m = Matcher::new(kind, &packages, true).unwrap();
            push(&mut m, &bad).unwrap();
            assert!(m.finish().is_err());
        }
        let mut m = Matcher::new(kind, &packages, true).unwrap();
        push(&mut m, &record(id, eco, name, v)).unwrap();
        let inventory = m.finish().unwrap().inventory().unwrap();
        assert!(inventory.packages == packages);
        assert!(inventory.findings.is_empty());

        let real = BTreeSet::from([pkg(eco, name, v)]);
        let mut m = Matcher::new(kind, &real, true).unwrap();
        push(&mut m, &record(id, eco, name, v)).unwrap();
        let inventory = m.finish().unwrap().inventory().unwrap();
        assert_eq!(inventory.findings.first().unwrap().id, id);
    }
}

#[test]
fn malformed_input_and_unresolvable_target_do_not_pass_as_clean() {
    let packages = BTreeSet::from([pkg("npm", "demo", "1.0.0")]);
    assert!(Matcher::new(Kind::Rust, &packages, false).is_err());
    assert!(
        Matcher::new(
            Kind::Next,
            &BTreeSet::from([pkg("npm", "demo", "bad")]),
            false
        )
        .is_err()
    );

    let mut m = Matcher::new(Kind::Next, &packages, false).unwrap();
    assert!(m.push("A", br#"{"id":"B"}"#).is_err());
    assert!(m.push("A", br#"{"id":"A","id":"A"}"#).is_err());
    assert!(
        m.push("A", br#"{"id":"A","schema_version":"2.0.0"}"#)
            .is_err()
    );
    for t in [
        " ",
        "false",
        "2026-01-01",
        "2026-01-01T00:00:00",
        "2026-02-30T00:00:00Z",
    ] {
        assert!(
            push(&mut m, &json!({"id":"A","withdrawn":t})).is_err(),
            "{t}"
        );
    }
    assert!(m.push("A", br#"{"id":"A","withdrawn":true}"#).is_err());
    let mut unknown = record("GHSA-unknown", "npm", "demo", "1.0.0");
    unknown["affected"][0]["versions"] = json!([]);
    unknown["affected"][0]["ranges"] = json!([{"type":"GIT","events":[{"introduced":"0"}]}]);
    assert!(push(&mut m, &unknown).is_err());
}
