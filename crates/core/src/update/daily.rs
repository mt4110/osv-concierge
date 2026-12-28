//! Daily review limits one decision to one package and one verified lock change.
use super::{Lock, LockScan, plan};
use crate::{osv::Finding, release::Kind};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec::Vec,
};
use core::cmp::Reverse;
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct Target {
    pub name: String,
    pub current: String,
    pub advisories: Vec<String>,
}

pub fn ranked(findings: &BTreeSet<Finding>, selected: Option<&str>) -> Vec<Target> {
    let mut groups = BTreeMap::new();
    for f in findings {
        if selected.is_some_and(|s| s != f.package.name) {
            continue;
        }
        groups
            .entry(&f.package)
            .or_insert_with(Vec::new)
            .push(f.id.clone());
    }
    let mut out: Vec<_> = groups
        .into_iter()
        .map(|(p, advisories)| Target {
            name: p.name.clone(),
            current: p.version.clone(),
            advisories,
        })
        .collect();
    // Number of findings that could be removed, then stable coordinate order.
    out.sort_by_key(|t| Reverse(t.advisories.len()));
    out
}

impl Target {
    pub fn validate(&self, kind: Kind, base: &[u8]) -> Result<(), String> {
        if !plan::valid_package(&self.name)
            || (kind == Kind::Rust && self.name.contains('/'))
            || self.advisories.is_empty()
            || !self.advisories.iter().all(|s| plan::component(s))
        {
            return Err("対象の依存名または勧告 ID を確認できません。".into());
        }
        let lock = Lock::parse(base, &self.name, Some(kind))?;
        if lock.version.to_string() != self.current {
            return Err("対象の版が一致しません。".into());
        }
        Ok(())
    }

    pub fn validate_change(
        &self,
        kind: Kind,
        base: &[u8],
        updated: &[u8],
        version: &str,
    ) -> Result<(), String> {
        let before = Lock::parse(base, &self.name, Some(kind))?;
        let after = Lock::parse(updated, &self.name, Some(kind))?;
        if before.version.to_string() != self.current
            || !before.upgrades(&after)
            || after.version.to_string() != version
            || before.version.major != after.version.major
        {
            return Err("対象外の変更または互換性を確認できない版です。".into());
        }
        Ok(())
    }

    pub fn ineligible(&self, before: &LockScan, after: &LockScan) -> Option<&'static str> {
        if after.findings.iter().any(|f| f.package.name == self.name) {
            Some("対象依存に勧告が残ります。")
        } else if !after.findings.is_subset(&before.findings) {
            Some("更新で新しい勧告が発生します。")
        } else if self.advisories.is_empty()
            || !before
                .findings
                .iter()
                .filter(|f| f.package.name == self.name && f.package.version == self.current)
                .map(|f| &f.id)
                .eq(self.advisories.iter())
        {
            Some("基準版の検出と対象が一致しません。")
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        osv::{Package, Report},
        update::LockInventory,
    };
    use alloc::{format, vec};
    use serde_json::{Value, json};

    fn finding(name: &str, version: &str, id: &str) -> Finding {
        Finding {
            package: Package {
                ecosystem: "npm".into(),
                name: name.into(),
                version: version.into(),
            },
            id: id.into(),
        }
    }

    #[test]
    fn rank_counts_unique_advisories_per_coordinate_and_filters_exact_names() {
        let findings = BTreeSet::from([
            finding("z", "1.0.0", "B"),
            finding("z", "1.0.0", "A"),
            finding("a", "1.0.0", "Q"),
            finding("a", "1.0.0", "Q"),
            finding("z", "1.0.1", "B"),
            finding("zz", "2.1.0", "R"),
        ]);
        let ranked_all = ranked(&findings, None);
        let order: Vec<_> = ranked_all
            .iter()
            .map(|t| (t.name.as_str(), t.current.as_str()))
            .collect();
        assert_eq!(
            order,
            [
                ("z", "1.0.0"),
                ("a", "1.0.0"),
                ("z", "1.0.1"),
                ("zz", "2.1.0")
            ]
        );
        assert_eq!(ranked_all[0].advisories, ["A", "B"]);
        assert_eq!(ranked(&findings, Some("z")).len(), 2);
        assert!(ranked(&findings, Some("Z")).is_empty());
        assert!(ranked(&BTreeSet::new(), None).is_empty());
    }

    fn lock(version: &str) -> Value {
        let mut packages = json!({});
        for (name, v) in [("demo", version), ("other", "1.0.0")] {
            packages[format!("node_modules/{name}")] = json!({
                "version":v, "resolved":format!("https://registry.npmjs.org/{name}/-/{name}-{v}.tgz"),
                "integrity":"sha512-example"
            });
        }
        json!({"lockfileVersion":3,"packages":packages})
    }

    fn target() -> Target {
        Target {
            name: "demo".into(),
            current: "1.0.0".into(),
            advisories: vec!["A".into(), "B".into()],
        }
    }

    #[test]
    fn reject_invalid_identifiers_stale_versions_and_ambiguous_installations() {
        let mut t = target();
        let mut base = lock("1.0.0");
        let bytes = serde_json::to_vec(&base).unwrap();
        t.validate(Kind::Next, &bytes).unwrap();
        t.current = "1.0.1".into();
        assert!(t.validate(Kind::Next, &bytes).is_err());
        t.current = "1.0.0".into();
        for invalid in [vec![], vec!["A".into(), "../other".into()], vec!["".into()]] {
            t.advisories = invalid;
            assert!(t.validate(Kind::Next, &bytes).is_err());
        }
        base["packages"]["node_modules/other/node_modules/demo"] =
            base["packages"]["node_modules/demo"].clone();
        assert!(
            target()
                .validate(Kind::Next, &serde_json::to_vec(&base).unwrap())
                .is_err()
        );
    }

    #[test]
    fn accept_only_declared_stable_upgrades_with_no_incidental_lock_edits() {
        let base = serde_json::to_vec(&lock("1.0.0")).unwrap();
        let check = |next: Value, v: &str| {
            target().validate_change(Kind::Next, &base, &serde_json::to_vec(&next).unwrap(), v)
        };
        check(lock("1.0.1"), "1.0.1").unwrap();
        for v in ["0.9.0", "1.0.0", "1.0.1-rc.1", "1.0.1+build", "2.0.0"] {
            assert!(check(lock(v), v).is_err(), "{v}");
        }
        assert!(check(lock("1.0.1"), "1.0.2").is_err());
        let mut next = lock("1.0.1");
        next["packages"]["node_modules/demo"]["hasInstallScript"] = json!(true);
        assert!(check(next, "1.0.1").is_err());
        let mut next = lock("1.0.1");
        next["packages"]["node_modules/other"]["integrity"] = json!("sha512-substituted");
        assert!(check(next, "1.0.1").is_err());
    }

    #[test]
    fn cargo_update_rejects_checksum_substitution_in_an_unrelated_crate() {
        let before = include_bytes!("../../../../tests/fixtures/remediation/source/Cargo.lock");
        let after = include_bytes!("../../../../tests/fixtures/remediation/candidate.lock");
        let t = Target {
            name: "itoa".into(),
            current: "1.0.17".into(),
            advisories: vec!["RUSTSEC-test".into()],
        };
        t.validate(Kind::Rust, before).unwrap();
        t.validate_change(Kind::Rust, before, after, "1.0.19")
            .unwrap();
        let with_other = |input: &[u8], c: &str| {
            format!(
                "{}\n[[package]]\nname = \"other\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
                core::str::from_utf8(input).unwrap(),
                c.repeat(64)
            )
        };
        let before = with_other(before, "a");
        let check = |checksum: &str| {
            t.validate_change(
                Kind::Rust,
                before.as_bytes(),
                with_other(after, checksum).as_bytes(),
                "1.0.19",
            )
        };
        check("a").unwrap();
        assert!(check("b").is_err());
    }

    fn batch(entries: &[(&str, &str, &str, &[&str])]) -> Report {
        let sources:Vec<_>=entries.iter().map(|(eco,name,v,ids)| {
            let hits:Vec<_>=ids.iter().map(|id|json!({"id":id,"aliases":["alias"]})).collect();
            json!({"packages":[{"package":{"ecosystem":eco,"name":name,"version":v},"vulnerabilities":hits}]})
        }).collect();
        serde_json::from_value(json!({"results":sources})).unwrap()
    }

    fn scan(version: &str, report: &Report) -> Result<LockScan, String> {
        LockInventory::read(Kind::Next, &serde_json::to_vec(&lock(version)).unwrap())?
            .from_batch(report)
    }

    #[test]
    fn shared_pass_keeps_every_target_advisory_and_ignores_other_candidates() {
        let report = batch(&[
            ("npm", "demo", "1.0.0", &["A", "B"]),
            ("npm", "demo", "1.0.1", &["B"]),
            ("npm", "demo", "1.0.2", &[]),
            ("npm", "other", "1.0.0", &["C"]),
            ("crates.io", "demo", "1.0.2", &["WRONG-ECO"]),
        ]);
        let base = scan("1.0.0", &report).unwrap();
        let partial = scan("1.0.1", &report).unwrap();
        let fixed = scan("1.0.2", &report).unwrap();
        assert_eq!(base.findings.len(), 3);
        assert!(target().ineligible(&base, &partial).is_some());
        assert_eq!(fixed.packages, 2);
        assert_eq!(fixed.findings.len(), 1);
        assert!(fixed.findings.contains(&finding("other", "1.0.0", "C")));
        assert_eq!(target().ineligible(&base, &fixed), None);
        let output = serde_json::to_value(&fixed.report).unwrap();
        assert_eq!(output["results"].as_array().unwrap().len(), 2);
        assert_eq!(
            output["results"][1]["packages"][0]["vulnerabilities"][0]["aliases"][0],
            "alias"
        );
    }

    #[test]
    fn reject_new_findings_including_the_same_id_on_another_package_and_incomplete_batches() {
        let base = scan(
            "1.0.0",
            &batch(&[
                ("npm", "demo", "1.0.0", &["A", "B"]),
                ("npm", "other", "1.0.0", &[]),
            ]),
        )
        .unwrap();
        let other = scan(
            "1.0.1",
            &batch(&[
                ("npm", "demo", "1.0.1", &[]),
                ("npm", "other", "1.0.0", &["A"]),
            ]),
        )
        .unwrap();
        assert!(target().ineligible(&base, &other).is_some());
        let clean = scan(
            "1.0.2",
            &batch(&[
                ("npm", "demo", "1.0.2", &[]),
                ("npm", "other", "1.0.0", &[]),
            ]),
        )
        .unwrap();
        assert!(target().ineligible(&other, &clean).is_some());
        assert!(scan("1.0.2", &batch(&[("npm", "demo", "1.0.2", &[])])).is_err());
        assert!(scan("1.0.2", &base.report).is_err());
    }
}
