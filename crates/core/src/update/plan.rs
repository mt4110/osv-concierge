//! Validate untrusted candidate names before opening them, then bound and rank proposals.
use super::{Lock, Prepared, Proposal, Skipped, digest};
use crate::{MAX_INPUT, release::Kind, strict_json};
use alloc::{collections::BTreeSet, format, string::String, vec::Vec};
use serde::Deserialize;

const MAX_PROPOSALS: usize = 12;
const MAX_EVALUATED: usize = 3;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    schema: u32,
    pub(super) package: String,
    pub(super) advisory: String,
    candidates: Vec<String>,
}

/// Only a parsed, validated plan can request candidate reads.
pub struct ValidatedPlan(Plan);

impl ValidatedPlan {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let plan: Plan = strict_json::decode(bytes)?;
        plan.validate(None)?;
        Ok(Self(plan))
    }

    pub fn prepare(
        self,
        base_bytes: &[u8],
        read: impl FnMut(&str) -> Result<Vec<u8>, String>,
    ) -> Result<Prepared<'_>, String> {
        prepare(self.0, base_bytes, read, None)
    }
}

pub(super) fn generated(bytes: &[u8], kind: Kind) -> Result<Plan, String> {
    let plan: Plan = strict_json::decode(bytes)?;
    plan.validate(Some(kind))?;
    Ok(plan)
}
pub(super) fn prepare(
    plan: Plan,
    base_bytes: &[u8],
    read: impl FnMut(&str) -> Result<Vec<u8>, String>,
    kind: Option<Kind>,
) -> Result<Prepared<'_>, String> {
    if base_bytes.len() as u64 > MAX_INPUT {
        return Err("baseline lockfile exceeds size limit".into());
    }
    let base_lock =
        Lock::parse(base_bytes, &plan.package, kind).map_err(|e| format!("baseline: {e}"))?;
    let (proposals, skipped) = select(read, &plan, &base_lock)?;

    Ok(Prepared {
        plan,
        base_bytes,
        base_lock,
        proposals,
        skipped,
    })
}

impl Plan {
    pub(super) fn is_auto(&self) -> bool {
        self.schema == 2
    }
    pub(super) fn automatic(package: String, advisory: String) -> Self {
        Self {
            schema: 2,
            package,
            advisory,
            candidates: Vec::new(),
        }
    }
    fn validate(&self, kind: Option<Kind>) -> Result<(), String> {
        if self.schema != 1
            || !valid_package(&self.package)
            || !component(&self.advisory)
            || self.candidates.is_empty()
            || self.candidates.len() > MAX_PROPOSALS
        {
            return Err(
                "invalid update plan: expected schema 1, package, advisory and 1–12 candidates"
                    .into(),
            );
        }
        self.validate_names(kind)
    }
}
pub(super) fn component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
pub(super) fn valid_package(package: &str) -> bool {
    if let Some(scoped) = package.strip_prefix('@') {
        scoped
            .split_once('/')
            .is_some_and(|(scope, name)| component(scope) && component(name))
    } else {
        component(package)
    }
}
impl Plan {
    fn validate_names(&self, kind: Option<Kind>) -> Result<(), String> {
        let mut names = BTreeSet::new();
        for name in &self.candidates {
            if !component(name)
                || !name.ends_with(if kind == Some(Kind::Rust) {
                    ".lock"
                } else {
                    ".json"
                })
                || name == "plan.json"
                || !names.insert(name)
            {
                return Err("invalid or duplicate candidate file name".into());
            }
        }
        Ok(())
    }
}

fn select(
    mut read: impl FnMut(&str) -> Result<Vec<u8>, String>,
    plan: &Plan,
    baseline: &Lock,
) -> Result<(Vec<Proposal>, Vec<Skipped>), String> {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut size = 0;
    let mut digests = BTreeSet::new();
    let mut names = plan.candidates.clone();
    names.sort();
    for name in names {
        let bytes = read(&name).map_err(|e| format!("candidate {name}: {e}"))?;
        size += bytes.len() as u64;
        if size > 3 * MAX_INPUT {
            return Err("candidate lockfiles exceed 48 MiB combined".into());
        }
        let lock = match Lock::parse(&bytes, &plan.package, baseline.kind) {
            Ok(lock) if !baseline.compatible(&lock) => {
                skipped.push(Skipped {
                    candidate: name,
                    reason: "unrelated_lock_changes".into(),
                });
                continue;
            }
            Ok(lock) if lock.version > baseline.version => lock,
            Ok(_) => {
                skipped.push(Skipped {
                    candidate: name,
                    reason: "not_a_version_upgrade".into(),
                });
                continue;
            }
            Err(reason) => {
                skipped.push(Skipped {
                    candidate: name,
                    reason,
                });
                continue;
            }
        };
        if !digests.insert(digest(&bytes)) {
            skipped.push(Skipped {
                candidate: name,
                reason: "duplicate_lockfile".into(),
            });
            continue;
        }
        entries.push(Proposal { name, bytes, lock });
    }
    entries.sort_by(|a, b| (a.lock.rank(baseline), &a.name).cmp(&(b.lock.rank(baseline), &b.name)));
    if entries.len() > MAX_EVALUATED {
        skipped.extend(entries.drain(MAX_EVALUATED..).map(|proposal| Skipped {
            candidate: proposal.name,
            reason: "outside_top_three".into(),
        }));
    }
    Ok((entries, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_before_limiting_and_ranks_independently_of_filenames() {
        let plan = ValidatedPlan::parse(
            br#"{
            "schema":1, "package":"concierge-fixture", "advisory":"CVE-2099-0001",
            "candidates":["d.json","a.json","f.json","e.json","b.json","c.json"]
        }"#,
        )
        .unwrap();
        let base = include_bytes!("../../../../tests/fixtures/update/source/package-lock.json");
        let prepared = plan
            .prepare(base, |name| {
                let bytes: &[u8] = match name {
                    "a.json" => include_bytes!("../../../../tests/fixtures/update/d-not-run.json"),
                    "b.json" => include_bytes!("../../../../tests/fixtures/update/c-affected.json"),
                    "c.json" => include_bytes!("../../../../tests/fixtures/update/b-good.json"),
                    "d.json" | "e.json" => {
                        include_bytes!("../../../../tests/fixtures/update/a-failing.json")
                    }
                    "f.json" => base,
                    _ => panic!("unexpected candidate"),
                };
                Ok(bytes.to_vec())
            })
            .unwrap();
        let selected: Vec<_> = prepared.proposals.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(selected, ["d.json", "c.json", "b.json"]);
        let skipped: Vec<_> = prepared
            .skipped
            .iter()
            .map(|s| (s.candidate.as_str(), s.reason.as_str()))
            .collect();
        assert_eq!(
            skipped,
            [
                ("e.json", "duplicate_lockfile"),
                ("f.json", "not_a_version_upgrade"),
                ("a.json", "outside_top_three")
            ]
        );
    }
}
