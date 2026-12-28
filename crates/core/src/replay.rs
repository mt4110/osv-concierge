//! Replay caller-supplied observations. No commands, credentials or network.
mod history;
use crate::{digest::valid_digest, osv::Report};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub(crate) schema: u32,
    pub(crate) service: String,
    pub(crate) ecosystem: String,
    pub(crate) package: String,
    pub(crate) advisory: String,
    pub(crate) as_of: u64,
    pub(crate) max_age: u64,
    pub(crate) baseline: Artifact,
    pub(crate) candidates: Vec<Candidate>,
    pub(crate) observations: Vec<Observation>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Artifact {
    pub(crate) digest: String,
    pub(crate) database: String,
    pub(crate) complete: bool,
    pub(crate) report: Report,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Candidate {
    pub(crate) artifact: Artifact,
    pub(crate) tests: Tests,
}
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Tests {
    Passed,
    Failed,
    NotRun,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    pub(crate) at: u64,
    pub(crate) complete: bool,
    pub(crate) expected: usize,
    pub(crate) running: Vec<Instance>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Instance {
    pub(crate) instance: String,
    pub(crate) digest: String,
}

#[derive(Serialize)]
pub struct Replay {
    schema: u32,
    service: String,
    advisory: String,
    pub(crate) recommended: Option<String>,
    candidates: Vec<Decision>,
    history: Vec<Event>,
    pub status: Status,
    observation_fresh: bool,
}
#[derive(Serialize)]
struct Decision {
    digest: String,
    blockers: Vec<&'static str>,
    changed_entries: usize,
}
#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Unknown,
    Fixed,
    Reopened,
}
#[derive(Serialize)]
struct Event {
    at: u64,
    status: Status,
    affected: usize,
    verified: usize,
    unverified: usize,
    coverage_complete: bool,
}

#[derive(Clone, Copy)]
enum Evidence {
    Affected,
    Verified,
    Unverified,
}

pub fn replay(case: &Case) -> Result<Replay, String> {
    let base = &case.baseline;
    if case.schema != 1
        || case.max_age == 0
        || !base.complete
        || !valid_digest(&base.digest)
        || [
            &case.service,
            &case.package,
            &case.ecosystem,
            &case.advisory,
            &base.database,
        ]
        .iter()
        .any(|s| s.trim().is_empty())
    {
        return Err("invalid case or incomplete baseline".into());
    }
    let before = base.report.inventory()?;
    let target = base.report.affected(
        &case.ecosystem,
        &case.package,
        &BTreeSet::from([case.advisory.clone()]),
    );
    if target.is_empty() {
        return Err("baseline does not show the requested finding".into());
    }
    // The same package version cannot be cleared by hiding an advisory.
    let affected_packages: BTreeSet<_> = before
        .findings
        .iter()
        .filter(|f| {
            f.package.ecosystem == case.ecosystem
                && f.package.name == case.package
                && target.contains(&f.id)
        })
        .map(|f| f.package.clone())
        .collect();
    let mut evidence = BTreeMap::from([(base.digest.clone(), Evidence::Affected)]);
    let mut decisions = Vec::new();
    for c in &case.candidates {
        let a = &c.artifact;
        if !valid_digest(&a.digest) || evidence.contains_key(&a.digest) {
            return Err("invalid or duplicate artifact digest".into());
        }
        let after = a.report.inventory()?;
        let delta = before.compare(&after);
        let mut blockers = Vec::new();
        if !a.complete {
            blockers.push("incomplete_scan");
        }
        if a.database != base.database {
            blockers.push("different_database");
        }
        if c.tests != Tests::Passed {
            blockers.push("tests_not_passed");
        }
        if !after
            .packages
            .iter()
            .any(|p| p.ecosystem == case.ecosystem && p.name == case.package)
        {
            blockers.push("target_package_missing");
        }
        let affected = !after.packages.is_disjoint(&affected_packages)
            || !a
                .report
                .affected(&case.ecosystem, &case.package, &target)
                .is_empty();
        if affected {
            blockers.push("still_affected");
        }
        if !delta.appeared.is_empty() {
            blockers.push("new_finding_coordinate");
        }
        let kind = if affected && a.database == base.database {
            Evidence::Affected
        } else if blockers.is_empty() {
            Evidence::Verified
        } else {
            Evidence::Unverified
        };
        evidence.insert(a.digest.clone(), kind);
        decisions.push(Decision {
            digest: a.digest.clone(),
            blockers,
            changed_entries: delta.added_packages.len() + delta.removed_packages.len(),
        });
    }
    decisions.sort_by(|a, b| (a.changed_entries, &a.digest).cmp(&(b.changed_entries, &b.digest)));
    let recommended = decisions
        .iter()
        .find(|d| d.blockers.is_empty())
        .map(|d| d.digest.clone());

    let (history, status, observation_fresh) = history::assess(case, &evidence)?;
    Ok(Replay {
        observation_fresh,
        schema: 1,
        service: case.service.clone(),
        advisory: case.advisory.clone(),
        recommended,
        candidates: decisions,
        history,
        status,
    })
}
