//! Select proposals before runtime setup. Compare every scan against the same baseline.
pub mod automatic;
pub mod daily;
mod execution;
pub mod graph;
mod installed;
mod plan;
pub mod proof;
pub mod remediation;
pub mod rescan;
pub mod runtime;
mod selection;

pub use execution::{Capture, Failure, LockInventory, LockScan, Runner, verify_lock_scan};
pub use plan::ValidatedPlan;

use crate::digest::digest;
use crate::osv::Finding;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec,
    vec::Vec,
};
use execution::{scan, test};
use plan::Plan;
use selection::Lock;
pub use selection::cargo_archives;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultReport {
    schema: u32,
    image: String,
    tool_versions: String,
    database_sha256: String,
    package: String,
    advisory: String,
    baseline: Evaluation,
    candidates: Vec<Evaluation>,
    skipped: Vec<Skipped>,
    pub recommended: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evaluation {
    candidate: String,
    version: String,
    package_lock_sha256: String,
    scan: Evidence,
    test: Option<TestEvidence>,
    blockers: Vec<String>,
    #[serde(skip)]
    material: Option<proof::Material>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestEvidence {
    input_sha256: String,
    status: String,
    output: Evidence,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    exit_code: Option<i32>,
    failure: Option<String>,
    stdout_sha256: String,
    stderr_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Skipped {
    candidate: String,
    reason: String,
}

struct Proposal {
    name: String,
    bytes: Vec<u8>,
    lock: Lock,
}

pub struct Prepared<'a> {
    plan: Plan,
    base_bytes: &'a [u8],
    base_lock: Lock,
    proposals: Vec<Proposal>,
    skipped: Vec<Skipped>,
}

impl Prepared<'_> {
    pub fn evaluate(
        self,
        runner: &mut impl Runner,
        database: &[u8],
    ) -> Result<ResultReport, String> {
        self.run(runner, database, false, None)
    }

    pub fn for_build(
        self,
        runner: &mut impl Runner,
        database: &[u8],
    ) -> Result<proof::Inputs, String> {
        proof::Inputs::take(self.run(runner, database, true, None)?)
    }

    fn run(
        self,
        runner: &mut impl Runner,
        database: &[u8],
        retain: bool,
        mut findings: Option<&mut BTreeMap<String, BTreeSet<Finding>>>,
    ) -> Result<ResultReport, String> {
        let Self {
            plan,
            base_bytes,
            base_lock,
            proposals,
            skipped,
        } = self;
        let tool_versions = runner.versions()?;
        let baseline_scan = scan(runner, database, base_bytes, &base_lock)?;
        let (base_report, base_inventory) = baseline_scan
            .report
            .ok_or("baseline OSV scan failed or did not cover the lockfile")?;
        let ids = base_report.affected(
            base_lock.ecosystem(),
            &plan.package,
            &BTreeSet::from([plan.advisory.clone()]),
        );
        if ids.is_empty() {
            return Err("baseline OSV scan does not report the target advisory".into());
        }
        let baseline_test = test(runner, base_bytes, &plan.package, &base_lock)?;
        let baseline_passed = baseline_test.status == "passed";
        let baseline = Evaluation {
            candidate: "baseline".into(),
            version: base_lock.version.to_string(),
            package_lock_sha256: digest(base_bytes),
            scan: baseline_scan.evidence,
            blockers: if baseline_passed {
                vec![]
            } else {
                vec!["baseline_test_not_passed".into()]
            },
            test: Some(baseline_test),
            material: retain.then(|| proof::Material {
                bytes: base_bytes.to_vec(),
                report: base_report,
            }),
        };
        let mut evaluations = Vec::new();
        let mut need_material = retain;
        for proposal in proposals {
            let result = scan(runner, database, &proposal.bytes, &proposal.lock)?;
            let mut blockers = Vec::new();
            if !baseline_passed {
                blockers.push("baseline_test_not_passed".into());
            }
            if let Some((report, inventory)) = &result.report {
                if !report
                    .affected(base_lock.ecosystem(), &plan.package, &ids)
                    .is_empty()
                {
                    blockers.push("target_advisory_remains".into());
                }
                if plan.is_auto() && !inventory.findings.is_empty() {
                    blockers.push("batch_not_clean".into());
                }
                if !base_inventory.compare(inventory).appeared.is_empty() {
                    blockers.push("new_finding_coordinate".into());
                }
                if let Some(out) = findings.as_deref_mut() {
                    out.insert(proposal.name.clone(), inventory.findings.clone());
                }
            } else {
                blockers.push("scan_failed_or_incomplete".into());
            }
            let test = if blockers.is_empty() {
                let result = test(runner, &proposal.bytes, &plan.package, &proposal.lock)?;
                if result.status != "passed" {
                    blockers.push("candidate_test_not_passed".into());
                }
                Some(result)
            } else {
                None
            };
            let material = if need_material && blockers.is_empty() {
                need_material = false;
                Some(proof::Material {
                    bytes: proposal.bytes.clone(),
                    report: result.report.ok_or("missing scan")?.0,
                })
            } else {
                None
            };
            evaluations.push(Evaluation {
                material,
                candidate: proposal.name,
                version: proposal.lock.version.to_string(),
                package_lock_sha256: digest(&proposal.bytes),
                scan: result.evidence,
                test,
                blockers,
            });
        }
        let recommended = evaluations
            .iter()
            .find(|candidate| candidate.blockers.is_empty())
            .map(|candidate| candidate.candidate.clone());
        if let Some(out) = findings {
            out.insert("baseline".into(), base_inventory.findings);
        }
        Ok(ResultReport {
            schema: 1,
            image: runner.image().into(),
            tool_versions,
            database_sha256: digest(database),
            package: plan.package,
            advisory: plan.advisory,
            baseline,
            candidates: evaluations,
            skipped,
            recommended,
        })
    }
}
