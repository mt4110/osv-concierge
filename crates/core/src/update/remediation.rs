//! A remediation signs one comparison and two generated releases. Reload the exact
//! lockfiles and scanner bytes on verification, then derive eligibility again.
#[cfg(test)]
mod tests;
use super::{
    Capture, Evaluation, Lock, ResultReport, Runner,
    automatic::{Generated, Generation},
    execution, plan,
    proof::{Job, selected},
};
use crate::{
    MAX_INPUT,
    digest::{digest, valid_digest},
    ecs,
    osv::Finding,
    release::{Evidence, Kind},
    replay::{self, Artifact, Candidate, Case, Tests},
    strict_json,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

/// Only direct, plain stable ranges whose npm meaning is unambiguous here.
pub fn check_npm(
    manifest: &[u8],
    lock: &[u8],
    package: &str,
    version: &str,
) -> Result<String, String> {
    let manifest: serde_json::Value = strict_json::decode(manifest)?;
    let lock: serde_json::Value = strict_json::decode(lock)?;
    let range = manifest["dependencies"][package]
        .as_str()
        .ok_or("expected direct npm dependency")?;
    let entry = &lock["packages"][format!("node_modules/{package}")];
    let bare = range.strip_prefix(['^', '~']).unwrap_or(range);
    let min =
        semver::Version::parse(bare).map_err(|_| "expected stable npm ^, ~ or exact version")?;
    let current = semver::Version::parse(version).map_err(|_| "invalid npm version")?;
    if !min.pre.is_empty()
        || !min.build.is_empty()
        || (range == bare && current != min)
        || !semver::VersionReq::parse(range).is_ok_and(|r| r.matches(&current))
        || lock["packages"][""]["dependencies"][package] != range
        || entry["version"] != version
        || entry["hasInstallScript"] == true
        || entry["dev"] == true
        || entry["optional"] == true
    {
        return Err("unsupported or incompatible npm target".into());
    }
    Ok(entry["integrity"]
        .as_str()
        .ok_or("missing npm integrity")?
        .into())
}

pub trait Builder: Runner {
    fn build(&mut self, slot: &str, job: Job<'_>) -> Result<Evidence, String>;
    fn save_scan(&self, slot: &str, bytes: &[u8]) -> Result<(), String>;
}

pub struct Review {
    pub validation: ResultReport,
    pub findings: BTreeMap<String, BTreeSet<Finding>>,
}

pub fn review(
    kind: Kind,
    plan_bytes: &[u8],
    base: &[u8],
    read: impl FnMut(&str) -> Result<Vec<u8>, String>,
    db: &[u8],
    runner: &mut impl Runner,
) -> Result<Review, String> {
    let plan = plan::generated(plan_bytes, kind)?;
    let mut findings = BTreeMap::new();
    let validation =
        plan::prepare(plan, base, read, Some(kind))?.run(runner, db, false, Some(&mut findings))?;
    Ok(Review {
        validation,
        findings,
    })
}

pub fn input_id(source: &str, dependencies: &str, tools: &str) -> String {
    digest(format!("generated/v1/{source}/{dependencies}/{tools}").as_bytes())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub schema: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<Generation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<super::runtime::Pair>,
    pub validation: ResultReport,
    pub baseline: Evidence,
    pub candidate: Evidence,
    baseline_rescan_sha256: String,
    candidate_rescan_sha256: String,
}

pub fn build(
    kind: Kind,
    plan_bytes: &[u8],
    base: &[u8],
    read: impl FnMut(&str) -> Result<Vec<u8>, String>,
    db: &[u8],
    runner: &mut impl Builder,
) -> Result<Proof, String> {
    let plan = plan::generated(plan_bytes, kind)?;
    let inputs = plan::prepare(plan, base, read, Some(kind))?.for_build(runner, db)?;
    issue(kind, inputs, None, db, runner)
}
pub fn build_generated(
    kind: Kind,
    generated: Generated<'_>,
    db: &[u8],
    runner: &mut impl Builder,
) -> Result<Proof, String> {
    let inputs = generated.prepared.for_build(runner, db)?;
    issue(kind, inputs, Some(generated.generation), db, runner)
}
fn issue(
    kind: Kind,
    inputs: super::proof::Inputs,
    generation: Option<Generation>,
    db: &[u8],
    runner: &mut impl Builder,
) -> Result<Proof, String> {
    let v = &inputs.validation;
    let names = target_names(&generation, v)?;
    let graph = generation.as_ref().is_some_and(|g| g.graph.is_some());
    let mut build =
        |slot: &str, e: &Evaluation, material: &super::proof::Material| -> Result<_, String> {
            let job = Job {
                lockfile: &material.bytes,
                input_sha256: &e.test.as_ref().ok_or("missing test")?.input_sha256,
                package: &v.package,
                version: &e.version,
            };
            let image = runner.build(slot, job)?;
            let lock = if graph {
                Lock::graph(&material.bytes, &names, kind)?
            } else {
                Lock::multi(&material.bytes, &names, Some(kind))?
            };
            let output = runner.scan(db, &material.bytes)?;
            execution::interpret(&output, &lock)
                .report
                .ok_or("incomplete post-build OSV scan")?;
            if digest(&output.stdout) != e.scan.stdout_sha256 {
                return Err("OSV result changed after build".into());
            }
            runner.save_scan(slot, &output.stdout)?;
            Ok((image, digest(&output.stdout)))
        };
    let (baseline, baseline_rescan_sha256) = build("baseline", &v.baseline, &inputs.baseline)?;
    let (candidate, candidate_rescan_sha256) =
        build("candidate", &v.candidates[selected(v)?], &inputs.candidate)?;
    Ok(Proof {
        schema: if graph {
            5
        } else if generation.is_some() {
            4
        } else {
            3
        },
        generation,
        runtime: None,
        validation: inputs.validation,
        baseline,
        candidate,
        baseline_rescan_sha256,
        candidate_rescan_sha256,
    })
}

pub(super) fn target_names(
    generation: &Option<Generation>,
    v: &ResultReport,
) -> Result<Vec<String>, String> {
    if let Some(g) = generation {
        if g.findings.is_empty()
            || g.findings.len() > 8
            || !g.findings.keys().all(|n| plan::valid_package(n))
        {
            return Err("invalid target set".into());
        }
        Ok(g.findings.keys().cloned().collect())
    } else {
        Ok(vec![v.package.clone()])
    }
}

pub struct Verified {
    pub proof: Proof,
    pub profiles: Option<[super::runtime::Profile; 2]>,
    pub(super) case: Case,
}

impl Proof {
    fn profiles(
        &self,
        read: &mut impl FnMut(&str) -> Result<Vec<u8>, String>,
    ) -> Result<([super::runtime::Profile; 2], super::runtime::Pair), String> {
        let names = target_names(&self.generation, &self.validation)?;
        let mut load = |slot: &str, e: &Evidence| {
            super::runtime::Profile::read(
                &read(&format!("{slot}.runtime.json"))?,
                e,
                &read(&format!("{slot}.lock"))?,
                &names,
            )
        };
        let (a, baseline) = load("baseline", &self.baseline)?;
        let (b, candidate) = load("candidate", &self.candidate)?;
        if a.tools_sha256 != b.tools_sha256 {
            return Err("different measurement tools".into());
        }
        Ok((
            [a, b],
            super::runtime::Pair {
                baseline,
                candidate,
            },
        ))
    }
    pub fn attach_runtime(
        &mut self,
        mut read: impl FnMut(&str) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        if self.schema != 5 {
            return Err("runtime requires graph remediation".into());
        }
        self.runtime = Some(self.profiles(&mut read)?.1);
        self.schema = 6;
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let bytes = serde_json::to_vec(self).map_err(|_| "cannot serialize remediation")?;
        if bytes.len() as u64 > MAX_INPUT {
            return Err("oversized proof".into());
        }
        Ok(bytes)
    }
    pub fn open(
        bytes: &[u8],
        pin: &str,
        signer: &str,
        mut read: impl FnMut(&str) -> Result<Vec<u8>, String>,
    ) -> Result<Verified, String> {
        if digest(bytes) != pin {
            return Err("remediation pin mismatch".into());
        }
        let p: Self = strict_json::decode(bytes)?;
        let (a, b, v) = (&p.baseline, &p.candidate, &p.validation);
        a.validate(signer)?;
        b.validate(signer)?;
        let names = target_names(&p.generation, v)?;
        let graph = p.generation.as_ref().and_then(|g| g.graph.as_ref());
        if !matches!(
            (p.schema, p.generation.is_some(), graph.is_some()),
            (3, false, false) | (4, true, false) | (5 | 6, true, true)
        ) || (p.schema == 6) != p.runtime.is_some()
            || v.schema != 1
            || v.candidates.len() > 3
            || !valid_digest(&v.database_sha256)
            || !valid_digest(&v.image)
            || !v.tool_versions.starts_with("osv-scanner version: 2.")
            || a.kind != b.kind
            || a.service != b.service
            || a.binary != b.binary
            || a.architecture != b.architecture
            || a.tools_sha256 != b.tools_sha256
            || a.runtime_image != b.runtime_image
            || a.runtime_image.as_ref().is_some_and(|id| id != &v.image)
            || a.built_at > b.built_at
            || a.source_sha256 == b.source_sha256
            || a.dependencies_sha256 == b.dependencies_sha256
            || a.manifest_sha256 == b.manifest_sha256
            || a.archive_sha256 == b.archive_sha256
            || a.artifact_sha256 == b.artifact_sha256
        {
            return Err("inconsistent release pair or unchanged payload".into());
        }
        let mut graph_bytes = Vec::new();
        let mut check =
            |slot: &str, image: &Evidence, e: &Evaluation, hash: &str| -> Result<_, String> {
                let lock_bytes = read(&format!("{slot}.lock"))?;
                let stdout = read(&format!("{slot}.osv.json"))?;
                let test = e.test.as_ref().ok_or("missing validation")?;
                if digest(&lock_bytes) != image.lock_sha256
                    || e.package_lock_sha256 != image.lock_sha256
                    || digest(&stdout) != hash
                    || test.input_sha256
                        != input_id(
                            &image.source_sha256,
                            &image.dependencies_sha256,
                            &image.tools_sha256,
                        )
                    || test.status != "passed"
                    || test.output.failure.is_some()
                    || test.output.exit_code != Some(0)
                    || !valid_digest(&test.output.stdout_sha256)
                    || test.output.stderr_sha256 != digest(&[])
                    || !e.blockers.is_empty()
                    || e.scan.failure.is_some()
                    || e.scan.stdout_sha256 != hash
                    || e.scan.stderr_sha256 != digest(&[])
                {
                    return Err("scan, test or build input mismatch".into());
                }
                let lock = if graph.is_some() {
                    let lock = Lock::graph(&lock_bytes, &names, a.kind)?;
                    graph_bytes.push(lock_bytes);
                    lock
                } else {
                    Lock::multi(&lock_bytes, &names, Some(a.kind))?
                };
                if e.version != lock.version.to_string() {
                    return Err("unexpected dependency version".into());
                }
                let scan = execution::interpret(
                    &Capture {
                        code: e.scan.exit_code,
                        stdout,
                        stderr: vec![],
                        failure: None,
                    },
                    &lock,
                );
                let (report, _) = scan
                    .report
                    .ok_or("OSV inventory does not match built lock")?;
                Ok((
                    lock,
                    Artifact {
                        digest: image.manifest_sha256.clone(),
                        database: v.database_sha256.clone(),
                        complete: true,
                        report,
                    },
                ))
            };
        let (base, baseline) = check("baseline", a, &v.baseline, &p.baseline_rescan_sha256)?;
        let (chosen, artifact) = check(
            "candidate",
            b,
            &v.candidates[selected(v)?],
            &p.candidate_rescan_sha256,
        )?;
        if let Some(search) = graph {
            let risk = super::graph::compare(a.kind, &graph_bytes[0], &graph_bytes[1], &names)?;
            search.verify(v, risk)?;
        } else if !base.upgrades(&chosen) {
            return Err("not an isolated upgrade".into());
        }
        if let Some(g) = &p.generation {
            g.check(v, &base, &chosen, &baseline.report, &artifact.report)?;
        }
        let mut case = Case {
            schema: 1,
            service: a.service.clone(),
            ecosystem: base.ecosystem().into(),
            package: v.package.clone(),
            advisory: v.advisory.clone(),
            as_of: b.built_at,
            max_age: 1,
            baseline,
            candidates: vec![Candidate {
                artifact,
                tests: Tests::Passed,
            }],
            observations: vec![],
        };
        if let Some(g) = &p.generation {
            for (package, ids) in &g.findings {
                for advisory in ids {
                    case.package = package.clone();
                    case.advisory = advisory.clone();
                    if replay::replay(&case)?.recommended.as_ref() != Some(&b.manifest_sha256) {
                        return Err("ineligible batch member".into());
                    }
                }
            }
            case.package = v.package.clone();
            case.advisory = v.advisory.clone();
        }
        if replay::replay(&case)?.recommended.as_ref() != Some(&b.manifest_sha256) {
            return Err("ineligible remediation".into());
        }
        let profiles = if let Some(pair) = &p.runtime {
            let (profiles, actual) = p.profiles(&mut read)?;
            if pair.baseline != actual.baseline || pair.candidate != actual.candidate {
                return Err("runtime assessment mismatch".into());
            }
            Some(profiles)
        } else {
            None
        };
        Ok(Verified {
            proof: p,
            case,
            profiles,
        })
    }
}
impl Verified {
    pub fn trace(
        mut self,
        capture: &[u8],
        as_of: u64,
        max_age: u64,
    ) -> Result<ecs::Report, String> {
        let earliest = self.proof.candidate.built_at;
        if as_of < earliest {
            return Err("replay time predates remediation".into());
        }
        self.case.as_of = as_of;
        self.case.max_age = max_age;
        ecs::replay_case(self.case, capture, earliest)
    }
}
