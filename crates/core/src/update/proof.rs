//! Only a fresh evaluation can produce build inputs. Persisted evidence requires an
//! independently retained pin before any of its fields can influence replay.
use super::{Evaluation, ResultReport};
use crate::{
    MAX_INPUT,
    digest::{digest, valid_digest},
    ecs,
    osv::Report,
    replay::{Artifact, Candidate, Case, Tests},
    strict_json,
};
use alloc::{string::String, vec, vec::Vec};
use serde::{Deserialize, Serialize};

pub(super) struct Material {
    pub(super) bytes: Vec<u8>,
    pub(super) report: Report,
}

pub struct Inputs {
    pub(super) validation: ResultReport,
    pub(super) baseline: Material,
    pub(super) candidate: Material,
}

pub use super::installed::{Expected, Job};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Image {
    pub manifest_sha256: String,
    pub config_sha256: String,
    pub application_layer_sha256: String,
    pub archive_sha256: String,
    pub input_sha256: String,
    pub source_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_sha256: Option<String>,
    pub package_lock_sha256: String,
    pub platform: String,
    pub test_exit: i32,
    pub test_stdout_sha256: String,
    pub test_stderr_sha256: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub dockerfile_sha256: String,
    pub from: String,
    pub base_image: String,
    pub base_diff_ids: Vec<String>,
    pub context_prefix: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipe: Option<Recipe>,
    schema: u32,
    service: String,
    built_at: u64,
    validation: ResultReport,
    baseline: Image,
    candidate: Image,
    baseline_scan: Report,
    candidate_scan: Report,
}

#[derive(Serialize)]
pub struct Trace {
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipe: Option<Recipe>,
    pub proof_sha256: String,
    capture_sha256: String,
    as_of: u64,
    max_age: u64,
    built_at: u64,
    validation: ResultReport,
    baseline: Image,
    candidate: Image,
    #[serde(flatten)]
    pub result: ecs::Report,
}

pub(super) fn selected(validation: &ResultReport) -> Result<usize, String> {
    validation
        .candidates
        .iter()
        .position(|e| e.blockers.is_empty())
        .filter(|&i| Some(&validation.candidates[i].candidate) == validation.recommended.as_ref())
        .ok_or_else(|| "no verified recommendation to build".into())
}

impl Inputs {
    pub(super) fn take(mut validation: ResultReport) -> Result<Self, String> {
        let i = selected(&validation)?;
        let baseline = validation
            .baseline
            .material
            .take()
            .ok_or("missing baseline inputs")?;
        let candidate = validation.candidates[i]
            .material
            .take()
            .ok_or("missing candidate inputs")?;
        Ok(Self {
            validation,
            baseline,
            candidate,
        })
    }

    pub fn build(
        self,
        service: &str,
        signer_sha256: Option<String>,
        recipe: Option<Recipe>,
        mut build: impl FnMut(&str, Job<'_>) -> Result<Image, String>,
        clock: impl FnOnce() -> Result<u64, String>,
    ) -> Result<Proof, String> {
        let mut job = |evaluation: &Evaluation, material: &Material, filename: &str| {
            let input = &evaluation
                .test
                .as_ref()
                .ok_or("missing successful test")?
                .input_sha256;
            build(
                filename,
                Job {
                    lockfile: &material.bytes,
                    input_sha256: input,
                    package: &self.validation.package,
                    version: &evaluation.version,
                },
            )
        };

        let baseline = job(&self.validation.baseline, &self.baseline, "baseline.tar")?;
        let candidate = job(
            &self.validation.candidates[selected(&self.validation)?],
            &self.candidate,
            "candidate.tar",
        )?;
        let proof = Proof {
            signer_sha256,
            recipe,
            schema: 1,
            service: service.into(),
            built_at: clock()?,
            validation: self.validation,
            baseline,
            candidate,
            baseline_scan: self.baseline.report,
            candidate_scan: self.candidate.report,
        };
        proof.validate()?;
        let eligibility = crate::replay::replay(&proof.case(proof.built_at, 1))?;
        if eligibility.recommended.as_ref() != Some(&proof.candidate.manifest_sha256) {
            return Err("image does not qualify for replay".into());
        }
        Ok(proof)
    }
}

impl Image {
    fn check(&self, e: &Evaluation, baseline: bool) -> Result<(), String> {
        let test = e.test.as_ref().ok_or("missing test evidence")?;
        if !e.blockers.is_empty()
            || test.status != "passed"
            || test.output.exit_code != Some(0)
            || test.output.failure.is_some()
            || e.scan.failure.is_some()
            || (baseline && e.scan.exit_code != Some(1))
            || self.test_exit != 0
            || self.input_sha256 != test.input_sha256
            || self.package_lock_sha256 != e.package_lock_sha256
            || ![
                &self.manifest_sha256,
                &self.config_sha256,
                &self.application_layer_sha256,
                &self.archive_sha256,
                &self.input_sha256,
                &self.source_sha256,
                &self.package_lock_sha256,
                &self.test_stdout_sha256,
                &self.test_stderr_sha256,
                &e.scan.stdout_sha256,
                &e.scan.stderr_sha256,
                &test.output.stdout_sha256,
                &test.output.stderr_sha256,
            ]
            .iter()
            .all(|value| valid_digest(value))
        {
            return Err("build and validation evidence mismatch".into());
        }
        Ok(())
    }
}

impl Proof {
    pub fn recipe(&self) -> Option<&Recipe> {
        self.recipe.as_ref()
    }

    pub fn open(
        bytes: &[u8],
        pin: &str,
        authenticated_signer: Option<&str>,
    ) -> Result<Self, String> {
        if !valid_digest(pin) || digest(bytes) != pin {
            return Err("build proof pin mismatch".into());
        }
        let proof: Proof = strict_json::decode(bytes)?;
        if proof.signer_sha256.as_deref() != authenticated_signer {
            return Err("proof requires matching signature and trusted public key".into());
        }
        proof.validate()?;
        let eligibility = crate::replay::replay(&proof.case(proof.built_at, 1))?;
        if eligibility.recommended.as_ref() != Some(&proof.candidate.manifest_sha256) {
            return Err("image does not qualify for replay".into());
        }
        Ok(proof)
    }
    pub fn manifests(&self) -> (&str, &str) {
        (
            &self.baseline.manifest_sha256,
            &self.candidate.manifest_sha256,
        )
    }
    pub fn built_at(&self) -> u64 {
        self.built_at
    }

    fn validate(&self) -> Result<(), String> {
        let v = &self.validation;
        let candidate = &v.candidates[selected(v)?];
        if self
            .signer_sha256
            .as_deref()
            .is_some_and(|v| !valid_digest(v))
            || self.recipe.as_ref().is_some_and(|r| {
                !valid_digest(&r.dockerfile_sha256)
                    || r.from.is_empty()
                    || !valid_digest(&r.base_image)
                    || r.base_diff_ids.is_empty()
                    || r.base_diff_ids.iter().any(|id| !valid_digest(id))
            })
            || [&self.baseline, &self.candidate].iter().any(|image| {
                match (&self.recipe, &image.installed_sha256) {
                    (Some(_), Some(hash)) => !valid_digest(hash),
                    (None, None) => false,
                    _ => true,
                }
            })
            || self.schema != 1
            || v.schema != 1
            || self.built_at == 0
            || !valid_digest(&v.database_sha256)
            || !valid_digest(&v.image)
            || self.baseline.platform != self.candidate.platform
            || self.baseline.manifest_sha256 == self.candidate.manifest_sha256
            || self.baseline.archive_sha256 == self.candidate.archive_sha256
            || self.baseline.package_lock_sha256 == self.candidate.package_lock_sha256
            || self.baseline.input_sha256 == self.candidate.input_sha256
        {
            return Err("invalid build proof".into());
        }
        self.baseline.check(&v.baseline, true)?;
        self.candidate.check(candidate, false)?;
        for (scan, evaluation) in [
            (&self.baseline_scan, &v.baseline),
            (&self.candidate_scan, candidate),
        ] {
            let inventory = scan.inventory()?;
            if !inventory.packages.iter().any(|p| {
                p.ecosystem == "npm" && p.name == v.package && p.version == evaluation.version
            }) || evaluation.scan.exit_code
                != Some(if inventory.findings.is_empty() { 0 } else { 1 })
            {
                return Err("OSV inventory does not match build".into());
            }
        }
        Ok(())
    }

    pub fn verify_archives(
        &self,
        mut verify: impl FnMut(&str, Expected<'_>) -> Result<(), String>,
    ) -> Result<(), String> {
        let v = &self.validation;
        verify(
            "baseline.tar",
            Expected {
                image: &self.baseline,
                scan: &self.baseline_scan,
                version: &v.baseline.version,
                package: &v.package,
            },
        )?;
        verify(
            "candidate.tar",
            Expected {
                image: &self.candidate,
                scan: &self.candidate_scan,
                version: &v.candidates[selected(v)?].version,
                package: &v.package,
            },
        )?;

        Ok(())
    }
    fn case(&self, as_of: u64, max_age: u64) -> Case {
        let v = &self.validation;
        let artifact = |image: &Image, report| Artifact {
            digest: image.manifest_sha256.clone(),
            database: v.database_sha256.clone(),
            complete: true,
            report,
        };
        Case {
            schema: 1,
            service: self.service.clone(),
            ecosystem: "npm".into(),
            package: v.package.clone(),
            advisory: v.advisory.clone(),
            as_of,
            max_age,
            baseline: artifact(&self.baseline, self.baseline_scan.clone()),
            candidates: vec![Candidate {
                artifact: artifact(&self.candidate, self.candidate_scan.clone()),
                tests: Tests::Passed,
            }],
            observations: vec![],
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let bytes = serde_json::to_vec(self).map_err(|_| "cannot serialize build proof")?;
        if bytes.len() as u64 > MAX_INPUT {
            return Err("proof exceeds 16 MiB".into());
        }
        Ok(bytes)
    }
}

pub fn trace(
    bytes: &[u8],
    pin: &str,
    capture: &[u8],
    as_of: u64,
    max_age: u64,
    verify: impl FnMut(&str, Expected<'_>) -> Result<(), String>,
) -> Result<Trace, String> {
    Proof::open(bytes, pin, None)?.replay(pin, capture, as_of, max_age, verify)
}

impl Proof {
    pub fn replay(
        self,
        pin: &str,
        capture: &[u8],
        as_of: u64,
        max_age: u64,
        verify: impl FnMut(&str, Expected<'_>) -> Result<(), String>,
    ) -> Result<Trace, String> {
        let proof = self;
        if as_of < proof.built_at {
            return Err("replay time predates build".into());
        }
        proof.verify_archives(verify)?;
        let case = proof.case(as_of, max_age);
        let v = proof.validation;
        let result = ecs::replay_case(case, capture, proof.built_at)?;
        if result.replay.recommended.as_ref() != Some(&proof.candidate.manifest_sha256) {
            return Err("image does not qualify for replay".into());
        }
        Ok(Trace {
            proof_sha256: pin.into(),
            signer_sha256: proof.signer_sha256,
            recipe: proof.recipe,
            capture_sha256: digest(capture),
            as_of,
            max_age,
            built_at: proof.built_at,
            validation: v,
            baseline: proof.baseline,
            candidate: proof.candidate,
            result,
        })
    }
}
