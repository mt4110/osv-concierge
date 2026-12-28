//! Assemble schema 1 from local, content-checked evidence.
mod input;

use crate::{
    digest::valid_digest,
    osv::Report,
    replay::{self, Artifact, Candidate, Case, Observation, Tests},
};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use input::Input;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    service: String,
    ecosystem: String,
    package: String,
    advisory: String,
    as_of: u64,
    max_age: u64,
    baseline: BaselineRef,
    candidates: Vec<CandidateRef>,
    observations: FileRef,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BaselineRef {
    digest: String,
    scan: FileRef,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateRef {
    digest: String,
    scan: FileRef,
    test: FileRef,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRef {
    file: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    service: String,
    digest: String,
    scanner: String,
    scanner_version: String,
    database: String,
    scope: String,
    complete: bool,
    at: u64,
    report: Report,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Test {
    digest: String,
    definition_digest: String,
    result: Tests,
    // Null represents a test that did not run.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    at: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    service: String,
    observations: Vec<Observation>,
}

impl Scan {
    fn validate(
        &self,
        manifest: &Manifest,
        digest: &str,
        reference: Option<&Scan>,
    ) -> Result<(), String> {
        if self.digest != digest || !valid_digest(digest) {
            return Err("artifact digest mismatch or invalid digest".into());
        }
        if self.service != manifest.service {
            return Err("service mismatch".into());
        }
        if self.at > manifest.as_of {
            return Err("invalid timestamp".into());
        }
        if self.scanner != "osv-scanner"
            || self.scanner_version.trim().is_empty()
            || self.scope.trim().is_empty()
            || self.database.trim().is_empty()
        {
            return Err("missing or invalid scanner, version, scope or database".into());
        }
        if let Some(reference) = reference {
            if self.scanner_version != reference.scanner_version {
                return Err("scanner version mismatch".into());
            }
            if self.database != reference.database {
                return Err("database mismatch".into());
            }
            if self.scope != reference.scope {
                return Err("scan scope mismatch".into());
            }
        }
        self.report.inventory()?;
        Ok(())
    }

    fn into_artifact(self) -> Artifact {
        Artifact {
            digest: self.digest,
            database: self.database,
            complete: self.complete,
            report: self.report,
        }
    }
}

impl Test {
    fn validate(&self, manifest: &Manifest, digest: &str) -> Result<(), &'static str> {
        if self.digest != digest {
            return Err("artifact digest mismatch");
        }
        if !valid_digest(&self.definition_digest) {
            return Err("invalid test definition digest");
        }
        match (&self.result, self.at) {
            (Tests::NotRun, None) => Ok(()),
            (Tests::Passed | Tests::Failed, Some(at)) if at <= manifest.as_of => Ok(()),
            _ => Err("invalid timestamp for test result"),
        }
    }
}

/// Read verified single-component names through a size-bounded source.
pub fn assemble(read: impl FnMut(&str) -> Result<Vec<u8>, String>) -> Result<Case, String> {
    let mut directory = Input(read);
    let manifest: Manifest = directory.read_json("manifest.json", "manifest", None)?;
    if manifest.schema != 1 {
        return Err("manifest: unsupported schema".into());
    }

    let baseline: Scan = directory.evidence(&manifest.baseline.scan, "baseline scan")?;
    baseline
        .validate(&manifest, &manifest.baseline.digest, None)
        .map_err(|e| format!("baseline scan: {e}"))?;
    if !baseline.complete {
        return Err("baseline scan: incomplete".into());
    }

    let mut available_at = BTreeMap::from([(baseline.digest.clone(), baseline.at)]);
    let mut definition = None;
    let mut candidates = Vec::new();

    for (index, source) in manifest.candidates.iter().enumerate() {
        let scan_role = format!("candidate {} scan", index + 1);
        let scan: Scan = directory.evidence(&source.scan, &scan_role)?;
        scan.validate(&manifest, &source.digest, Some(&baseline))
            .map_err(|e| format!("{scan_role}: {e}"))?;

        let test_role = format!("candidate {} test", index + 1);
        let test: Test = directory.evidence(&source.test, &test_role)?;
        test.validate(&manifest, &source.digest)
            .map_err(|e| format!("{test_role}: {e}"))?;
        if &test.definition_digest != definition.get_or_insert(test.definition_digest.clone()) {
            return Err(format!("{test_role}: test definition mismatch"));
        }

        let ready = scan.at.max(test.at.unwrap_or(scan.at));
        if available_at.insert(scan.digest.clone(), ready).is_some() {
            return Err(format!("{scan_role}: duplicate artifact digest"));
        }
        candidates.push(Candidate {
            artifact: scan.into_artifact(),
            tests: test.result,
        });
    }

    let history: History = directory.evidence(&manifest.observations, "observations")?;
    if history.service != manifest.service {
        return Err("observations: service mismatch".into());
    }
    for observation in &history.observations {
        if observation.running.iter().any(|instance| {
            available_at
                .get(&instance.digest)
                .is_some_and(|&at| at > observation.at)
        }) {
            return Err("observations: observation precedes its scan or test".into());
        }
    }

    let case = Case {
        schema: 1,
        service: manifest.service,
        ecosystem: manifest.ecosystem,
        package: manifest.package,
        advisory: manifest.advisory,
        as_of: manifest.as_of,
        max_age: manifest.max_age,
        baseline: baseline.into_artifact(),
        candidates,
        observations: history.observations,
    };
    replay::replay(&case).map_err(|e| format!("replay case: {e}"))?;
    Ok(case)
}
