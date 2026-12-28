//! Release-artifact decisions based on locally corroborated scanner evidence.
use super::{Action, Check, Decision, Finding, Key, Outcome, Plan};
use crate::digest::{artifact_id, valid_digest};
use alloc::{string::String, vec::Vec};
use serde::Serialize;

#[derive(Serialize)]
pub struct Definitions {
    pub approval_sha256: String,
    pub daily_version: u64,
    pub daily_issued_at: u64,
    pub expires_at: u64,
}

#[derive(Serialize)]
pub struct ArtifactFile {
    pub number: usize,
    pub parent: Option<usize>,
    pub sha256: Option<String>,
    pub bytes: Option<u64>,
    pub matches: Vec<Detection>,
}

#[derive(Serialize)]
pub struct Detection {
    pub signature: String,
    pub action: Action,
}

#[derive(Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub decision: Decision,
    pub artifact_sha256: Option<String>,
    pub scanner: &'static str,
    pub definitions: Option<Definitions>,
    pub files: Vec<ArtifactFile>,
}

pub struct Evidence {
    pub file: ArtifactFile,
    pub state: State,
}
#[derive(Clone, Copy)]
pub enum State {
    Scanned,
    Incomplete(&'static str),
    Missing(&'static str),
    Failed(&'static str),
    Blocked(&'static str),
}

impl State {
    fn outcome(self, detections: &[Detection]) -> Outcome {
        let hits = || {
            detections
                .iter()
                .map(|hit| Finding {
                    rule: "clamav-signature".into(),
                    action: hit.action,
                    line: None,
                    copied_at: None,
                })
                .collect()
        };
        match self {
            Self::Scanned => Outcome::Checked(hits()),
            Self::Incomplete(reason) => Outcome::Incomplete(hits(), reason),
            Self::Missing(reason) => Outcome::Missing(reason),
            Self::Failed(reason) => Outcome::Failed(reason),
            Self::Blocked(reason) => {
                Outcome::Incomplete(alloc::vec![Finding::stop(reason)], reason)
            }
        }
    }
}

pub fn assess(
    input: [u8; 32],
    artifact_sha256: Option<String>,
    origin: State,
    definitions: Option<Definitions>,
    av_state: State,
    evidence: Vec<Evidence>,
) -> Report {
    let mut errors = Vec::new();
    if evidence.is_empty() {
        errors.push("artifact_scan_skipped");
    }
    if matches!(origin, State::Scanned) && artifact_sha256.as_ref() != Some(&artifact_id(&input)) {
        errors.push("artifact_digest_mismatch");
    }
    if matches!(av_state, State::Scanned) && definitions.is_none() {
        errors.push("artifact_clamav_required");
    }
    let mut plan = Plan::default();
    let mut results = Vec::new();
    let mut add = |check, policy, file, outcome| {
        let key = Key {
            file,
            check,
            input,
            policy,
        };
        if let Err(reason) = plan.insert(key.clone()) {
            errors.push(reason);
            return;
        }
        results.push((key, outcome));
    };
    add(
        Check::ArtifactOrigin,
        "release-digest-v1",
        1,
        origin.outcome(&[]),
    );
    add(
        Check::ArtifactDefinitions,
        "clamav-1.4.7-cvd-v1",
        1,
        av_state.outcome(&[]),
    );
    let files = evidence
        .into_iter()
        .enumerate()
        .map(|(i, item)| {
            let mut outcome = item.state.outcome(&item.file.matches);
            let file = &item.file;
            let linked = match file.parent {
                None => i == 0 && file.sha256 == artifact_sha256,
                Some(parent) => parent > 0 && parent < file.number,
            };
            if file.number != i + 1
                || (matches!(item.state, State::Scanned)
                    && (!linked
                        || !file.sha256.as_deref().is_some_and(valid_digest)
                        || file.bytes.is_none_or(|n| n == 0)))
            {
                outcome = Outcome::Failed("artifact_input_invalid");
            }
            add(
                Check::ArtifactMalware,
                "clamav-1.4.7-offline-v1",
                item.file.number,
                outcome,
            );
            item.file
        })
        .collect();
    Report {
        decision: plan.decide_for("artifact", results, errors),
        artifact_sha256,
        scanner: "clamav/1.4.7",
        definitions,
        files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn incomplete_scanner_evidence_is_never_a_pass() {
        let definitions = || Definitions {
            approval_sha256: artifact_id(&[2; 32]),
            daily_version: 1,
            daily_issued_at: 1,
            expires_at: 2,
        };
        let item = || Evidence {
            file: ArtifactFile {
                number: 1,
                parent: None,
                sha256: Some(artifact_id(&[1; 32])),
                bytes: Some(1),
                matches: vec![],
            },
            state: State::Scanned,
        };
        for (db, files) in [
            (Some(definitions()), vec![]),
            (None, vec![item()]),
            (Some(definitions()), vec![item(), item()]),
        ] {
            let report = assess(
                [1; 32],
                Some(artifact_id(&[1; 32])),
                State::Scanned,
                db,
                State::Scanned,
                files,
            );
            assert_eq!(report.decision.exit_code, 2);
        }
    }

    #[test]
    fn clean_release_requires_current_definitions_and_verified_origin() {
        let run = |origin, definitions, file| {
            assess(
                [1; 32],
                Some(artifact_id(&[1; 32])),
                origin,
                Some(Definitions {
                    approval_sha256: artifact_id(&[2; 32]),
                    daily_version: 1,
                    daily_issued_at: 1,
                    expires_at: 2,
                }),
                definitions,
                vec![Evidence {
                    file: ArtifactFile {
                        number: 1,
                        parent: None,
                        sha256: Some(artifact_id(&[1; 32])),
                        bytes: Some(16),
                        matches: vec![],
                    },
                    state: file,
                }],
            )
        };
        assert_eq!(
            run(State::Scanned, State::Scanned, State::Scanned)
                .decision
                .exit_code,
            0
        );
        assert_eq!(
            run(State::Missing("origin"), State::Scanned, State::Scanned)
                .decision
                .exit_code,
            4
        );
        assert_eq!(
            run(
                State::Scanned,
                State::Incomplete("definitions"),
                State::Scanned
            )
            .decision
            .exit_code,
            4
        );
        assert_eq!(
            run(
                State::Scanned,
                State::Scanned,
                State::Incomplete("encrypted")
            )
            .decision
            .exit_code,
            4
        );
    }
}
