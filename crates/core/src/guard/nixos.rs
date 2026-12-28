//! Presence in a closure is not proof of execution or of a vulnerable build.
pub mod anchore;
mod closure;
mod feed;
use super::{Action, Check, Decision, Finding, Key, Outcome, Plan};
use crate::digest::{artifact_id, digest};
use alloc::{string::String, vec, vec::Vec};
use serde::Serialize;

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Current,
    Old,
    User,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Disposition {
    Candidate,
    VersionUnverified {
        reported_version: String,
    },
    FalsePositive {
        evidence_sha256: String,
        reason: anchore::Reason,
    },
    Fixed {
        fix_evidence_sha256: String,
    },
}
#[derive(Serialize)]
pub struct Match {
    pub id: String,
    pub output: String,
    pub path_sha256: String,
    #[serde(flatten)]
    pub disposition: Disposition,
}
#[derive(Serialize)]
pub struct Inventory {
    pub scope: Scope,
    pub root_sha256: String,
    pub generation: Option<u64>,
    pub paths: usize,
    pub matches: Vec<Match>,
}
#[derive(Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub decision: Decision,
    #[serde(flatten)]
    pub evidence: Evidence,
}

#[derive(Serialize, Default)]
pub struct Evidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchore: Option<anchore::Summary>,
    pub capture_sha256: Option<String>,
    pub captured_at: Option<u64>,
    pub nixos_version: Option<String>,
    pub nixpkgs_revision: Option<String>,
    pub unique_paths: usize,
    pub inventories: Vec<Inventory>,
    pub advisories_evaluated: bool,
    pub db_sha256: Option<String>,
    pub db_checked_at: Option<u64>,
    pub source_sha256: Option<String>,
}

pub type Input<'a> = Result<([u8; 32], &'a [u8]), Outcome>;

pub enum Database<'a> {
    Releases(&'a [u8]),
    Anchore(&'a anchore::Scan, Option<([u8; 32], &'a [u8])>),
}
pub type FeedInput<'a> = Result<([u8; 32], Database<'a>), Outcome>;

pub fn assess(capture: Input<'_>, feed: Input<'_>, now: u64) -> Report {
    inspect(
        capture,
        feed.map(|(sha, raw)| (sha, Database::Releases(raw))),
        now,
    )
}

pub fn inspect(capture: Input<'_>, feed: FeedInput<'_>, now: u64) -> Report {
    let anchored = matches!(feed, Ok((_, Database::Anchore(..))));
    let mut evidence = Evidence::default();
    let mut hash = [0; 32];
    let parsed = capture.and_then(|(sha, bytes)| {
        hash = sha;
        evidence.capture_sha256 = Some(artifact_id(&sha));
        closure::Capture::parse(bytes).map_err(Outcome::Failed)
    });
    let (graph, advisories) = match parsed {
        Err(error) => (error, Outcome::Missing("nix_closure_required")),
        Ok(c) if c.captured_at > now => (
            Outcome::Missing("nix_capture_future"),
            Outcome::Missing("nix_closure_required"),
        ),
        Ok(c) => {
            evidence.captured_at = Some(c.captured_at);
            evidence.nixos_version = Some(c.system.version.clone());
            evidence.nixpkgs_revision = c.system.revision.clone();
            evidence.unique_paths = c.store.len();
            evidence.inventories = c
                .roots()
                .map(|(scope, root)| Inventory {
                    scope,
                    root_sha256: digest(root.root.as_bytes()),
                    generation: root.generation,
                    paths: root.paths().count(),
                    matches: Vec::new(),
                })
                .collect();
            let stale = now - c.captured_at >= 86400;
            let graph = if stale {
                Outcome::Missing("nix_capture_stale")
            } else {
                Outcome::Checked(vec![])
            };
            let advisories = feed
                .and_then(|(sha, bytes)| {
                    evidence.db_sha256 = Some(artifact_id(&sha));
                    let gap = match bytes {
                        Database::Releases(raw) => {
                            let db = feed::Feed::parse(raw).map_err(Outcome::Failed)?;
                            evidence.db_checked_at = Some(db.checked_at);
                            evidence.source_sha256 = Some(db.source_sha256.clone());
                            let age = now
                                .checked_sub(db.checked_at)
                                .ok_or(Outcome::Missing("nix_db_future"))?;
                            let expired = age >= 7 * 86400;
                            if let Err(reason) =
                                db.evaluate(&c, &mut evidence.inventories, !expired && !stale)
                            {
                                for inv in &mut evidence.inventories {
                                    inv.matches.clear()
                                }
                                return Err(Outcome::Failed(reason));
                            }
                            if expired {
                                "nix_db_stale"
                            } else {
                                "nix_advisories_partial"
                            }
                        }
                        Database::Anchore(scan, review) => {
                            evidence.db_checked_at = Some(scan.built);
                            evidence.source_sha256 = Some(scan.archive_sha256.clone());
                            scan.evaluate(&c, &mut evidence, review, now, stale)
                                .map_err(|reason| match reason {
                                    "nix_db_future" => Outcome::Missing(reason),
                                    _ => Outcome::Failed(reason),
                                })?
                        }
                    };
                    evidence.advisories_evaluated = gap != "nix_anchore_empty";
                    let hits = evidence.inventories[0]
                        .matches
                        .iter()
                        .filter(|m| {
                            matches!(
                                m.disposition,
                                Disposition::Candidate | Disposition::VersionUnverified { .. }
                            )
                        })
                        .map(|m| Finding::new(m.id.clone(), Action::Review, 0))
                        .collect();
                    Ok(Outcome::Incomplete(hits, gap))
                })
                .unwrap_or_else(|e| e);
            (graph, advisories)
        }
    };
    let mut plan = Plan::default();
    let results = [
        (Check::NixClosure, "nix-store-closure-v1", graph),
        (
            Check::NixAdvisories,
            if anchored {
                "nix-syft-grype-v1"
            } else {
                "nix-exact-outputs-v1"
            },
            advisories,
        ),
    ]
    .into_iter()
    .map(|(check, policy, outcome)| {
        let key = Key {
            file: 1,
            check,
            input: hash,
            policy,
        };
        plan.insert(key.clone()).expect("unique NixOS requirement");
        (key, outcome)
    })
    .collect();
    Report {
        decision: plan.decide_for("nixos", results, vec![]),
        evidence,
    }
}
