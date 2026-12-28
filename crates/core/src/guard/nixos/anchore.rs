//! The SBOM names packages. Only reachability in the saved store graph determines scope.
use super::{closure::Capture, *};
use crate::digest::valid_digest;
use alloc::collections::{BTreeMap, BTreeSet};
use serde::Deserialize;

pub const SYFT: &str = "1.58.0";
pub const GRYPE: &str = "0.124.0";
pub const RECHECK: u64 = 1801008000; // 2027-01-27 UTC, operator review deadline.
const BAD: &str = "nix_anchore_invalid";
const REVIEW: &str = "nix_review_invalid";
pub struct Scan {
    pub closure_sha256: String,
    pub archive_sha256: String,
    pub built: u64,
    pub packages: Vec<Package>,
}
pub struct Package {
    pub path: String,
    pub nar: String,
    pub name: String,
    pub version: String,
    pub version_exact: bool,
    pub ids: BTreeSet<String>,
}

#[derive(Serialize, Default)]
pub struct Summary {
    pub syft: &'static str,
    pub grype: &'static str,
    pub review_deadline: u64,
    pub review_sha256: Option<String>,
    pub catalogued_outputs: usize,
    pub outside_closures: usize,
    pub current_outputs: usize,
    pub current_names: usize,
    pub unmatched_current_paths: usize,
    pub current_advisory_packages: usize,
    pub version_discrepancies: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    scan_sha256: String,
    decisions: Vec<DecisionRecord>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionRecord {
    store_path: String,
    nar_hash: String,
    nixpkgs_revision: String,
    evidence_sha256: String,
    id: String,
    reason: Reason,
}
#[derive(Deserialize, Serialize, Copy, Clone)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Patched,
    PlatformMismatch,
    ProductMismatch,
}

impl Scan {
    pub(super) fn evaluate(
        &self,
        c: &Capture,
        e: &mut Evidence,
        review: Option<([u8; 32], &[u8])>,
        now: u64,
        stale: bool,
    ) -> Result<&'static str, &'static str> {
        if Some(&self.closure_sha256) != e.capture_sha256.as_ref() {
            return Err("nix_anchore_binding");
        }
        let age = now.checked_sub(self.built).ok_or("nix_db_future")?;
        let expired = age >= 5 * 86400;
        let mut info = Summary {
            syft: SYFT,
            grype: GRYPE,
            review_deadline: RECHECK,
            catalogued_outputs: self.packages.len(),
            ..Default::default()
        };
        let mut outputs = BTreeMap::new();
        for pkg in &self.packages {
            if closure::name(&pkg.path).is_none()
                || outputs.insert(pkg.path.as_str(), pkg).is_some()
            {
                return Err(BAD);
            }
            match c.store.get(&pkg.path) {
                None => info.outside_closures += 1,
                Some(node) if node.nar != pkg.nar => return Err("nix_anchore_binding"),
                _ => {}
            }
        }
        let mut decisions = BTreeMap::new();
        if let Some((sha, raw)) = review {
            let reviewed: Review = crate::strict_json::decode(raw).map_err(|_| REVIEW)?;
            if Some(&reviewed.scan_sha256) != e.db_sha256.as_ref() || reviewed.decisions.is_empty()
            {
                return Err(REVIEW);
            }
            info.review_sha256 = Some(artifact_id(&sha));
            let current = c.current.paths().collect::<BTreeSet<_>>();
            for record in reviewed.decisions {
                let pkg = outputs.get(record.store_path.as_str()).ok_or(REVIEW)?;
                if !current.contains(record.store_path.as_str())
                    || !pkg.version_exact
                    || !pkg.ids.contains(&record.id)
                    || pkg.nar != record.nar_hash
                    || c.system.revision.as_ref() != Some(&record.nixpkgs_revision)
                    || !valid_digest(&record.evidence_sha256)
                    || decisions
                        .insert(
                            (record.store_path, record.id),
                            (record.reason, record.evidence_sha256),
                        )
                        .is_some()
                {
                    return Err(REVIEW);
                }
            }
        }
        let mut names = BTreeSet::new();
        let mut affected = BTreeSet::new();
        for ((scope, root), inv) in c.roots().zip(&mut e.inventories) {
            for path in root.paths() {
                let Some(pkg) = outputs.get(path) else {
                    continue;
                };
                if scope == Scope::Current {
                    names.insert(&pkg.name);
                    info.current_outputs += 1;
                    if !pkg.version_exact {
                        info.version_discrepancies += 1
                    }
                    if !pkg.ids.is_empty() {
                        affected.insert(&pkg.name);
                    }
                }
                for id in &pkg.ids {
                    // A fix published upstream (Grype fix.state) is never installation evidence.
                    let disposition = if !pkg.version_exact {
                        Disposition::VersionUnverified {
                            reported_version: pkg.version.clone(),
                        }
                    } else if scope == Scope::Current
                        && !expired
                        && !stale
                        && now < RECHECK
                        && let Some((reason, proof)) =
                            decisions.remove(&(pkg.path.clone(), id.clone()))
                    {
                        match reason {
                            Reason::Patched => Disposition::Fixed {
                                fix_evidence_sha256: proof,
                            },
                            _ => Disposition::FalsePositive {
                                reason,
                                evidence_sha256: proof,
                            },
                        }
                    } else {
                        Disposition::Candidate
                    };
                    inv.matches.push(Match {
                        id: id.clone(),
                        output: closure::name(path).ok_or(BAD)?.into(),
                        path_sha256: digest(path.as_bytes()),
                        disposition,
                    });
                }
            }
        }
        info.current_names = names.len();
        info.current_advisory_packages = affected.len();
        info.unmatched_current_paths = e.inventories[0].paths - info.current_outputs;
        let gap = if info.current_outputs == 0 {
            "nix_anchore_empty"
        } else if now >= RECHECK {
            "nix_anchore_expired"
        } else if expired {
            "nix_db_stale"
        } else {
            "nix_anchore_partial"
        };
        e.anchore = Some(info);
        Ok(gap)
    }
}
