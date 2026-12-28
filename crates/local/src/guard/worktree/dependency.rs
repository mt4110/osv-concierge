//! The scanner sees only the captured lock and the verified local DB. Candidate
//! discovery never runs project commands or uses a non-isolated scanner.
use crate::{
    guard::isolate,
    update::{
        profile::{self, Profile},
        scanner::{ISOLATION_UNAVAILABLE, SCANNER_UNAVAILABLE, Scanner},
        worktree_candidates,
    },
};
use concierge_core::{
    check::freshness::Freshness,
    guard::{
        Action, Check, Finding, Key, Outcome,
        worktree::review::{self, Advisory, ReviewHint},
    },
    release::Kind,
    update::{LockInventory, LockScan},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Output,
};

const CHANGED: &str = "osv_evidence_changed";
const MANIFEST_MISSING: &str = "review_manifest_missing";
const LOCK_UNSUPPORTED: &str = "review_lock_unsupported";
const TARGET_INELIGIBLE: &str = "review_target_ineligible";
const CANDIDATE_UNAVAILABLE: &str = "review_candidate_unavailable";

pub(super) struct Dependencies {
    root: PathBuf,
    settings: Option<Result<Option<Profile>, String>>,
    scanner: Option<Result<Scanner, String>>,
    manifests: [Option<Vec<u8>>; 2],
    excluded: [bool; 2],
    observed: BTreeMap<usize, Evidence>,
}

struct Evidence {
    kind: Kind,
    started: Option<u64>,
    advisories: Vec<Advisory>,
    hint: Option<Result<ReviewHint, &'static str>>,
}

impl Dependencies {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.into(),
            settings: None,
            scanner: None,
            manifests: [None, None],
            excluded: [false, false],
            observed: BTreeMap::new(),
        }
    }

    pub fn set_manifest(&mut self, kind: Kind, bytes: &[u8]) {
        self.manifests[index(kind)] = Some(bytes.to_vec());
    }

    pub fn exclude_kind(&mut self, kind: Kind) {
        self.excluded[index(kind)] = true;
    }

    pub fn inspect(&mut self, key: &Key, path: &[u8], bytes: &[u8]) -> Outcome {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        if key.check != Check::Dependency || key.policy != "osv-lock-v1" || key.input != digest {
            return Outcome::Failed("evidence_mismatch");
        }
        let (kind, name) = match path {
            b"Cargo.lock" => (Kind::Rust, "Cargo.lock"),
            b"package-lock.json" => (Kind::Next, "package-lock.json"),
            b"npm-shrinkwrap.json" => (Kind::Next, "npm-shrinkwrap.json"),
            _ => return Outcome::Missing("dependency_lock_unsupported"),
        };
        if self.excluded[index(kind)] {
            return Outcome::Missing("dependency_npm_locks_conflict");
        }
        match LockInventory::read_public(kind, bytes) {
            Ok(inventory) if inventory.packages() == 0 => {
                return Outcome::Missing("dependency_no_public_packages");
            }
            Err(ref reason) if crate::update::check::unsupported(reason) => {
                return Outcome::Missing("dependency_lock_unsupported");
            }
            Err(_) => return Outcome::Failed("dependency_lock_unreadable"),
            Ok(_) => {}
        }
        if !crate::guard::SUPPORTED {
            return Outcome::Missing("platform_unverified");
        }
        if let Err(reason) = crate::guard::osv_allowed() {
            return scan_error(reason);
        }
        let settings = match self.settings.get_or_insert_with(profile::load) {
            Ok(Some(settings)) => settings,
            Ok(None) => return Outcome::Missing("osv_database_missing"),
            Err(_) => return Outcome::Failed("osv_database_invalid"),
        };
        let database = match settings.guard_database(kind) {
            Ok(Some((database, _))) => database,
            Ok(None) => return Outcome::Missing("osv_database_missing"),
            Err(_) => return Outcome::Failed("osv_database_invalid"),
        };
        let started = profile::now().ok();
        let freshness = freshness_gap(settings, kind, started);
        let scanner = match self
            .scanner
            .get_or_insert_with(|| Scanner::open_isolated(&self.root, sandbox))
        {
            Ok(scanner) => scanner,
            Err(error) => return scan_error(error),
        };
        let scan = match scanner.scan(kind, name, bytes, &database, true) {
            Ok((_, scan)) => scan,
            Err(error) => return scan_error(&error),
        };
        let findings = findings(&scan);
        let advisories = scan
            .findings
            .iter()
            .filter_map(|hit| review::advisory(key.file, kind, hit))
            .collect();
        let hint = (!findings.is_empty()).then(|| {
            if let Some(reason) = freshness {
                return Err(reason);
            }
            if name == "npm-shrinkwrap.json" {
                return Err(LOCK_UNSUPPORTED);
            }
            let manifest = self.manifests[index(kind)]
                .as_deref()
                .ok_or(MANIFEST_MISSING)?;
            let rescan = |lock: &[u8]| {
                scanner
                    .scan(kind, name, lock, &database, true)
                    .map(|(_, scan)| scan)
            };
            review_hint(key.file, kind, manifest, bytes, &scan, rescan)
        });
        self.observed.insert(
            key.file,
            Evidence {
                kind,
                started,
                advisories,
                hint,
            },
        );
        match freshness {
            Some(reason) => Outcome::Incomplete(findings, reason),
            None => Outcome::Checked(findings),
        }
    }

    pub fn verify(&mut self, results: &mut [(Key, Outcome)]) {
        if self.observed.is_empty() {
            return;
        }
        if let Err(reason) = crate::guard::osv_allowed() {
            for (key, outcome) in results
                .iter_mut()
                .filter(|(k, _)| k.check == Check::Dependency)
            {
                if self.observed.contains_key(&key.file) && !matches!(outcome, Outcome::Failed(_)) {
                    *outcome = scan_error(reason);
                }
            }
            self.observed.clear();
            return;
        }
        let current = profile::load().ok().flatten();
        // The two ecosystems are independent. A simultaneous change to one pin
        // must not discard the other ecosystem's verified result.
        let mut unchanged = [None; 2];
        for (key, outcome) in results {
            if key.check != Check::Dependency {
                continue;
            }
            let Some(evidence) = self.observed.get_mut(&key.file) else {
                continue;
            };
            let kind = evidence.kind;
            let integrity = unchanged[index(kind)].get_or_insert_with(|| {
                let Some(current) = &current else { return false };
                self.settings.as_ref().and_then(|settings| settings.as_ref().ok())
                    .and_then(Option::as_ref).is_some_and(|previous| previous.same_database_pin(current, kind))
                    && current.guard_database(kind).is_ok_and(|database| database.is_some())
                    && matches!(&self.scanner, Some(Ok(scanner)) if scanner.verify_isolated(kind).is_ok())
            });
            if !*integrity {
                *outcome = Outcome::Failed(CHANGED);
                evidence.advisories.clear();
                evidence.hint = None;
                continue;
            }
            let current = current.as_ref().expect("verified profile");
            let now = profile::now().ok();
            let gap = if evidence
                .started
                .zip(now)
                .is_some_and(|(started, now)| now < started)
            {
                Some("osv_database_clock_error")
            } else {
                freshness_gap(current, kind, now)
            };
            if let Some(reason) = gap {
                apply_freshness_gap(outcome, &mut evidence.hint, reason);
            }
        }
    }

    pub fn hints(&self) -> Vec<ReviewHint> {
        self.observed
            .values()
            .filter_map(|evidence| evidence.hint.as_ref()?.as_ref().ok().cloned())
            .collect()
    }

    pub fn advisories(&self) -> Vec<Advisory> {
        self.observed
            .values()
            .flat_map(|evidence| evidence.advisories.iter().cloned())
            .collect()
    }

    pub fn review_gaps(&self) -> Vec<(usize, &'static str)> {
        self.observed
            .iter()
            .filter_map(|(&file, evidence)| {
                evidence
                    .hint
                    .as_ref()?
                    .as_ref()
                    .err()
                    .map(|reason| (file, *reason))
            })
            .collect()
    }
}

fn apply_freshness_gap(
    outcome: &mut Outcome,
    hint: &mut Option<Result<ReviewHint, &'static str>>,
    reason: &'static str,
) {
    if let Outcome::Checked(findings) = outcome {
        *hint = (!findings.is_empty()).then_some(Err(reason));
        *outcome = Outcome::Incomplete(std::mem::take(findings), reason);
    }
}

fn review_hint(
    file: usize,
    kind: Kind,
    manifest: &[u8],
    lock: &[u8],
    before: &LockScan,
    mut rescan: impl FnMut(&[u8]) -> Result<LockScan, String>,
) -> Result<ReviewHint, &'static str> {
    let targets = review::targets(kind, lock, &before.findings);
    if targets.is_empty() {
        return Err(TARGET_INELIGIBLE);
    }
    let mut budget = 12;
    for target in targets {
        let Ok(candidates) = worktree_candidates(kind, manifest, lock, &target) else {
            continue;
        };
        for (version, candidate) in candidates {
            if target
                .validate_change(kind, lock, &candidate, &version)
                .is_err()
            {
                continue;
            }
            if budget == 0 {
                return Err(CANDIDATE_UNAVAILABLE);
            }
            budget -= 1;
            let after = rescan(&candidate).map_err(|_| "review_candidate_scan_unverified")?;
            if target.ineligible(before, &after).is_none() {
                return Ok(ReviewHint {
                    file,
                    kind,
                    package: target.name,
                });
            }
        }
    }
    Err(CANDIDATE_UNAVAILABLE)
}

fn freshness_gap(profile: &Profile, kind: Kind, now: Option<u64>) -> Option<&'static str> {
    match now.map(|now| profile.freshness(kind, now)) {
        Some(Freshness::Current { .. }) => None,
        Some(Freshness::Stale { .. }) => Some("osv_database_stale"),
        Some(Freshness::Unknown) => Some("osv_database_age_unknown"),
        Some(Freshness::ClockError { .. }) | None => Some("osv_database_clock_error"),
    }
}

fn findings(scan: &LockScan) -> Vec<Finding> {
    scan.findings
        .iter()
        .map(|_| Finding {
            rule: "dependency_advisory".into(),
            action: Action::Review,
            line: None,
            copied_at: None,
        })
        .collect()
}

fn sandbox(
    exe: &Path,
    args: &[&str],
    input: &Path,
    scratch: &Path,
) -> Result<Output, &'static str> {
    isolate::run_osv(exe, args, input, scratch).map_err(|failure| match failure {
        isolate::Failure::Unavailable => ISOLATION_UNAVAILABLE,
        isolate::Failure::Error => "osv_scan_failed",
    })
}

fn scan_error(error: &str) -> Outcome {
    match error {
        ISOLATION_UNAVAILABLE => Outcome::Missing(ISOLATION_UNAVAILABLE),
        SCANNER_UNAVAILABLE => Outcome::Missing(SCANNER_UNAVAILABLE),
        CHANGED => Outcome::Failed(CHANGED),
        _ => crate::guard::stopped_osv(error)
            .map_or(Outcome::Failed("osv_scan_failed"), Outcome::Missing),
    }
}

fn index(kind: Kind) -> usize {
    match kind {
        Kind::Next => 0,
        Kind::Rust => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use concierge_core::guard::worktree::plan;

    #[test]
    fn invalid_frozen_input_and_conflicting_npm_locks_never_open_settings() {
        let root = Path::new("/not-a-project");
        let mut dependencies = Dependencies::new(root);
        let path = b"package-lock.json";
        let bytes = b"frozen lock";
        let key = plan::tasks(1, path, Some(bytes), None).pop().unwrap();
        assert!(matches!(
            dependencies.inspect(&key, path, b"replacement"),
            Outcome::Failed("evidence_mismatch")
        ));
        dependencies.exclude_kind(Kind::Next);
        assert!(matches!(
            dependencies.inspect(&key, path, bytes),
            Outcome::Missing("dependency_npm_locks_conflict")
        ));
        assert!(dependencies.settings.is_none());
        assert!(dependencies.scanner.is_none());
    }

    #[test]
    fn freshness_expiry_keeps_positive_findings_and_invalidates_hint() {
        let mut outcome = Outcome::Checked(vec![Finding {
            rule: "dependency_advisory".into(),
            action: Action::Review,
            line: None,
            copied_at: None,
        }]);
        let mut hint = Some(Ok(ReviewHint {
            file: 1,
            kind: Kind::Rust,
            package: "fixture".into(),
        }));
        apply_freshness_gap(&mut outcome, &mut hint, "osv_database_stale");
        assert!(
            matches!(outcome, Outcome::Incomplete(ref hits, "osv_database_stale") if hits.len() == 1 && hits[0].action == Action::Review)
        );
        assert!(matches!(hint, Some(Err("osv_database_stale"))));
    }
}
