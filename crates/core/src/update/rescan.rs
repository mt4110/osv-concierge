//! Re-evaluate both signed lockfiles over an ordered, explicitly supplied
//! database and ECS history. Neither old decisions nor previous JSON are trusted.
pub mod archive;
pub mod delivery;
pub mod fleet;
pub mod ledger;
mod lifecycle;
pub mod queue;
#[cfg(test)]
mod tests;
pub mod watch;
use super::{Capture, Lock, execution, remediation::Verified, runtime::Assessment};
use crate::{
    digest::{digest, valid_digest},
    ecs,
    osv::{Finding, Inventory},
    release::Evidence,
    strict_json,
};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
pub use lifecycle::Status;
use lifecycle::Tracker;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    schema: u32,
    pub as_of: u64,
    pub max_age: u64,
    pub max_database_age: u64,
    pub rounds: Vec<Round>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Round {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    pub at: u64,
    pub database_at: u64,
    pub database: String,
    pub database_sha256: String,
    pub capture: String,
    pub capture_sha256: String,
}

impl History {
    pub fn parse(bytes: &[u8], built: u64) -> Result<Self, String> {
        Self::parse_inner(bytes, built, false)
    }
    pub fn parse_signed(bytes: &[u8], built: u64) -> Result<Self, String> {
        Self::parse_inner(bytes, built, true)
    }
    fn parse_inner(bytes: &[u8], built: u64, signed: bool) -> Result<Self, String> {
        let h: Self = strict_json::decode(bytes)?;
        let queued = signed && h.schema == 2;
        if (!queued && h.schema != 1)
            || h.rounds.is_empty()
            || h.rounds.len() > 64
            || h.max_age == 0
            || h.max_database_age == 0
        {
            return Err("expected 1..64 rounds and positive age limits".into());
        }
        let mut last = None::<&Round>;
        let mut seen = BTreeSet::new();
        for r in &h.rounds {
            let filename = |n: &str, ext: &str| super::plan::component(n) && n.ends_with(ext);
            if queued != r.sequence.is_some()
                || r.sequence == Some(0)
                || (queued && r.at != h.as_of)
                || r.at < built
                || r.at > h.as_of
                || r.database_at > r.at
                || r.database_at == 0
                || !valid_digest(&r.database_sha256)
                || !valid_digest(&r.capture_sha256)
                || !filename(&r.database, ".zip")
                || !filename(&r.capture, ".json")
                || last.is_some_and(|p| {
                    (if queued {
                        p.sequence.and_then(|n| n.checked_add(1)) != r.sequence
                    } else {
                        r.at <= p.at
                    }) || r.database_at < p.database_at
                        || (r.database_sha256 == p.database_sha256)
                            != (r.database_at == p.database_at)
                })
            {
                return Err("invalid chronology, digest or filename in rescan history".into());
            }
            if last.is_none_or(|p| p.database_sha256 != r.database_sha256)
                && !seen.insert(&r.database_sha256)
            {
                return Err("database rollback in rescan history".into());
            }
            last = Some(r);
        }
        Ok(h)
    }
}
#[derive(Serialize)]
pub struct ImageScan<'a> {
    pub manifest_sha256: &'a str,
    pub lock_sha256: &'a str,
    pub scan_sha256: String,
    pub findings: Vec<Detection<'a>>,
    pub no_longer_reported: Vec<Finding>,
    pub missing_prior_findings: bool,
}
#[derive(Serialize)]
pub struct Detection<'a> {
    #[serde(flatten)]
    finding: Finding,
    change: &'static str,
    runtime: Option<&'a Assessment>,
}

#[derive(Serialize)]
pub struct Check<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence: Option<u64>,
    pub at: u64,
    pub database_sha256: &'a str,
    pub database_at: u64,
    pub capture_sha256: &'a str,
    pub observed_at: u64,
    pub fresh: bool,
    pub observation_fresh: bool,
    pub database_fresh: bool,
    pub complete: bool,
    coverage: ecs::Coverage,
    pub expected: usize,
    pub baseline_tasks: usize,
    pub candidate_tasks: usize,
    pub unmatched: usize,
    pub baseline: ImageScan<'a>,
    pub candidate: ImageScan<'a>,
    pub issues: Vec<lifecycle::Issue>,
    pub status: Status,
}

pub struct Monitor<'a> {
    proof: &'a Verified,
    locks: [Lock; 2],
    previous: [Inventory; 2],
    known: [BTreeSet<Finding>; 2],
    tracker: Tracker,
    observed: Option<u64>,
    next: usize,
}
/// Restore only after authenticating the enclosing segment and its predecessor.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    previous: [BTreeSet<Finding>; 2],
    known: [BTreeSet<Finding>; 2],
    tracker: Vec<(lifecycle::Key, lifecycle::Memory)>,
    observed: u64,
}
impl Checkpoint {
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        strict_json::decode(bytes)
    }
    pub fn observed(&self) -> u64 {
        self.observed
    }
}
impl Verified {
    pub fn scanner(&self) -> (&str, &str) {
        let v = &self.proof.validation;
        (&v.image, &v.tool_versions)
    }
    pub fn original_database(&self) -> &str {
        &self.proof.validation.database_sha256
    }
    pub fn images(&self) -> [&Evidence; 2] {
        [&self.proof.baseline, &self.proof.candidate]
    }
}
impl<'a> Monitor<'a> {
    pub fn new(proof: &'a Verified, bytes: &[Vec<u8>; 2]) -> Result<Self, String> {
        let names =
            super::remediation::target_names(&proof.proof.generation, &proof.proof.validation)?;
        let parse = |i: usize| {
            let e = proof.images()[i];
            if digest(&bytes[i]) != e.lock_sha256 {
                return Err("signed lockfile changed".into());
            }
            Lock::graph(&bytes[i], &names, e.kind)
        };
        let previous = [
            proof.case.baseline.report.inventory()?,
            proof.case.candidates[0].artifact.report.inventory()?,
        ];
        Ok(Self {
            proof,
            locks: [parse(0)?, parse(1)?],
            tracker: Tracker::new(&previous),
            known: previous.each_ref().map(|inv| inv.findings.clone()),
            previous,
            observed: None,
            next: 0,
        })
    }
    pub fn resume(&mut self, state: Checkpoint) {
        for (inv, findings) in self.previous.iter_mut().zip(state.previous) {
            inv.findings = findings;
        }
        self.known = state.known;
        self.tracker = Tracker(state.tracker.into_iter().collect());
        self.observed = Some(state.observed);
    }

    pub fn finish(self) -> Result<Checkpoint, String> {
        Ok(Checkpoint {
            previous: self.previous.map(|v| v.findings),
            known: self.known,
            tracker: self.tracker.0.into_iter().collect(),
            observed: self.observed.ok_or("empty checkpoint")?,
        })
    }

    pub fn observe(
        &mut self,
        history: &'a History,
        index: usize,
        ecs_bytes: &[u8],
        scans: &[Capture; 2],
    ) -> Result<Check<'a>, String> {
        let r = history.rounds.get(index).ok_or("missing check")?;
        if index != self.next
            || (index > 0
                && r.database_sha256 == self.proof.original_database()
                && history.rounds[index - 1].database_sha256 != r.database_sha256)
        {
            return Err("missing round or rollback to build database".into());
        }
        if digest(ecs_bytes) != r.capture_sha256 {
            return Err("capture digest mismatch".into());
        }
        let p = &self.proof.proof;
        let (mut list, mut coverage) =
            ecs::observations(&p.candidate.service, ecs_bytes, p.candidate.built_at)?;
        if list.len() != 1 {
            return Err("one ECS snapshot required per round".into());
        }
        let o = list.pop().ok_or("missing ECS snapshot")?;
        if o.at > r.at || self.observed.is_some_and(|t| t >= o.at) {
            return Err("repeated, future or reordered ECS observation".into());
        }
        let now = if index + 1 == history.rounds.len() {
            history.as_of
        } else {
            r.at
        };
        let observation_fresh = now.saturating_sub(o.at) <= history.max_age;
        let database_fresh = now.saturating_sub(r.database_at) <= history.max_database_age;
        let fresh = observation_fresh && database_fresh;
        let images = self.proof.images();
        let running = images.map(|e| {
            o.running
                .iter()
                .filter(|i| i.digest == e.manifest_sha256)
                .count()
        });
        let unmatched = o.running.len() - running[0] - running[1];
        let complete =
            o.complete && o.expected > 0 && o.running.len() == o.expected && unmatched == 0;
        let scan = |i: usize| -> Result<_, String> {
            let result = execution::interpret(&scans[i], &self.locks[i]);
            let (_, inv) = result
                .report
                .ok_or("OSV scan failed or did not cover signed lockfile")?;
            if inv.findings.len() > 4096 {
                return Err("too many rescan findings".into());
            }
            let before = &self.previous[i].findings;
            let sample = p
                .runtime
                .as_ref()
                .map(|pair| [&pair.baseline, &pair.candidate][i]);
            let findings = inv
                .findings
                .iter()
                .map(|f| Detection {
                    finding: f.clone(),
                    change: if before.contains(f) {
                        "continuing"
                    } else {
                        "new"
                    },
                    runtime: sample
                        .and_then(|s| s.packages.get(&f.package.name))
                        .filter(|a| a.version == f.package.version),
                })
                .collect();
            let image = ImageScan {
                manifest_sha256: &images[i].manifest_sha256,
                lock_sha256: &images[i].lock_sha256,
                scan_sha256: digest(&scans[i].stdout),
                findings,
                no_longer_reported: before.difference(&inv.findings).cloned().collect(),
                missing_prior_findings: !self.known[i].is_subset(&inv.findings),
            };
            Ok((inv, image))
        };
        let (a, baseline) = scan(0)?;
        let (b, candidate) = scan(1)?;
        let current = [a, b];
        let (issues, status) = self.tracker.advance(&current, running, fresh, complete)?;
        for (known, inventory) in self.known.iter_mut().zip(&current) {
            known.extend(inventory.findings.iter().cloned());
            if known.len() > 4096 {
                return Err("rescan finding limit exceeded".into());
            }
        }
        self.previous = current;
        self.observed = Some(o.at);
        self.next += 1;
        Ok(Check {
            sequence: r.sequence,
            at: r.at,
            database_at: r.database_at,
            database_sha256: &r.database_sha256,
            capture_sha256: &r.capture_sha256,
            observed_at: o.at,
            fresh,
            observation_fresh,
            database_fresh,
            complete,
            coverage: coverage.pop().ok_or("missing ECS coverage")?,
            expected: o.expected,
            baseline_tasks: running[0],
            candidate_tasks: running[1],
            unmatched,
            baseline,
            candidate,
            issues,
            status,
        })
    }
}
