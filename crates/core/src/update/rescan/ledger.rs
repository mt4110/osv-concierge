//! Rules for authenticated database releases and append-only rescan segments.
use super::History;
use crate::{digest::valid_digest, release::Kind, strict_json};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

pub const FIRST: &str = "init";

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub schema: u32,
    pub kind: Kind,
    pub serial: u64,
    pub previous: String,
    pub published: u64,
    pub expires: u64,
    pub sha256: String,
}

impl Release {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let v: Self = strict_json::decode(bytes)?;
        v.validate()?;
        Ok(v)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != 1
            || self.serial == 0
            || self.published == 0
            || self.expires <= self.published
            || !valid_digest(&self.sha256)
            || if self.serial == 1 {
                self.previous != FIRST
            } else {
                !valid_digest(&self.previous)
            }
        {
            return Err("invalid database release".into());
        }
        Ok(())
    }
    pub fn valid_at(&self, now: u64) -> Result<(), String> {
        if now < self.published || now >= self.expires {
            return Err("future or expired database release".into());
        }
        Ok(())
    }
    pub fn check_batch(&self, h: &History, now: u64) -> Result<(), String> {
        self.valid_at(now)?;
        if h.as_of != now
            || now - self.published > h.max_database_age
            || h.rounds
                .iter()
                .any(|r| r.database_sha256 != self.sha256 || r.database_at != self.published)
        {
            return Err(
                "history does not match current trusted database or evaluation time".into(),
            );
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Feed {
    releases: Vec<(String, Release)>,
    seen: BTreeSet<String>,
}
impl Feed {
    pub fn accept(&mut self, id: String, r: Release) -> Result<(), String> {
        r.validate()?;
        if !valid_digest(&id)
            || r.serial != self.releases.len() as u64 + 1
            || self.releases.last().is_some_and(|(pin, p)| {
                r.previous != *pin || r.kind != p.kind || r.published <= p.published
            })
            || !self.seen.insert(r.sha256.clone())
        {
            return Err("database gap, rollback or conflicting release".into());
        }
        self.releases.push((id, r));
        Ok(())
    }
    pub fn get(&self, serial: u64, pin: &str) -> Result<&Release, String> {
        self.releases
            .get(
                usize::try_from(serial)
                    .ok()
                    .and_then(|v| v.checked_sub(1))
                    .ok_or("invalid serial")?,
            )
            .filter(|(id, _)| id == pin)
            .map(|(_, r)| r)
            .ok_or_else(|| "database release not in trusted feed".into())
    }
    pub fn latest(&self) -> Result<&Release, String> {
        self.releases
            .last()
            .map(|(_, r)| r)
            .ok_or_else(|| "empty database feed".into())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub schema: u32,
    pub sequence: u64,
    pub previous: String,
    pub proof_sha256: String,
    pub database_serial: u64,
    pub release_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_last: Option<u64>,
    pub total_rounds: u64,
    pub as_of: u64,
    pub max_age: u64,
    pub max_database_age: u64,
    pub observed: u64,
    pub files: BTreeMap<String, String>,
}
impl Segment {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        strict_json::decode(bytes)
    }
    pub fn check(
        &self,
        prior: Option<&Self>,
        head: &str,
        feed: &Feed,
        h: &History,
    ) -> Result<(), String> {
        let db = feed.get(self.database_serial, &self.release_sha256)?;
        db.check_batch(h, self.as_of)?;
        let prev = prior.and_then(|p| p.queue_last);
        let first = h.rounds.first().ok_or("empty history")?.sequence;
        if self.queue_last != h.rounds.last().and_then(|r| r.sequence)
            || ((first.is_some() || prev.is_some())
                && first != Some(prev.unwrap_or(0).checked_add(1).ok_or("queue overflow")?))
        {
            return Err("queue sequence discontinuity".into());
        }
        if self.schema != 1
            || self.previous != head
            || !valid_digest(&self.proof_sha256)
            || self.sequence
                != prior
                    .map_or(0, |p| p.sequence)
                    .checked_add(1)
                    .ok_or("sequence overflow")?
            || self.total_rounds
                != prior
                    .map_or(0, |p| p.total_rounds)
                    .checked_add(h.rounds.len() as u64)
                    .ok_or("round overflow")?
            || self.max_age != h.max_age
            || self.max_database_age != h.max_database_age
            || self.observed > self.as_of
            || self.observed == 0
        {
            return Err("invalid segment link, count or policy".into());
        }
        if let Some(p) = prior {
            if p.proof_sha256 != self.proof_sha256
                || p.database_serial > self.database_serial
                || p.as_of >= h.rounds[0].at
                || p.observed >= self.observed
                || p.max_age != self.max_age
                || p.max_database_age != self.max_database_age
            {
                return Err("proof, database, clock or policy changed across segments".into());
            }
        } else if head != FIRST {
            return Err("missing first segment".into());
        }
        Ok(())
    }
}

/// Audit the signed report against its original batch, independently of Docker.
#[derive(Deserialize)]
pub struct Recorded {
    report_signed: bool,
    proof_sha256: String,
    history_sha256: String,
    journal: Position,
    checks: Vec<Observation>,
}
#[derive(Deserialize)]
struct Position {
    sequence: u64,
    first_round: u64,
    release_sha256: String,
    observation_gaps: Vec<Gap>,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub struct Gap {
    pub after: u64,
    pub until: u64,
}
#[derive(Deserialize)]
struct Observation {
    sequence: Option<u64>,
    observed_at: u64,
    at: u64,
    database_sha256: String,
    capture_sha256: String,
}
impl Recorded {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        strict_json::decode(bytes)
    }
    pub fn audit(&self, prior: Option<&Segment>, s: &Segment, h: &History) -> Result<u64, String> {
        if !self.report_signed
            || self.proof_sha256 != s.proof_sha256
            || s.files.get("history.json") != Some(&self.history_sha256)
            || self.journal.sequence != s.sequence
            || self.journal.release_sha256 != s.release_sha256
            || self.journal.first_round != prior.map_or(0, |p| p.total_rounds) + 1
            || self.checks.len() != h.rounds.len()
        {
            return Err("report does not match signed batch".into());
        }
        let mut gaps = Vec::new();
        let mut previous = prior.map(|p| p.observed);
        for (check, r) in self.checks.iter().zip(&h.rounds) {
            if check.sequence != r.sequence
                || check.at != r.at
                || check.database_sha256 != r.database_sha256
                || check.capture_sha256 != r.capture_sha256
                || check.observed_at > check.at
                || previous.is_some_and(|t| t >= check.observed_at)
            {
                return Err("missing or inconsistent recorded observation".into());
            }
            if let Some(after) = previous
                && check.observed_at - after > h.max_age
            {
                gaps.push(Gap {
                    after,
                    until: check.observed_at,
                });
            }
            previous = Some(check.observed_at);
        }
        if previous != Some(s.observed) || gaps != self.journal.observation_gaps {
            return Err("observation chronology or coverage mismatch".into());
        }
        Ok(gaps.len() as u64)
    }
}
