//! Receipt order authenticates delivery. Source sequence controls processing.
use crate::{
    digest::{digest, valid_digest},
    strict_json,
};
use alloc::{collections::BTreeMap, string::String};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub floor: u64,
    pub through: u64,
    pub received: u64,
    pub tail: String,
    pub missing: Option<u64>,
}
impl Progress {
    pub fn empty(floor: u64) -> Self {
        Self {
            floor,
            through: 0,
            received: 0,
            tail: "init".into(),
            missing: None,
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub schema: u32,
    pub config: String,
    pub previous: String,
    pub arrival: u64,
    pub sequence: u64,
    pub observed: u64,
    pub sha256: String,
}
pub struct Index {
    entries: BTreeMap<u64, Entry>,
    pub progress: Progress,
}
impl Index {
    pub fn new(previous: &Progress) -> Self {
        Self {
            entries: BTreeMap::new(),
            progress: Progress {
                through: previous.through,
                ..Progress::empty(previous.floor)
            },
        }
    }
    pub fn get(&self, seq: u64) -> Option<&Entry> {
        self.entries.get(&seq)
    }
    pub fn highest(&self) -> u64 {
        self.entries.keys().next_back().copied().unwrap_or(0)
    }
    pub fn validate(&self, seq: u64, at: u64, hash: &str) -> Result<bool, String> {
        if seq == 0 || seq > 999_999_999_999 || !valid_digest(hash) {
            return Err("invalid source sequence or digest".into());
        }
        if let Some(e) = self.get(seq) {
            return if e.observed == at && e.sha256 == hash {
                Ok(false)
            } else {
                Err("sequence already bound to different bytes".into())
            };
        }
        let (lo, time) = self
            .entries
            .range(..seq)
            .next_back()
            .map_or((0, self.progress.floor), |(&n, e)| (n, e.observed));
        if at.saturating_sub(time) < seq - lo
            || self
                .entries
                .range(seq..)
                .next()
                .is_some_and(|(&n, e)| e.observed.saturating_sub(at) < n - seq)
        {
            return Err("duplicate or reordered observation time".into());
        }
        Ok(true)
    }
    pub fn accept(&mut self, config: &str, bytes: &[u8], old: &Progress) -> Result<&Entry, String> {
        let e: Entry = strict_json::decode(bytes)?;
        if e.schema != 1
            || e.config != config
            || e.previous != self.progress.tail
            || e.arrival != self.progress.received + 1
            || !self.validate(e.sequence, e.observed, &e.sha256)?
        {
            return Err("invalid queue receipt chain".into());
        }
        self.progress.received = e.arrival;
        self.progress.tail = digest(bytes);
        if e.arrival == old.received && self.progress.tail != old.tail {
            return Err("queue branch changed".into());
        }
        Ok(self.entries.entry(e.sequence).or_insert(e))
    }
    pub fn check(&mut self, old: &Progress) -> Result<(), String> {
        if self.progress.received < old.received || old.through > self.progress.received {
            return Err("queue truncated".into());
        }
        self.progress.missing =
            (self.progress.through + 1..=self.highest()).find(|n| !self.entries.contains_key(n));
        Ok(())
    }
    pub fn audit(&self, history: &super::History) -> Result<(), String> {
        for round in &history.rounds {
            if let Some(n) = round.sequence
                && self.get(n).is_none_or(|e| e.sha256 != round.capture_sha256)
            {
                return Err("queued bytes differ from signed history".into());
            }
        }
        Ok(())
    }
    pub fn batch_end(&self) -> u64 {
        self.progress
            .missing
            .map_or_else(|| self.highest(), |n| n - 1)
            .min(self.progress.through + 64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn push(q: &mut Index, seq: u64, old: &Progress) {
        let e = Entry {
            schema: 1,
            config: "demo".into(),
            arrival: q.progress.received + 1,
            previous: q.progress.tail.clone(),
            sequence: seq,
            observed: seq + 100,
            sha256: digest(&seq.to_be_bytes()),
        };
        q.accept("demo", &serde_json::to_vec(&e).unwrap(), old)
            .unwrap();
    }
    #[test]
    fn detect_missing_delivery_and_switched_branch() {
        let old = Progress::empty(100);
        let mut q = Index::new(&old);
        push(&mut q, 1, &old);
        let pinned = q.progress.clone();
        let mut other = Index::new(&pinned);
        let entry = Entry {
            schema: 1,
            config: "demo".into(),
            arrival: 1,
            previous: "init".into(),
            sequence: 2,
            observed: 102,
            sha256: digest(b"different"),
        };
        let bytes = serde_json::to_vec(&entry).unwrap();
        assert!(other.check(&pinned).is_err());
        assert!(other.accept("demo", &bytes, &pinned).is_err());
        assert!(Index::new(&old).accept("wrong", &bytes, &old).is_err());
    }
    #[test]
    fn bounded_in_order_and_idempotent() {
        let old = Progress::empty(100);
        let mut q = Index::new(&old);
        for seq in (1..=67).rev().filter(|n| *n != 3) {
            push(&mut q, seq, &old);
        }
        q.check(&old).unwrap();
        assert_eq!(q.batch_end(), 2);
        assert_eq!(q.progress.missing, Some(3));
        assert!(!q.validate(1, 101, &digest(&1u64.to_be_bytes())).unwrap());
        assert!(q.validate(1, 101, &digest(b"different")).is_err());
        assert!(q.validate(3, 104, &digest(b"other")).is_err());
        push(&mut q, 3, &old);
        q.check(&old).unwrap();
        assert_eq!(q.batch_end(), 64);
        q.progress.through = 64;
        assert_eq!(q.batch_end(), 67);
        assert!(Index::new(&q.progress).check(&q.progress).is_err());
    }
}
