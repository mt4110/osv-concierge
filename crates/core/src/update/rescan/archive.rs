//! Immutable, contiguous incremental generations. Stream order is a wire contract.
use crate::{digest::valid_digest, strict_json};
use alloc::string::String;
use serde::{Deserialize, Serialize};

pub mod policy;
use policy::Stamp;

pub const STREAMS: usize = 6;
pub const MAX_RAW: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_RECORDS: u64 = 500_000;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum Stream {
    Database,
    Journal,
    Receipts,
    Inbox,
    Source,
    Guards,
}
impl Stream {
    pub const ALL: [Self; STREAMS] = [
        Self::Database,
        Self::Journal,
        Self::Receipts,
        Self::Inbox,
        Self::Source,
        Self::Guards,
    ];
    pub fn path(self) -> &'static str {
        match self {
            Self::Database => "db",
            Self::Journal => "journal",
            Self::Receipts => "anchor/records",
            Self::Inbox => "anchor/inbox",
            Self::Source => "outbox/records",
            Self::Guards => "anchor/guards",
        }
    }
}
pub type Position = [u64; STREAMS];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    pub schema: u32,
    pub config: String,
    pub generation: u64,
    pub previous: String,
    pub from: Position,
    pub through: Position,
    pub heads: [String; STREAMS],
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub archive_sha256: String,
    pub index_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Stamp>,
}
impl Seal {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        strict_json::decode(bytes)
    }
    pub fn check(
        &self,
        id: &str,
        number: u64,
        previous: &str,
        start: Position,
    ) -> Result<u64, String> {
        if self.schema != 1
            || self.config != id
            || self.generation != number
            || self.previous != previous
            || self.from != start
            || self.raw_bytes == 0
            || self.raw_bytes > MAX_RAW
            || self.compressed_bytes == 0
            || self.compressed_bytes > MAX_RAW
            || !valid_digest(&self.archive_sha256)
            || !valid_digest(&self.index_sha256)
            || self
                .schedule
                .as_ref()
                .is_some_and(|s| s.at == 0 || !valid_digest(&s.policy))
        {
            return Err("invalid archive checkpoint or predecessor".into());
        }
        let mut records = 0;
        for (i, &end) in self.through.iter().enumerate() {
            if end > 999_999_999_999
                || end < self.from[i]
                || (if end == 0 {
                    self.heads[i] != "init"
                } else {
                    !valid_digest(&self.heads[i])
                })
            {
                return Err("invalid archive range".into());
            }
            records += end - self.from[i];
        }
        if records == 0 || records > MAX_RECORDS {
            return Err("seal 1..500000 new records per generation".into());
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::digest;
    #[test]
    fn reject_discontinuous_or_oversized_generation() {
        let id = digest(b"config");
        let previous = digest(b"first");
        let mut g = Seal {
            schema: 1,
            config: id.clone(),
            generation: 2,
            previous: previous.clone(),
            from: [1; STREAMS],
            through: [2; STREAMS],
            heads: core::array::from_fn(|_| digest(b"tip")),
            raw_bytes: MAX_RAW,
            compressed_bytes: 1,
            archive_sha256: digest(b"gz"),
            index_sha256: digest(b"index"),
            schedule: None,
        };
        let check = |s: &Seal| s.check(&id, 2, &previous, [1; STREAMS]);
        assert_eq!(check(&g).unwrap(), 6);
        assert!(g.check(&id, 2, "init", [1; STREAMS]).is_err());
        assert!(g.check(&id, 2, &previous, [0; STREAMS]).is_err());
        g.through[1] = 0;
        assert!(check(&g).is_err());
        g.through = g.from;
        assert!(check(&g).is_err());
        g.through[1] += MAX_RECORDS;
        assert_eq!(check(&g).unwrap(), MAX_RECORDS);
        g.through[1] += 1;
        assert!(check(&g).is_err());
        g.through[1] = 2;
        g.raw_bytes += 1;
        assert!(check(&g).is_err());
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub schema: u32,
    pub config: String,
    pub checkpoint: String,
    pub generation: u64,
    pub through: Position,
}
impl Retirement {
    pub fn parse(body: &[u8], id: &str) -> Result<Self, String> {
        let record: Self = strict_json::decode(body)?;
        if record.schema != 1
            || record.config != id
            || record.generation == 0
            || !valid_digest(&record.checkpoint)
        {
            return Err("retirement configuration mismatch".into());
        }
        Ok(record)
    }
}
