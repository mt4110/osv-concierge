//! A checkpoint covers contiguous collector pulses, including heartbeats.
use crate::{digest::valid_digest, strict_json};
use alloc::string::String;
use serde::{Deserialize, Serialize};
pub const MAX_BYTES: u64 = 128 * 1024 * 1024;
pub const INTAKE_ROWS: u64 = 64;
pub const INTAKE_BYTES: u64 = 1024 * 1024;
pub const MAX_ROWS: u64 = 50_000;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub schema: u32,
    pub config: String,
    pub generation: u64,
    pub previous: String,
    pub from: u64,
    pub through: u64,
    pub source_head: String,
    pub raw_bytes: u64,
    pub gzip_sha256: String,
}
impl Checkpoint {
    pub fn parse(
        bytes: &[u8],
        id: &str,
        generation: u64,
        previous: &str,
        from: u64,
    ) -> Result<Self, String> {
        let c: Self = strict_json::decode(bytes)?;
        if !matches!(c.schema, 1 | 2)
            || c.config != id
            || c.generation != generation
            || c.previous != previous
            || c.from != from
            || c.through <= from
            || c.through > 999_999_999_999
            || c.through - from > MAX_ROWS
            || !(1..=MAX_BYTES).contains(&c.raw_bytes)
            || (c.schema == 2
                && (c.through - from > INTAKE_ROWS
                    || (c.through - from > 1 && c.raw_bytes > INTAKE_BYTES)))
            || !valid_digest(&c.source_head)
            || !valid_digest(&c.gzip_sha256)
        {
            return Err("collector checkpoint order, identity or bounds changed".into());
        }
        Ok(c)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub config: String,
    pub through: u64,
    pub source_head: String,
}
impl Retirement {
    pub fn parse(bytes: &[u8], id: &str) -> Result<Self, String> {
        let m: Self = strict_json::decode(bytes)?;
        if m.config != id || m.through == 0 || !valid_digest(&m.source_head) {
            return Err("invalid retirement".into());
        }
        Ok(m)
    }
}

#[test]
fn collector_seals_are_contiguous_and_bounded() {
    use crate::digest::digest;
    let mut c = Checkpoint {
        schema: 1,
        config: digest(b"id"),
        generation: 2,
        previous: digest(b"first"),
        from: 5,
        through: MAX_ROWS + 5,
        source_head: digest(b"pulse"),
        raw_bytes: MAX_BYTES,
        gzip_sha256: digest(b"pack"),
    };
    let check = |s: &Checkpoint| {
        Checkpoint::parse(
            &serde_json::to_vec(s).unwrap(),
            &digest(b"id"),
            2,
            &digest(b"first"),
            5,
        )
    };
    assert!(check(&c).is_ok());
    c.through += 1;
    assert!(check(&c).is_err());
    c.through = 4;
    assert!(check(&c).is_err());
    c.through = 6;
    c.raw_bytes += 1;
    assert!(check(&c).is_err());
    c.raw_bytes = 1;
    c.previous = digest(b"fork");
    assert!(check(&c).is_err());
    c.previous = digest(b"first");
    c.config = digest(b"wrong");
    assert!(check(&c).is_err());
    c.config = digest(b"id");
    c.schema = 2;
    c.through = 5 + INTAKE_ROWS;
    c.raw_bytes = INTAKE_BYTES;
    assert!(check(&c).is_ok());
    c.through += 1;
    assert!(check(&c).is_err());
    c.through -= 1;
    c.raw_bytes += 1;
    assert!(check(&c).is_err());
    c.through = 6;
    assert!(check(&c).is_ok());
}
