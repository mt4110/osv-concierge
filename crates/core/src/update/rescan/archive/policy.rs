//! Scheduling policy is independent of the signed monitor configuration.
use crate::{digest::valid_digest, strict_json};
use alloc::string::String;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: u32,
    pub mount: String,
    pub media_pin: String,
    pub free_watermark_bytes: u64,
    pub staging_reserve_bytes: u64,
    pub max_unsealed_records: u64,
    pub max_unsealed_seconds: u64,
    pub hot_seconds: u64,
    pub archive_min_seconds: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Stamp {
    pub at: u64,
    pub policy: String,
}
impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let p: Self = strict_json::decode(bytes)?;
        if p.schema != 1
            || !p.mount.starts_with('/')
            || !valid_digest(&p.media_pin)
            || p.staging_reserve_bytes == 0
            || p.free_watermark_bytes <= p.staging_reserve_bytes
            || p.max_unsealed_seconds == 0
            || !(1..=super::MAX_RECORDS).contains(&p.max_unsealed_records)
            || p.hot_seconds == 0
            || p.archive_min_seconds < p.hot_seconds
        {
            return Err("invalid archive policy thresholds or media identity".into());
        }
        Ok(p)
    }
    pub fn reason(
        &self,
        records: u64,
        smallest_free: u64,
        previous: Option<u64>,
        now: u64,
    ) -> Result<Option<&'static str>, String> {
        if now == 0 || previous.is_some_and(|then| then > now) {
            return Err("archive clock moved backwards".into());
        }
        Ok(if records == 0 {
            None
        } else if smallest_free <= self.free_watermark_bytes {
            Some("capacity")
        } else if records >= self.max_unsealed_records {
            Some("record_limit")
        } else if previous.is_none_or(|p| now - p >= self.max_unsealed_seconds) {
            Some("age")
        } else {
            None
        })
    }
}

#[test]
fn thresholds_and_clock() {
    let p = Policy {
        schema: 1,
        mount: "/test".into(),
        media_pin: crate::digest::digest(b"test"),
        free_watermark_bytes: 10,
        staging_reserve_bytes: 1,
        max_unsealed_records: 20,
        max_unsealed_seconds: 100,
        hot_seconds: 200,
        archive_min_seconds: 300,
    };
    assert_eq!(p.reason(0, 0, None, 200).unwrap(), None);
    assert_eq!(p.reason(1, 10, Some(101), 200).unwrap(), Some("capacity"));
    assert_eq!(
        p.reason(20, 11, Some(101), 200).unwrap(),
        Some("record_limit")
    );
    assert_eq!(p.reason(1, 11, Some(101), 200).unwrap(), None);
    assert_eq!(p.reason(1, 11, Some(100), 200).unwrap(), Some("age"));
    assert!(p.reason(1, 11, Some(201), 200).is_err());
}
