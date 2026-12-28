//! Age of an OSV export, independent of when the local copy was downloaded.
use serde::Serialize;

pub const DAY: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Freshness {
    // A local snapshot has a hash, but no trusted HTTP timestamp.
    Unknown,
    Current {
        modified_at: u64,
        fetched_at: u64,
        age_seconds: u64,
    },
    Stale {
        modified_at: u64,
        fetched_at: u64,
        age_seconds: u64,
    },
    ClockError {
        modified_at: u64,
        fetched_at: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Export {
    pub modified_at: u64,
    pub fetched_at: u64,
}

impl Export {
    pub fn at(self, now: u64) -> Freshness {
        let Self {
            modified_at,
            fetched_at,
        } = self;
        if modified_at > fetched_at || now < fetched_at {
            return Freshness::ClockError {
                modified_at,
                fetched_at,
            };
        }
        let age_seconds = now - modified_at;
        if age_seconds >= DAY {
            Freshness::Stale {
                modified_at,
                fetched_at,
                age_seconds,
            }
        } else {
            Freshness::Current {
                modified_at,
                fetched_at,
                age_seconds,
            }
        }
    }

    /// Never reset the age of a cached object by downloading it again.
    pub fn accept(self, previous: Option<(Self, &str)>, hash: &str) -> Result<(), &'static str> {
        match self.at(self.fetched_at) {
            Freshness::Current { .. } => (),
            Freshness::Stale { .. } => {
                return Err(
                    "配布元の DB が更新後24時間以上経過しています。時間をおいて再実行してください。",
                );
            }
            _ => return Err("DB の更新時刻が未来です。端末の時計を確認してください。"),
        }
        if let Some((old, old_hash)) = previous {
            if self.fetched_at < old.fetched_at || self.modified_at < old.modified_at {
                return Err("DB または時計の巻き戻りを検出しました。");
            }
            if self.modified_at == old.modified_at && old_hash != hash {
                return Err("同一の更新時刻に異なる DB が配布されました。");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn age_starts_at_publication_even_on_retrieval_or_clock_rollback() {
        let old = Export {
            modified_at: DAY,
            fetched_at: DAY + 2,
        };
        assert!(matches!(old.at(DAY * 2 - 1), Freshness::Current { .. }));
        assert!(matches!(old.at(DAY * 2), Freshness::Stale { .. }));
        assert!(matches!(old.at(DAY + 1), Freshness::ClockError { .. }));
        let copy = Export {
            fetched_at: DAY * 2,
            ..old
        };
        assert!(copy.accept(Some((old, "same")), "same").is_err());
    }

    #[test]
    fn reject_older_future_and_conflicting_exports() {
        let old = Export {
            modified_at: 100,
            fetched_at: 105,
        };
        let accept = |modified_at, hash| {
            Export {
                modified_at,
                fetched_at: 110,
            }
            .accept(Some((old, "one")), hash)
        };
        assert!(accept(99, "one").is_err());
        assert!(accept(111, "one").is_err());
        assert!(accept(100, "two").is_err());
        assert!(accept(100, "one").is_ok());
        assert!(accept(101, "two").is_ok());
    }
}
