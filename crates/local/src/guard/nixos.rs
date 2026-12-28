//! Read independently pinned local snapshots. Never invoke Nix or evaluate user expressions.
mod anchore;
use super::{Issue, snapshot::Frozen, trust};
use concierge_core::{
    digest::valid_digest,
    guard::{
        Outcome,
        nixos::{self, Report},
    },
};
use std::{io::Read, path::Path};

fn outcome(error: Issue) -> Outcome {
    match error {
        Issue::Error(reason) => Outcome::Failed(reason),
        Issue::Missing(reason) => Outcome::Missing(reason),
    }
}
struct Saved {
    frozen: Frozen,
    bytes: Vec<u8>,
}
impl Saved {
    fn open(
        path: &Path,
        pin: &str,
        tmp: &Path,
        name: &str,
        invalid: &'static str,
    ) -> Result<Self, Issue> {
        let input = Frozen::freeze(
            path,
            tmp.join(name),
            concierge_core::MAX_INPUT,
            invalid,
            "nix_private_input",
            "nix_input_changed",
        )?;
        if !valid_digest(pin) || input.digest() != pin {
            return Err(Issue::Error("nix_digest_mismatch"));
        }
        let mut bytes = Vec::new();
        input
            .read()?
            .take(concierge_core::MAX_INPUT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Issue::Error(invalid))?;
        if bytes.len() as u64 > concierge_core::MAX_INPUT
            || concierge_core::digest::digest(&bytes) != pin
        {
            return Err(Issue::Error("nix_input_changed"));
        }
        Ok(Self {
            frozen: input,
            bytes,
        })
    }
    fn input(&self) -> ([u8; 32], &[u8]) {
        (self.frozen.sha, &self.bytes)
    }
}

pub fn inspect(path: &Path, pin: &str, db: Option<(&Path, &str)>) -> Report {
    inspect_reviewed(path, pin, db, None)
}
pub fn inspect_reviewed(
    path: &Path,
    pin: &str,
    db: Option<(&Path, &str)>,
    review: Option<(&Path, &str)>,
) -> Report {
    let run = || -> Result<Report, Issue> {
        let tmp = trust::temp(path)?;
        let capture = Saved::open(path, pin, tmp.path(), "closure", "nix_capture_invalid")?;
        let feed = db
            .ok_or(Issue::Missing("nix_db_required"))
            .and_then(|(path, pin)| Saved::open(path, pin, tmp.path(), "feed", "nix_db_invalid"));
        let review = review
            .map(|(path, pin)| Saved::open(path, pin, tmp.path(), "review", "nix_review_invalid"))
            .transpose();
        let parsed = feed
            .as_ref()
            .map_err(|e| outcome(*e))
            .and_then(|file| anchore::load(&file.bytes));
        let now = trust::now()?;
        let assess = |at| {
            let input = match (&feed, &parsed, &review) {
                (_, _, Err(issue)) => Err(outcome(*issue)),
                (_, Err(Outcome::Missing(code)), _) => Err(Outcome::Missing(code)),
                (_, Err(Outcome::Failed(code)), _) => Err(Outcome::Failed(code)),
                (Ok(file), Ok(Some(scan)), Ok(records)) => Ok((
                    file.frozen.sha,
                    nixos::Database::Anchore(scan, records.as_ref().map(Saved::input)),
                )),
                (Ok(file), Ok(None), Ok(None)) => {
                    Ok((file.frozen.sha, nixos::Database::Releases(&file.bytes)))
                }
                _ => Err(Outcome::Failed("nix_review_invalid")),
            };
            nixos::inspect(Ok(capture.input()), input, at)
        };
        let mut report = assess(now);
        let end = trust::now()?;
        if end < now {
            return Err(Issue::Error("clock_error"));
        }
        if now != end {
            report = assess(end);
        }
        capture.frozen.recheck()?;
        if let Ok(Some(file)) = review {
            file.frozen.recheck()?
        }
        if let Ok(feed) = feed {
            feed.frozen.recheck()?
        }
        Ok(report)
    };
    run().unwrap_or_else(|issue| {
        nixos::assess(
            Err(outcome(issue)),
            Err(Outcome::Missing("nix_closure_required")),
            0,
        )
    })
}
