//! A supplier's approval is not an upstream signature or an instruction to
//! activate a release. The caller must pin the initial envelope out of band,
//! then verify every successor against the independently stored head.
use super::lifecycle::{Change, Detector, Lifecycle, Replacement};
use super::{Issue, Tool};
use Issue::{Error, Missing};
use ed25519_dalek::SigningKey;

mod manifest;
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests;

type Result<T> = std::result::Result<T, Issue>;
const INVALID: Issue = Error("invalid_guard_approval");
const ROLLBACK: Issue = Error("approval_rollback");
const PERIOD: u64 = 30 * 86_400;

fn parse_action(name: &str) -> Result<&'static str> {
    [
        "all",
        "gitleaks",
        "trivy",
        "revoke-gitleaks",
        "revoke-trivy",
        "revoke-key",
        "lifecycle",
    ]
    .into_iter()
    .find(|&s| s == name)
    .ok_or(Error("invalid_guard_action"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Review {
    checked: u64,
    expires: u64,
}

impl Review {
    fn new(now: u64) -> Result<Self> {
        Ok(Self {
            checked: now,
            expires: now.checked_add(PERIOD).ok_or(Error("clock_error"))?,
        })
    }

    fn follows(self, old: Self) -> bool {
        self == old || (self.checked > old.checked && self.expires >= old.expires)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Approval {
    binary: Review,
    rules: Review,
    revoked: Option<u64>,
}

impl Approval {
    fn new(now: u64) -> Result<Self> {
        let review = Review::new(now)?;
        Ok(Self {
            binary: review,
            rules: review,
            revoked: None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Record {
    pub seq: u64,
    pub id: String,
    pub key: [u8; 32],
    pub issued: u64,
    pub previous: Option<String>,
    pub lifecycle: Lifecycle,
    action: &'static str,
    key_revoked: Option<u64>,
    gitleaks: Approval,
    trivy: Approval,
}

impl Record {
    pub fn detector(&self, detector: Detector, now: u64) -> Result<()> {
        if now < self.issued {
            return Err(Error("clock_error"));
        }
        if self.key_revoked() {
            return Err(Missing("key_revoked"));
        }
        self.lifecycle.check(detector, now)
    }

    pub fn replacement(&self, now: u64) -> Result<Option<Replacement>> {
        let Some(active) = self.lifecycle.replacement else {
            return Ok(None);
        };
        self.detector(Detector::Betterleaks, now)?;
        active.check(now)?;
        Ok(Some(active))
    }
    pub fn key_revoked(&self) -> bool {
        self.key_revoked.is_some()
    }

    pub fn action(&self) -> &'static str {
        self.action
    }

    fn approval(&self, tool: Tool) -> Approval {
        match tool {
            Tool::Secret => self.gitleaks,
            Tool::Docker => self.trivy,
        }
    }

    pub fn deadline(&self, tool: Tool) -> u64 {
        let a = self.approval(tool);
        let expiry = a.binary.expires.min(a.rules.expires);
        let cutoff = self.lifecycle.cutoff(tool.into()).unwrap_or(expiry);
        expiry
            .min(cutoff)
            .min(a.revoked.unwrap_or(expiry))
            .min(self.key_revoked.unwrap_or(expiry))
    }

    pub fn check(&self, tool: Tool, now: u64) -> Result<()> {
        if now < self.issued {
            return Err(Error("clock_error"));
        }
        if self.key_revoked.is_some() {
            return Err(Missing("key_revoked"));
        }
        if self.approval(tool).revoked.is_some() {
            return Err(Missing("tool_revoked"));
        }
        self.lifecycle.check(tool.into(), now)?;
        if now >= self.deadline(tool) {
            return Err(Missing("approval_expired"));
        }
        Ok(())
    }

    pub fn follow(&self, old: &Record) -> Result<()> {
        if self.key != old.key {
            return Err(Error("approval_key_changed"));
        }
        if self.issued < old.issued
            || old.seq.checked_add(1) != Some(self.seq)
            || self.previous.as_ref() != Some(&old.id)
            || old.key_revoked.is_some()
        {
            return Err(ROLLBACK);
        }
        let revoking_key = self.action == "revoke-key";
        if self.key_revoked != revoking_key.then_some(self.issued) {
            return Err(ROLLBACK);
        }
        self.lifecycle
            .follow(&old.lifecycle, self.action == "lifecycle", self.issued)?;
        let mut matched = revoking_key || self.action == "lifecycle";
        for tool in [Tool::Secret, Tool::Docker] {
            let new = self.approval(tool);
            let prior = old.approval(tool);
            if prior.revoked.is_some() || !self.targets(tool) {
                if new != prior {
                    return Err(ROLLBACK);
                }
                continue;
            }
            matched = true;
            if self.action.starts_with("revoke-") {
                if new
                    != (Approval {
                        revoked: Some(self.issued),
                        ..prior
                    })
                {
                    return Err(ROLLBACK);
                }
            } else if new.revoked.is_some()
                || !new.binary.follows(prior.binary)
                || !new.rules.follows(prior.rules)
            {
                return Err(ROLLBACK);
            }
        }
        if !matched {
            return Err(ROLLBACK);
        }
        Ok(())
    }

    fn targets(&self, tool: Tool) -> bool {
        self.action == "all"
            || self.action.strip_prefix("revoke-").unwrap_or(self.action) == tool.name()
    }
}

/// Review dates come from an explicit supplier action, never file mtimes or
/// the time a receiving device happened to import the release.
pub(super) fn issue(
    key: &SigningKey,
    previous: Option<&Record>,
    now: u64,
    action: &str,
) -> Result<Vec<u8>> {
    issue_with(key, previous, now, action, None)
}

pub(super) fn issue_with(
    key: &SigningKey,
    previous: Option<&Record>,
    now: u64,
    action: &str,
    change: Option<Change<'_>>,
) -> Result<Vec<u8>> {
    let public = key.verifying_key().to_bytes();
    let action = parse_action(action)?;
    if (action == "lifecycle") != change.is_some() {
        return Err(INVALID);
    }
    let mut next = if let Some(old) = previous {
        if old.key != public {
            return Err(Error("approval_key_changed"));
        }
        if old.key_revoked.is_some() {
            return Err(Missing("key_revoked"));
        }
        if old.issued > now {
            return Err(Error("clock_error"));
        }
        Record {
            seq: old.seq.checked_add(1).ok_or(ROLLBACK)?,
            previous: Some(old.id.clone()),
            lifecycle: match change {
                Some(change) => old.lifecycle.change(change, now)?,
                None => old.lifecycle.clone(),
            },
            action,
            issued: now,
            key: public,
            id: String::new(),
            key_revoked: None,
            gitleaks: old.gitleaks,
            trivy: old.trivy,
        }
    } else {
        if action != "all" {
            return Err(Error("invalid_guard_action"));
        }
        let approval = Approval::new(now)?;
        Record {
            seq: 1,
            previous: None,
            lifecycle: Lifecycle::default(),
            action,
            issued: now,
            key: public,
            id: String::new(),
            key_revoked: None,
            gitleaks: approval,
            trivy: approval,
        }
    };
    if let Some(old) = previous {
        let mut matched = action == "revoke-key" || action == "lifecycle";
        next.key_revoked = (action == "revoke-key").then_some(now);
        for tool in [Tool::Secret, Tool::Docker] {
            if !next.targets(tool) || old.approval(tool).revoked.is_some() {
                continue;
            }
            matched = true;
            let state = match tool {
                Tool::Secret => &mut next.gitleaks,
                Tool::Docker => &mut next.trivy,
            };
            if action.starts_with("revoke-") {
                state.revoked = Some(now);
            } else {
                *state = Approval::new(now)?;
            }
        }
        if !matched {
            return Err(Missing("tool_revoked"));
        }
    }
    let bytes = next.sign(key)?;
    let verified = Record::decode(&bytes, now)?;
    if let Some(old) = previous {
        verified.follow(old)?;
    }
    Ok(bytes)
}
