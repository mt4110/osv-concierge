//! Decisions backed by a saved VM observation and Debian's advisory rules.
use super::{
    Action, Check, Decision, Finding, Key, Outcome, Plan,
    image::{Database, Inventory, Scan},
};
use alloc::{string::String, vec::Vec};
use serde::Serialize;

pub const CAPTURE_TTL: u64 = 86_400;

#[derive(Serialize)]
pub struct Identity {
    pub guest_id: String,
    pub signer_sha256: String,
    pub captured_at: u64,
    pub architecture: &'static str,
    pub debian_release: String,
}

impl Identity {
    pub fn freshness(&self, now: u64) -> Outcome {
        match now.checked_sub(self.captured_at) {
            None => Outcome::Missing("guest_capture_clock_error"),
            Some(age) if age >= CAPTURE_TTL => Outcome::Missing("guest_capture_stale"),
            _ => Outcome::Checked(Vec::new()),
        }
    }
}

#[derive(Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub decision: Decision,
    pub capture_sha256: Option<String>,
    pub guest: Option<Identity>,
    pub database: Option<Database>,
    pub inventory: Option<Inventory>,
    pub advisory_basis: &'static str,
    pub unchecked: [&'static str; 2],
}

pub struct Checks {
    pub identity: Outcome,
    pub freshness: Outcome,
    pub packages: Scan<Inventory>,
}

pub fn assess(
    input: [u8; 32],
    capture_sha256: Option<String>,
    guest: Option<Identity>,
    database: Option<Database>,
    checks: Checks,
) -> Report {
    let (inventory, packages) = checks.packages.into_parts(|inventory| {
        inventory
            .advisories
            .iter()
            .map(|advisory| Finding {
                rule: advisory.id.clone(),
                action: Action::Review,
                line: None,
                copied_at: None,
            })
            .collect()
    });
    let mut plan = Plan::default();
    let results = [
        (
            Check::GuestIdentity,
            "signed-guest-binding-v1",
            checks.identity,
        ),
        (Check::GuestFreshness, "capture-24h-v1", checks.freshness),
        (Check::GuestPackages, "trivy-0.77.0-debian-v1", packages),
    ]
    .into_iter()
    .map(|(check, policy, outcome)| {
        let key = Key {
            file: 1,
            check,
            input,
            policy,
        };
        plan.insert(key.clone()).expect("unique guest requirement");
        (key, outcome)
    })
    .collect();
    Report {
        decision: plan.decide_for("guest", results, Vec::new()),
        capture_sha256,
        guest,
        database,
        inventory,
        advisory_basis: "debian_distribution_packages",
        unchecked: ["running_kernel_and_processes", "changes_since_capture"],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_age_is_independent_and_exclusive() {
        let identity = Identity {
            guest_id: "test".into(),
            signer_sha256: "test".into(),
            captured_at: 100,
            architecture: "arm64",
            debian_release: "13.6".into(),
        };
        assert!(matches!(
            identity.freshness(99),
            Outcome::Missing("guest_capture_clock_error")
        ));
        assert!(matches!(
            identity.freshness(100 + CAPTURE_TTL - 1),
            Outcome::Checked(_)
        ));
        assert!(matches!(
            identity.freshness(100 + CAPTURE_TTL),
            Outcome::Missing("guest_capture_stale")
        ));
    }
}
