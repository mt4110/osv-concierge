//! Guard decisions. A result can satisfy only its own planned input and rule set.
pub mod artifact;
mod copy;
pub mod guest;
pub mod image;
pub mod nixos;
pub mod paths;
pub mod worktree;
use crate::staged::{Notice, Report};
use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
pub use copy::copies;
use serde::Serialize;

pub const GITLEAKS_POLICY: &str = "gitleaks-8.30.1";
pub const GITLEAKS_FIXTURE_POLICY: &str = "gitleaks-8.30.1-fixture";

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Git,
    Npm,
    Secret,
    Dockerfile,
    Input,
    Dependency,
    Code,
    Workflow,
    ImageOs,
    ImageApplication,
    ImageConfiguration,
    ImageMetadataSecrets,
    ImageFinalSecrets,
    ImageHistoricalSecrets,
    GuestIdentity,
    GuestFreshness,
    GuestPackages,
    NixClosure,
    NixAdvisories,
    ArtifactOrigin,
    ArtifactDefinitions,
    ArtifactMalware,
}

#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Pass,
    Hold,
    Review,
    Block,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    None,
    Partial,
    Complete,
}
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Execution {
    Ok,
    Error,
}

/// The digest stays in memory. Do not serialize content identifiers for secrets.
#[derive(Clone, Eq, PartialEq)]
pub struct Key {
    pub file: usize,
    pub check: Check,
    pub input: [u8; 32],
    pub policy: &'static str,
}

#[derive(Serialize)]
pub struct Finding {
    pub rule: String,
    pub action: Action,
    pub line: Option<u32>,
    pub copied_at: Option<u32>,
}

impl Finding {
    pub fn stop(reason: &'static str) -> Self {
        Self::new(reason.into(), Action::Block, 0)
    }
    fn new(rule: String, action: Action, line: u32) -> Self {
        Self {
            rule,
            action,
            line: (line > 0).then_some(line),
            copied_at: None,
        }
    }
    pub fn secret(rule: String, line: u32, copied_at: Option<u32>) -> Self {
        let action = match rule.as_str() {
            "private-key" | "concierge-test-secret" => Action::Block,
            _ => Action::Review,
        };
        Self {
            copied_at,
            ..Self::new(rule, action, line)
        }
    }
    pub fn docker(rule: String, line: u32) -> Self {
        Self::new(rule, Action::Review, line)
    }
}

pub fn npm_findings(report: &Report) -> Vec<Finding> {
    let mut out = Vec::new();
    for notice in report.notices() {
        match notice {
            Notice::Removed(_) => out.push(Finding::new("lock_removed".into(), Action::Pass, 0)),
            Notice::Configuration(_, _) => out.push(Finding::new(
                "configuration_changed".into(),
                Action::Pass,
                0,
            )),
            Notice::Package { block, reasons, .. } => {
                out.push(Finding::new(
                    reasons.join(", "),
                    if block { Action::Block } else { Action::Pass },
                    0,
                ));
            }
        }
    }
    out
}

pub enum Outcome {
    Checked(Vec<Finding>),
    /// The approved scanner completed, but its admission expired before decision.
    Expired(Vec<Finding>),
    /// Verified positives remain actionable even if coverage is incomplete.
    Incomplete(Vec<Finding>, &'static str),
    Missing(&'static str),
    Failed(&'static str),
}
#[derive(Serialize)]
pub struct Item {
    pub file: usize,
    pub check: Check,
    pub policy: &'static str,
    pub gap: Option<&'static str>,
    pub findings: Vec<Finding>,
    pub execution: Execution,
}
#[derive(Serialize)]
pub struct Decision {
    pub schema: u8,
    pub scope: &'static str,
    pub action: Action,
    pub coverage: Coverage,
    pub execution: Execution,
    pub exit_code: u8,
    pub items: Vec<Item>,
    pub errors: Vec<&'static str>,
}

#[derive(Default)]
pub struct Plan {
    required: BTreeMap<(usize, Check), Key>,
}

impl Plan {
    pub fn require(&mut self, key: Key) -> Result<(), &'static str> {
        if !matches!(
            key.check,
            Check::Git | Check::Npm | Check::Input | Check::Secret | Check::Dockerfile
        ) {
            return Err("worktree_task_in_staged");
        }
        self.insert(key)
    }

    fn insert(&mut self, key: Key) -> Result<(), &'static str> {
        if self.required.contains_key(&(key.file, key.check)) {
            return Err("duplicate_task");
        }
        self.required.insert((key.file, key.check), key);
        Ok(())
    }
    pub fn tasks(&self) -> impl Iterator<Item = &Key> {
        self.required.values()
    }

    pub fn decide(self, results: Vec<(Key, Outcome)>, errors: Vec<&'static str>) -> Decision {
        self.decide_for("staged", results, errors)
    }

    fn decide_for(
        self,
        scope: &'static str,
        results: Vec<(Key, Outcome)>,
        mut errors: Vec<&'static str>,
    ) -> Decision {
        let mut observed = BTreeMap::new();
        for (key, outcome) in results {
            let id = (key.file, key.check);
            if !self.required.contains_key(&id) {
                errors.push("unexpected_result");
                continue;
            }
            let item = if self.required.get(&id) == Some(&key) {
                outcome
            } else {
                Outcome::Failed("evidence_mismatch")
            };
            observed
                .entry(id)
                .and_modify(|prior| *prior = Outcome::Failed("duplicate_result"))
                .or_insert(item);
        }
        let mut items = Vec::new();
        let mut checked = 0;
        let mut action = Action::Pass;
        let mut execution = if errors.is_empty() {
            Execution::Ok
        } else {
            Execution::Error
        };
        for (id, key) in self.required {
            let mut item = Item {
                file: key.file,
                check: key.check,
                policy: key.policy,
                gap: None,
                findings: vec![],
                execution: Execution::Ok,
            };
            match observed
                .remove(&id)
                .unwrap_or(Outcome::Failed("missing_result"))
            {
                Outcome::Checked(findings) => {
                    checked += 1;
                    item.findings = findings;
                }
                Outcome::Expired(findings) => {
                    item.gap = Some("approval_expired");
                    item.findings = findings;
                }
                Outcome::Incomplete(findings, reason) => {
                    item.gap = Some(reason);
                    item.findings = findings;
                }
                Outcome::Missing(reason) => item.gap = Some(reason),
                Outcome::Failed(reason) => {
                    item.gap = Some(reason);
                    execution = Execution::Error;
                    item.execution = execution;
                }
            }
            for hit in &item.findings {
                action = action.max(hit.action)
            }
            items.push(item);
        }
        let coverage = if checked == 0 {
            Coverage::None
        } else if checked == items.len() && errors.is_empty() {
            Coverage::Complete
        } else {
            Coverage::Partial
        };
        if execution == Execution::Error || coverage != Coverage::Complete {
            action = action.max(Action::Hold)
        }
        let exit_code = match (execution, action) {
            (Execution::Error, _) => 2,
            (_, Action::Block | Action::Review) => 3,
            (_, Action::Hold) => 4,
            (_, Action::Pass) => 0,
        };
        Decision {
            schema: 1,
            scope,
            action,
            coverage,
            execution,
            exit_code,
            items,
            errors,
        }
    }
}

#[cfg(test)]
mod tests;
