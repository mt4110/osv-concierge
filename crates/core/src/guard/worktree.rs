//! Application boundary for one frozen worktree. No directory traversal,
//! executable selection or automatic update review belongs in this module.
use super::{Check, Decision, Key, Outcome, Plan};
use alloc::vec::Vec;
pub mod plan;
pub mod review;

/// The staged JSON contract stays unchanged. A review hint is an explicit
/// next action and never modifies the underlying guard decision.
#[derive(serde::Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub decision: Decision,
    pub files: usize,
    pub excluded: usize,
    pub advisories: Vec<review::Advisory>,
    pub review: Vec<review::ReviewHint>,
    pub review_gaps: Vec<(usize, &'static str)>,
}

pub fn failed(reason: &'static str) -> Decision {
    Plan::default().decide_for("worktree", Vec::new(), alloc::vec![reason])
}

/// One run owns its inputs and admitted tools. Results cannot supply their own
/// file number or policy. Verification must include the complete input set.
pub trait Inspection {
    fn inspect(&self, task: &Key) -> Outcome;
    /// Local adapters may schedule independent tasks concurrently. Plan::decide_for
    /// checks every identity, including a missing worker's results.
    fn inspect_all(&self, tasks: &[&Key]) -> Vec<(Key, Outcome)> {
        tasks
            .iter()
            .map(|&task| (task.clone(), self.inspect(task)))
            .collect()
    }
    /// Recheck tools and approvals against the observations before the shared
    /// decision. A global snapshot failure does not erase independent findings.
    fn verify(self, results: &mut [(Key, Outcome)]) -> Result<(), &'static str>;
}

/// Freeze the entire request before consulting any detector. The worktree
/// planner will supply these keys independently of local tool availability.
pub fn assess(required: impl IntoIterator<Item = Key>, run: impl Inspection) -> Decision {
    let mut plan = Plan::default();
    let mut errors = Vec::new();
    for key in required {
        if !matches!(
            key.check,
            Check::Input
                | Check::Secret
                | Check::Dockerfile
                | Check::Dependency
                | Check::Code
                | Check::Workflow
        ) {
            errors.push("staged_task_in_worktree");
        } else if let Err(reason) = plan.insert(key) {
            errors.push(reason);
        }
    }
    let mut results = Vec::new();
    if errors.is_empty() {
        results = run.inspect_all(&plan.tasks().collect::<Vec<_>>());
        if let Err(reason) = run.verify(&mut results) {
            errors.push(reason);
        }
    }
    plan.decide_for("worktree", results, errors)
}

#[cfg(test)]
mod tests;
