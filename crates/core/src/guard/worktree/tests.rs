use super::*;
use crate::guard::{Action, Coverage, Execution, Finding, paths};
use alloc::vec;

struct Example {
    changed: bool,
}

impl Inspection for Example {
    fn inspect(&self, task: &Key) -> Outcome {
        match task.check {
            Check::Code => {
                Outcome::Checked(vec![Finding::new("sample-rule".into(), Action::Review, 2)])
            }
            Check::Workflow => Outcome::Missing("approval_required"),
            _ => Outcome::Checked(vec![]),
        }
    }

    fn verify(self, _: &mut [(Key, Outcome)]) -> Result<(), &'static str> {
        if self.changed {
            Err("worktree_changed")
        } else {
            Ok(())
        }
    }
}

fn key(check: Check) -> Key {
    Key {
        file: 1,
        check,
        input: [7; 32],
        policy: "test-only",
    }
}

#[test]
fn dependency_coverage_cannot_hide_code_findings_or_missing_audits() {
    let decision = assess(
        [
            key(Check::Dependency),
            key(Check::Code),
            key(Check::Workflow),
        ],
        Example { changed: false },
    );
    assert_eq!(decision.scope, "worktree");
    assert_eq!(decision.coverage, Coverage::Partial);
    assert_eq!(decision.action, Action::Review);
    assert_eq!(decision.exit_code, 3);
    assert_eq!(decision.items.len(), 3);
    let item = |check| {
        decision
            .items
            .iter()
            .find(|item| item.check == check)
            .unwrap()
    };
    assert_eq!(item(Check::Code).findings[0].rule, "sample-rule");
    assert_eq!(item(Check::Workflow).gap, Some("approval_required"));
}

#[test]
fn changed_empty_duplicate_and_cross_scope_inputs_never_pass() {
    let stale = assess([key(Check::Secret)], Example { changed: true });
    assert_eq!(stale.errors, ["worktree_changed"]);
    assert_eq!(stale.execution, Execution::Error);
    assert_eq!(stale.exit_code, 2);
    assert_eq!(assess([], Example { changed: false }).exit_code, 4);
    for tasks in [
        vec![key(Check::Git)],
        vec![key(Check::NixClosure)],
        vec![key(Check::NixAdvisories)],
        vec![key(Check::Npm)],
        vec![key(Check::Secret), key(Check::Secret)],
    ] {
        assert_eq!(assess(tasks, Example { changed: false }).exit_code, 2);
    }
    for check in [Check::Dependency, Check::Code, Check::Workflow] {
        assert!(Plan::default().require(key(check)).is_err());
    }
    assert_eq!(Plan::default().decide(vec![], vec![]).scope, "staged");
}

#[test]
fn path_policy_is_component_based_and_accepts_non_utf8_ancestors() {
    assert!(paths::private(b"a/.PRIVATE_DOCS/draft"));
    assert!(paths::private(b"\xff/private_docs"));
    assert!(!paths::private(b"my_private_docs/notes"));
    assert!(paths::dockerfile(b"sub/Dockerfile.prod"));
    assert!(!paths::dockerfile(b"sub/Dockerfile.prod.dockerignore"));
}
