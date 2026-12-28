//! One worktree capture per invocation; staged Git objects are never consulted.
mod dependency;
mod snapshot;

use super::{MAX_SECONDS, Tool, admission::Admission, session::Session, trust::Issue};
use concierge_core::{
    guard::{
        Check, Execution, Key, Outcome,
        worktree::{self, Inspection, Report, plan},
    },
    release::Kind,
};
use dependency::Dependencies;
use snapshot::Snapshot;
use std::{
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};

pub fn inspect(root: &Path) -> Report {
    let start = Instant::now();
    let snapshot = match Snapshot::capture(root) {
        Ok(s) => s,
        Err(reason) => {
            return Report {
                decision: worktree::failed(reason),
                files: 0,
                excluded: 0,
                advisories: Vec::new(),
                review: Vec::new(),
                review_gaps: Vec::new(),
            };
        }
    };
    let mut dependencies = Dependencies::new(&snapshot.root);
    let locks = plan::RootLocks::collect(snapshot.files.iter().map(|f| f.path.as_slice()));
    let mut tasks = Vec::new();
    for (i, file) in snapshot.files.iter().enumerate() {
        let path = file.path.as_slice();
        let input = file.bytes.as_deref();
        tasks.extend(locks.plan(i + 1, path, input, file.gap));
        match (path, input) {
            (b"package.json", Some(bytes)) => dependencies.set_manifest(Kind::Next, bytes),
            (b"Cargo.toml", Some(bytes)) => dependencies.set_manifest(Kind::Rust, bytes),
            _ => {}
        }
    }
    if locks.conflicting_npm() {
        dependencies.exclude_kind(Kind::Next);
    }
    let approval = if !crate::guard::SUPPORTED {
        Err(Issue::Missing("platform_unverified"))
    } else if tasks.iter().any(|k| {
        matches!(
            k.check,
            Check::Secret | Check::Dockerfile | Check::Code | Check::Workflow
        )
    }) {
        Admission::read(&snapshot.root)
    } else {
        Err(Issue::Missing("approval_required"))
    };
    if approval.as_ref().is_ok_and(Admission::fixture) {
        for task in tasks.iter_mut().filter(|k| k.check == Check::Secret) {
            task.policy = concierge_core::guard::GITLEAKS_FIXTURE_POLICY;
        }
    }
    if approval.as_ref().is_ok_and(Admission::replaces_secret) {
        for task in tasks.iter_mut().filter(|k| k.check == Check::Secret) {
            task.policy = super::lifecycle::POLICY;
        }
    }
    let pack = super::pack::Session::new(
        &snapshot.root,
        &approval,
        tasks
            .iter()
            .any(|k| matches!(k.check, Check::Code | Check::Workflow)),
    );
    let decision = worktree::assess(
        tasks,
        Run {
            root,
            snapshot: &snapshot,
            start,
            session: Session::new(&snapshot.root, approval, start),
            pack,
            dependencies: Mutex::new(&mut dependencies),
        },
    );
    let valid = decision.execution == Execution::Ok;
    Report {
        files: snapshot.files.len(),
        excluded: snapshot.excluded,
        advisories: dependencies
            .advisories()
            .into_iter()
            .filter(|a| {
                decision.items.iter().any(|i| {
                    i.file == a.file && i.check == Check::Dependency && !i.findings.is_empty()
                })
            })
            .collect(),
        review: if valid {
            dependencies.hints()
        } else {
            Vec::new()
        },
        review_gaps: if valid {
            dependencies.review_gaps()
        } else {
            Vec::new()
        },
        decision,
    }
}

struct Run<'a> {
    root: &'a Path,
    snapshot: &'a Snapshot,
    session: Session<'a>,
    pack: super::pack::Session<'a>,
    dependencies: Mutex<&'a mut Dependencies>,
    start: Instant,
}

impl Inspection for Run<'_> {
    fn inspect_all(&self, tasks: &[&Key]) -> Vec<(Key, Outcome)> {
        super::workers::collect(tasks, |key| self.inspect(key))
    }

    fn inspect(&self, key: &Key) -> Outcome {
        let Some(file) = key
            .file
            .checked_sub(1)
            .and_then(|i| self.snapshot.files.get(i))
        else {
            return Outcome::Failed("invalid_task");
        };
        if key.check == Check::Dependency
            && matches!(key.policy, "npm_lock_missing" | "cargo_lock_missing")
        {
            return Outcome::Missing(key.policy);
        }
        if key.check == Check::Input {
            return if key.policy == "empty_file" && file.bytes.as_deref() == Some(&[]) {
                Outcome::Checked(Vec::new())
            } else {
                Outcome::Missing(file.gap.unwrap_or(key.policy))
            };
        }
        let Some(bytes) = file.bytes.as_deref() else {
            return Outcome::Missing(file.gap.unwrap_or("unsupported_input"));
        };
        if self.start.elapsed() >= Duration::from_secs(MAX_SECONDS) {
            return Outcome::Failed("guard_timeout");
        }
        match key.check {
            Check::Dependency => match self.dependencies.lock() {
                Ok(mut scanner) => scanner.inspect(key, &file.path, bytes),
                Err(_) => Outcome::Failed("osv_scan_failed"),
            },
            Check::Secret => self.session.scan(Tool::Secret, bytes, key, None),
            Check::Dockerfile => self.session.scan(Tool::Docker, bytes, key, None),
            Check::Code | Check::Workflow => self.pack.scan(key, &file.path, bytes),
            _ => Outcome::Failed("invalid_task"),
        }
    }

    fn verify(self, results: &mut [(Key, Outcome)]) -> Result<(), &'static str> {
        self.session.recheck_tools(results);
        self.pack.recheck_tools(results);
        let mut changed = vec![false; self.snapshot.files.len()];
        let verified = self
            .snapshot
            .verify_changes(self.root, |index| changed[index] = true);
        for (key, outcome) in results.iter_mut() {
            if changed[key.file - 1] {
                *outcome = Outcome::Failed("worktree_changed");
            }
        }
        self.session.recheck_approval(results);
        self.pack.recheck_approval(results);
        self.dependencies
            .into_inner()
            .map_err(|_| "osv_scan_failed")?
            .verify(results);
        verified?;
        if self.start.elapsed() >= Duration::from_secs(MAX_SECONDS) {
            return Err("guard_timeout");
        }
        Ok(())
    }
}
