//! Only the selected index and HEAD participate in this use case.
use super::{MAX_SECONDS, Tool, admission::Admission, session::Session, trust::Issue};
use crate::git::guard::{self as git, Entry, Kind, Snapshot};
use concierge_core::guard::{
    self, Check, Decision, Finding, Key, Outcome, Plan, paths::dockerfile,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, Instant},
};

fn plan(snapshot: &Snapshot, secret_policy: &'static str) -> Result<Plan, &'static str> {
    let mut plan = Plan::default();
    if snapshot.private_tracked || snapshot.private_deleted {
        plan.require(Key {
            file: 0,
            check: Check::Git,
            input: [0; 32],
            policy: "private-path-v1",
        })?;
    }
    for entry in &snapshot.entries {
        let input = Sha256::digest(entry.after.as_deref().unwrap_or_default()).into();
        let mut add = |check, policy| {
            plan.require(Key {
                file: entry.number,
                check,
                input,
                policy,
            })
        };
        if entry.npm.is_some() {
            add(Check::Npm, "staged-v1")?;
        }
        if entry.error.is_some() || entry.kind == Kind::Unsupported {
            add(Check::Input, "unsupported")?;
        } else if entry.kind == Kind::Deleted {
            add(Check::Input, "deletion")?;
        } else {
            if entry.after.as_ref().is_some_and(Vec::is_empty) {
                add(Check::Input, "empty-blob")?;
            } else {
                add(Check::Secret, secret_policy)?;
            }
            if dockerfile(&entry.path) {
                add(Check::Dockerfile, "trivy-0.77.0-embedded")?;
            }
        }
    }
    Ok(plan)
}

fn git_result(key: &Key, entry: &Entry) -> Outcome {
    match key.check {
        Check::Npm => match &entry.npm {
            Some(Ok(report)) => Outcome::Checked(guard::npm_findings(report)),
            _ => Outcome::Failed("npm_invalid_lock"),
        },
        Check::Input => match entry.error {
            Some(code) => Outcome::Failed(code),
            None if entry.kind == Kind::Unsupported => Outcome::Missing("unsupported_input"),
            None => Outcome::Checked(vec![]),
        },
        _ => Outcome::Failed("invalid_task"),
    }
}

// Each worker gets distinct input and scratch directories. Only the pinned
// executable is shared. The decision is still in plan order, not finish order.
fn collect(
    session: &Session<'_>,
    snapshot: &Snapshot,
    plan: &Plan,
    copies: &BTreeMap<String, u32>,
) -> Vec<(Key, Outcome)> {
    let tasks: Vec<_> = plan.tasks().collect();
    let entries: BTreeMap<_, _> = snapshot.entries.iter().map(|e| (e.number, e)).collect();
    super::workers::collect(&tasks, |key| {
        if key.check == Check::Git {
            Outcome::Checked(if snapshot.private_tracked {
                vec![Finding::stop("private_path")]
            } else {
                vec![]
            })
        } else {
            let entry = entries[&key.file];
            match key.check {
                Check::Secret | Check::Dockerfile => {
                    let tool = if key.check == Check::Secret {
                        Tool::Secret
                    } else {
                        Tool::Docker
                    };
                    let copy = std::str::from_utf8(&entry.path)
                        .ok()
                        .and_then(|path| copies.get(path))
                        .copied();
                    match entry.after.as_deref() {
                        Some(bytes) => session.scan(tool, bytes, key, copy),
                        None => Outcome::Failed("missing_blob"),
                    }
                }
                _ => git_result(key, entry),
            }
        }
    })
}

pub fn staged(dir: &Path) -> Decision {
    let start = Instant::now();
    let failure = |reason| Plan::default().decide(vec![], vec![reason]);
    let snapshot = match git::capture(dir) {
        Ok(s) => s,
        Err(reason) => return failure(reason),
    };
    let approved = if crate::guard::SUPPORTED {
        Admission::read(&snapshot.root)
    } else {
        Err(Issue::Missing("platform_unverified"))
    };
    let policy = match &approved {
        Ok(a) if a.fixture() => concierge_core::guard::GITLEAKS_FIXTURE_POLICY,
        Ok(a) if a.replaces_secret() => super::lifecycle::POLICY,
        _ => concierge_core::guard::GITLEAKS_POLICY,
    };
    let plan = match plan(&snapshot, policy) {
        Ok(p) => p,
        Err(e) => return failure(e),
    };
    let mut copies = BTreeMap::new();
    if snapshot.root_context
        && approved.as_ref().is_ok_and(Admission::root_context)
        && let Some(docker) = snapshot
            .entries
            .iter()
            .find(|e| e.path == b"Dockerfile")
            .and_then(|e| e.after.as_deref())
    {
        copies = guard::copies(docker);
    }
    let session = Session::new(&snapshot.root, approved, start);
    let mut results = collect(&session, &snapshot, &plan, &copies);
    session.recheck_tools(&mut results);
    let mut errors = Vec::new();
    if let Err(error) = snapshot.verify(dir) {
        errors.push(error)
    }
    session.recheck_approval(&mut results);
    if start.elapsed() >= Duration::from_secs(MAX_SECONDS) {
        errors.push("guard_timeout")
    }
    plan.decide(results, errors)
}
