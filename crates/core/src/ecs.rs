//! Convert saved ECS responses to schema 1 observations. Only replay classifies artifacts.
mod input;
mod service;
mod tasks;

use crate::{
    replay::{self, Case, Observation},
    strict_json,
};
use alloc::{collections::BTreeSet, format, string::String, vec::Vec};
use input::{Capture, Snapshot};
use serde::Serialize;
use service::{Scope, generation};

type Issues = BTreeSet<&'static str>;

#[derive(Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub replay: replay::Replay,
    ecs: Vec<Coverage>,
}

#[derive(Serialize)]
pub(crate) struct Coverage {
    at: u64,
    expected: usize,
    listed: usize,
    described: usize,
    observed: usize,
    issues: Issues,
}

/// Validate the same target syntax before a build starts and when a capture is bound.
pub fn validate_target(service: &str) -> Result<(), String> {
    let (prefix, tail) = service
        .split_once(":service/")
        .ok_or("invalid ECS target")?;
    let (cluster, tail) = tail.split_once('/').ok_or("invalid ECS target")?;
    let (name, container) = tail.split_once('#').ok_or("invalid ECS target")?;
    let input = Capture {
        schema: 1,
        cluster_arn: format!("{prefix}:cluster/{cluster}"),
        service_name: name.into(),
        container_name: container.into(),
        snapshots: Vec::new(),
    };
    Scope::bind(&input, service).map(|_| ())
}

/// Both inputs are untrusted. Do not merge snapshots with an unrelated, pre-seeded history.
pub fn replay_saved(case: &[u8], capture: &[u8]) -> Result<Report, String> {
    let case: Case = strict_json::decode(case).map_err(|e| format!("case: {e}"))?;
    replay_case(case, capture, 0)
}

pub(crate) fn replay_case(mut case: Case, capture: &[u8], earliest: u64) -> Result<Report, String> {
    if !case.observations.is_empty() {
        return Err("ECS replay requires an empty case history".into());
    }
    let (observations, ecs) = observations(&case.service, capture, earliest)?;
    case.observations = observations;
    Ok(Report {
        replay: replay::replay(&case)?,
        ecs,
    })
}

pub(crate) fn observations(
    service: &str,
    capture: &[u8],
    earliest: u64,
) -> Result<(Vec<Observation>, Vec<Coverage>), String> {
    let input: Capture = strict_json::decode(capture).map_err(|e| format!("ECS capture: {e}"))?;
    if input.schema != 1 {
        return Err("unsupported ECS capture schema".into());
    }
    let scope = Scope::bind(&input, service)?;
    let mut snapshots = Vec::new();
    let mut ecs = Vec::new();
    for (index, snapshot) in input.snapshots.iter().enumerate() {
        if snapshot.at < earliest {
            return Err("ECS observation predates build evidence".into());
        }
        let (observation, coverage) =
            convert(snapshot, &scope).map_err(|e| format!("ECS snapshot {}: {e}", index + 1))?;
        snapshots.push(observation);
        ecs.push(coverage);
    }
    Ok((snapshots, ecs))
}

fn convert(snapshot: &Snapshot, scope: &Scope<'_>) -> Result<(Observation, Coverage), String> {
    let mut issues = Issues::new();
    let before = scope.read(snapshot.before.as_ref(), &mut issues)?;
    let after = scope.read(snapshot.after.as_ref(), &mut issues)?;
    if let (Some(first), Some(last)) = (before, after) {
        if generation(first) != generation(last) || first.task_definition != last.task_definition {
            issues.insert("generation_changed");
        }
        if first.desired_count != last.desired_count {
            issues.insert("capacity_changed");
        }
    }
    let expected = before
        .and_then(|s| s.desired_count)
        .or_else(|| after.and_then(|s| s.desired_count))
        .unwrap_or(0);
    let deployed = before.and_then(generation);
    let listed = tasks::listed(&snapshot.pages, scope, &mut issues)?;
    let mut described = BTreeSet::new();
    let mut running = Vec::new();
    for batch in &snapshot.details {
        if !batch.failures.as_ref().is_some_and(|f| f.is_empty()) || batch.tasks.is_none() {
            issues.insert("task_failures");
        }
        for task in batch.tasks.iter().flatten() {
            if !described.insert(task.task_arn.as_str()) {
                return Err("duplicate ECS task".into());
            }
            if let Some(instance) = tasks::observe(task, scope, deployed, &mut issues)? {
                running.push(instance);
            }
        }
    }
    if listed != described {
        issues.insert("task_set_mismatch");
    }
    if listed.len() != expected || running.len() != expected {
        issues.insert("count_mismatch");
    }
    let at = snapshot.at;
    let coverage = Coverage {
        at,
        expected,
        listed: listed.len(),
        described: described.len(),
        observed: running.len(),
        issues,
    };
    let observation = Observation {
        at,
        expected,
        running,
        complete: coverage.issues.is_empty(),
    };
    Ok((observation, coverage))
}
