//! Page continuity, exact task membership and positive observations.
use super::{
    Issues,
    input::{Page, Task},
    service::Scope,
};
use crate::{digest::valid_digest, replay::Instance};
use alloc::{collections::BTreeSet, string::String};

pub(super) fn listed<'a>(
    pages: &'a [Page],
    scope: &Scope<'_>,
    issues: &mut Issues,
) -> Result<BTreeSet<&'a str>, String> {
    let mut expected = None;
    let mut seen = BTreeSet::new();
    let mut tasks = BTreeSet::new();
    for (index, page) in pages.iter().enumerate() {
        let response = &page.response;
        if page.request_token.as_deref() != expected
            || (index > 0 && expected.is_none())
            || response.cli_token.is_some()
            || response.task_arns.is_none()
        {
            issues.insert("incomplete_pages");
        }
        expected = response.next_token.as_deref();
        if let Some(token) = expected
            && (token.trim().is_empty() || !seen.insert(token))
        {
            issues.insert("incomplete_pages");
        }
        for arn in response.task_arns.iter().flatten() {
            scope.task_id(arn)?;
            if !tasks.insert(arn.as_str()) {
                issues.insert("duplicate_listing");
            }
        }
    }
    if pages.is_empty() || expected.is_some() {
        issues.insert("incomplete_pages");
    }
    Ok(tasks)
}

pub(super) fn observe(
    task: &Task,
    scope: &Scope<'_>,
    generation: Option<(&str, &str)>,
    issues: &mut Issues,
) -> Result<Option<Instance>, String> {
    scope.task_id(&task.task_arn)?;
    if task.cluster_arn != scope.cluster || task.group != scope.group {
        return Err("ECS task scope mismatch".into());
    }
    if generation.is_none()
        || task
            .started_by
            .as_deref()
            .zip(task.task_definition_arn.as_deref())
            != generation
    {
        issues.insert("task_generation_mismatch");
    }
    // A task being drained may still be running an affected image.
    if task.desired_status.as_deref() != Some("RUNNING") {
        issues.insert("task_draining");
    }
    if task.last_status.as_deref() != Some("RUNNING") {
        issues.insert("task_not_running");
        return Ok(None);
    }
    let mut matches = task
        .containers
        .iter()
        .flatten()
        .filter(|c| c.name.as_deref() == Some(scope.container));
    let Some(container) = matches.next() else {
        issues.insert("missing_container");
        return Ok(None);
    };
    if matches.next().is_some()
        || container
            .task_arn
            .as_ref()
            .is_some_and(|id| id != &task.task_arn)
    {
        return Err("ambiguous or mismatched ECS container".into());
    }
    if container.last_status.as_deref() != Some("RUNNING") {
        issues.insert("container_not_running");
        return Ok(None);
    }
    let Some(digest) = container.image_digest.as_ref().filter(|v| valid_digest(v)) else {
        issues.insert("missing_digest");
        return Ok(None);
    };
    Ok(Some(Instance {
        instance: task.task_arn.clone(),
        digest: digest.clone(),
    }))
}
