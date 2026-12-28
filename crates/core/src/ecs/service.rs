//! Bind the capture to the case and compare the two service reads.
use super::{
    Issues,
    input::{Capture, DescribeServices, Service},
};
use alloc::{format, string::String};

pub(super) struct Scope<'a> {
    pub cluster: &'a str,
    pub container: &'a str,
    pub group: String,
    name: &'a str,
    service_arn: String,
    task_prefix: String,
    definition_prefix: String,
}

fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl<'a> Scope<'a> {
    pub fn bind(input: &'a Capture, service: &str) -> Result<Self, String> {
        let cluster = &input.cluster_arn;
        let Some((prefix, cluster_name)) = cluster.split_once(":cluster/") else {
            return Err("invalid ECS cluster ARN".into());
        };
        let mut parts = prefix.split(':');
        if parts.next() != Some("arn")
            || !parts.next().is_some_and(name)
            || parts.next() != Some("ecs")
            || !parts.next().is_some_and(name)
            || !parts
                .next()
                .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit()))
            || parts.next().is_some()
            || !name(cluster_name)
            || !name(&input.service_name)
            || !name(&input.container_name)
        {
            return Err("invalid ECS target".into());
        }
        let service_arn = format!("{prefix}:service/{cluster_name}/{}", input.service_name);
        if service != format!("{service_arn}#{}", input.container_name) {
            return Err("ECS target differs from case service".into());
        }
        Ok(Self {
            cluster,
            container: &input.container_name,
            group: format!("service:{}", input.service_name),
            name: &input.service_name,
            service_arn,
            task_prefix: format!("{prefix}:task/{cluster_name}/"),
            definition_prefix: format!("{prefix}:task-definition/"),
        })
    }

    pub fn task_id(&self, arn: &str) -> Result<(), String> {
        if !arn.strip_prefix(&self.task_prefix).is_some_and(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }) {
            return Err("invalid or out-of-scope ECS task ARN".into());
        }
        Ok(())
    }

    pub fn read<'s>(
        &self,
        response: Option<&'s DescribeServices>,
        issues: &mut Issues,
    ) -> Result<Option<&'s Service>, String> {
        let Some(response) = response else {
            issues.insert("service_incomplete");
            return Ok(None);
        };
        if !response.failures.as_ref().is_some_and(|f| f.is_empty()) {
            issues.insert("service_incomplete");
        }
        let services = response.services.as_deref().unwrap_or_default();
        if services.is_empty() {
            issues.insert("service_incomplete");
            return Ok(None);
        }
        let [s] = services else {
            return Err("ambiguous ECS service response".into());
        };
        if s.cluster_arn != self.cluster
            || s.service_arn != self.service_arn
            || s.service_name != self.name
        {
            return Err("ECS service scope mismatch".into());
        }
        let revision = s
            .task_definition
            .as_deref()
            .and_then(|d| d.strip_prefix(&self.definition_prefix))
            .and_then(|s| s.split_once(':'));
        if !revision
            .is_some_and(|(family, rev)| name(family) && rev.parse::<u32>().is_ok_and(|n| n > 0))
            || s.status.as_deref() != Some("ACTIVE")
            || s.scheduling_strategy.as_deref() != Some("REPLICA")
            || s.pending_count != Some(0)
            || s.desired_count.is_none()
            || s.running_count != s.desired_count
            || !stable_deployment(s)
        {
            issues.insert("unstable_service");
        }
        if s.desired_count == Some(0) {
            issues.insert("zero_desired");
        }
        Ok(Some(s))
    }
}

fn stable_deployment(service: &Service) -> bool {
    let Some([d]) = service.deployments.as_deref() else {
        return false;
    };
    d.id.as_deref().is_some_and(|id| !id.trim().is_empty())
        && d.status.as_deref() == Some("PRIMARY")
        && d.rollout_state.as_deref() == Some("COMPLETED")
        && d.task_definition == service.task_definition
        && d.desired_count == service.desired_count
        && d.running_count == service.desired_count
        && d.pending_count == Some(0)
}

pub(super) fn generation(service: &Service) -> Option<(&str, &str)> {
    let [deployment] = service.deployments.as_deref()? else {
        return None;
    };
    Some((
        deployment.id.as_deref()?,
        deployment.task_definition.as_deref()?,
    ))
}
