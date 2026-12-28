//! Strict capture envelope around the selected fields of raw ECS API responses.
//! Unrelated API metadata is never forwarded to the replay report.
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, de::IgnoredAny};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Capture {
    pub schema: u32,
    pub cluster_arn: String,
    pub service_name: String,
    pub container_name: String,
    pub snapshots: Vec<Snapshot>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    pub at: u64,
    pub before: Option<DescribeServices>,
    pub pages: Vec<Page>,
    pub details: Vec<DescribeTasks>,
    pub after: Option<DescribeServices>,
}

#[derive(Deserialize)]
pub(super) struct DescribeServices {
    pub services: Option<Vec<Service>>,
    pub failures: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Service {
    pub cluster_arn: String,
    pub service_arn: String,
    pub service_name: String,
    pub status: Option<String>,
    pub scheduling_strategy: Option<String>,
    pub desired_count: Option<usize>,
    pub running_count: Option<usize>,
    pub pending_count: Option<usize>,
    pub task_definition: Option<String>,
    pub deployments: Option<Vec<Deployment>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Deployment {
    pub id: Option<String>,
    pub status: Option<String>,
    pub task_definition: Option<String>,
    pub desired_count: Option<usize>,
    pub running_count: Option<usize>,
    pub pending_count: Option<usize>,
    pub rollout_state: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Page {
    // A missing request record cannot establish that this was the first page.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub request_token: Option<String>,
    pub response: ListTasks,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListTasks {
    pub task_arns: Option<Vec<String>>,
    pub next_token: Option<String>,
    // AWS CLI aggregate pagination is not the raw API token chain.
    #[serde(rename = "NextToken")]
    pub cli_token: Option<IgnoredAny>,
}

#[derive(Deserialize)]
pub(super) struct DescribeTasks {
    pub tasks: Option<Vec<Task>>,
    pub failures: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Task {
    pub task_arn: String,
    pub cluster_arn: String,
    pub group: String,
    pub started_by: Option<String>,
    pub task_definition_arn: Option<String>,
    pub desired_status: Option<String>,
    pub last_status: Option<String>,
    pub containers: Option<Vec<Container>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Container {
    pub name: Option<String>,
    pub task_arn: Option<String>,
    pub last_status: Option<String>,
    pub image_digest: Option<String>,
}
