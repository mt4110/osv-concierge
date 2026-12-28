//! Stable notification identity excludes wall time, scan IDs and DB metadata.
use crate::{digest::valid_digest, ecs, strict_json};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema: u32,
    pub delivery: Option<super::delivery::Policy>,
    pub proof: String,
    pub proof_sha256: String,
    pub build_public: String,
    pub database: String,
    pub database_public: String,
    pub journal: String,
    pub signing_key: String,
    pub log_public: String,
    #[serde(default)]
    pub capture: String,
    pub socket: String,
    pub plan: Option<String>,
    pub interval: u64,
    pub max_age: u64,
    pub max_database_age: u64,
}
impl Config {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let c: Self = strict_json::decode(bytes)?;
        if !matches!(c.schema, 1..=3)
            || (c.schema == 3) != c.delivery.is_some()
            || c.delivery.as_ref().is_some_and(|p| !p.valid(c.interval))
            || (c.schema >= 2) != c.capture.is_empty()
            || !(1..=86400).contains(&c.interval)
            || c.max_age == 0
            || c.max_database_age == 0
            || !valid_digest(&c.proof_sha256)
        {
            return Err("invalid watch configuration or interval".into());
        }
        Ok(c)
    }
}
pub fn observed(service: &str, built: u64, bytes: &[u8]) -> Result<u64, String> {
    let (list, _) = ecs::observations(service, bytes, built)?;
    match &list[..] {
        [one] => Ok(one.at),
        _ => Err("expected one saved ECS observation".into()),
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema: u32,
    pub number: u64,
    pub previous: String,
    pub config: String,
    pub database_head: String,
    pub journal_head: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_head: Option<String>,
    pub last_tick: u64,
    pub checked_at: u64,
    pub service: String,
    pub last_scan_status: Option<String>,
    pub last_scan_at: Option<u64>,
    pub health: String,
    pub notification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<super::queue::Progress>,
    pub stage: Option<Stage>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub name: String,
    pub sequence: u64,
    pub files: BTreeMap<String, String>,
    pub database: bool,
}
impl Receipt {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        strict_json::decode(bytes)
    }
    pub fn due(&self, now: u64, interval: u64) -> Result<bool, String> {
        if now < self.checked_at {
            return Err("watch clock moved backwards".into());
        }
        Ok(self.last_tick == 0 || now - self.last_tick >= interval)
    }
}
fn identity(v: &Value) -> (&str, &str, &str) {
    let field = |k: &str| v[k].as_str().unwrap_or("");
    (field("ecosystem"), field("package"), field("advisory"))
}
fn stable(v: &Value) -> (&str, u64, &str) {
    let state = match v["state"].as_str().unwrap_or("") {
        "new" | "reopened" | "continuing" => "active",
        "resolved" | "clear" => "clear",
        s => s,
    };
    (
        state,
        v["affected_tasks"].as_u64().unwrap_or(0),
        if state == "unknown" {
            v["reason"].as_str().unwrap_or("")
        } else {
            ""
        },
    )
}
fn plans(report: &Value) -> Value {
    let mut summary = json!({});
    for slot in ["baseline", "candidate"] {
        let p = &report["plans"][slot];
        if p.is_null() {
            continue;
        }
        let ids: Vec<_> = p["candidates"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| &c["sha256"])
            .collect();
        summary[slot] = json!({"stage":p["stage"],"candidates":ids});
    }
    summary
}
fn last(r: &Value) -> &Value {
    r["checks"]
        .as_array()
        .and_then(|v| v.last())
        .unwrap_or(&Value::Null)
}
fn issues(v: &Value) -> impl Iterator<Item = &Value> {
    v["issues"].as_array().into_iter().flatten()
}
fn deployments(check: &Value) -> BTreeMap<(&str, &str, &str), Vec<Value>> {
    let mut index = BTreeMap::new();
    for (slot, count) in [
        ("baseline", "baseline_tasks"),
        ("candidate", "candidate_tasks"),
    ] {
        if check[count].as_u64().unwrap_or(0) == 0 {
            continue;
        }
        for f in check[slot]["findings"].as_array().into_iter().flatten() {
            let pkg = &f["package"];
            let key = (
                pkg["ecosystem"].as_str().unwrap_or(""),
                pkg["name"].as_str().unwrap_or(""),
                f["id"].as_str().unwrap_or(""),
            );
            index.entry(key).or_insert_with(Vec::new).push(json!({
                "image":check[slot]["manifest_sha256"],"tasks":check[count],"version":pkg["version"],
                "test_execution":f["runtime"]["execution"],"inclusion":f["runtime"]["inclusion"]
            }));
        }
    }
    index
}
fn coverage(v: &Value) -> Value {
    if v.is_null() || (v["fresh"] == true && v["complete"] == true) {
        return Value::Null;
    }
    json!({"fresh":v["fresh"],"missing":v["coverage"]["issues"],"unmatched":v["unmatched"]})
}
/// Compare every observation, including transitions inside one queue batch.
pub fn changes(before: &Value, after: &Value) -> Vec<Value> {
    let mut events = Vec::new();
    let mut prev = last(before);
    for curr in after["checks"].as_array().into_iter().flatten() {
        let mut delta = transitions(prev, curr);
        if let Some(seq) = curr.get("sequence") {
            for event in &mut delta {
                event["sequence"] = seq.clone();
            }
        }
        events.extend(delta);
        prev = curr;
    }
    if let Some(gaps) = after["journal"]["observation_gaps"].as_array()
        && !gaps.is_empty()
    {
        events.push(json!({"type":"observation_gap","periods":gaps}));
    }
    let next = plans(after);
    if next != plans(before) {
        events.push(json!({"type":"plans","current":next}));
    }
    events
}
fn transitions(prev: &Value, curr: &Value) -> Vec<Value> {
    let earlier = deployments(prev);
    let deployed = deployments(curr);
    let old: BTreeMap<_, _> = issues(prev).map(|v| (identity(v), v)).collect();
    let mut events = Vec::new();
    for v in issues(curr) {
        let was = old.get(&identity(v));
        let key = identity(v);
        if was.map_or(stable(v).0 == "clear", |p| {
            stable(p) == stable(v) && earlier.get(&key) == deployed.get(&key)
        }) {
            continue;
        }
        events
            .push(json!({"type":"issue","current":v,"previous":was,"deployed":deployed.get(&key)}));
    }
    if coverage(prev) != coverage(curr) {
        events.push(json!({"type":"coverage","current":coverage(curr)}));
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(state: &str, n: u64) -> Value {
        json!({"checks":[{"fresh":true,"complete":true,"issues":[{"package":"pkg","ecosystem":"npm","advisory":"X","state":state,"affected_tasks":n}]}]})
    }
    #[test]
    fn edges_and_counts() {
        for (a, b, count) in [
            ("new", "continuing", 0),
            ("resolved", "clear", 0),
            ("reopened", "continuing", 0),
            ("continuing", "resolved", 1),
            ("resolved", "reopened", 1),
            ("unknown", "continuing", 1),
        ] {
            assert_eq!(changes(&sample(a, 1), &sample(b, 1)).len(), count)
        }
        assert_eq!(
            changes(&sample("new", 1), &sample("continuing", 2)).len(),
            1
        );
    }
    #[test]
    fn deployment_change_with_equal_counts_is_visible() {
        let mut before = sample("continuing", 1);
        before["checks"][0]["baseline_tasks"] = json!(1);
        before["checks"][0]["baseline"] = json!({"manifest_sha256":"first","findings":[{"id":"X","package":{"ecosystem":"npm","name":"pkg","version":"1"},"runtime":{"execution":"observed"}}]});
        let mut after = before.clone();
        after["checks"][0]["baseline"]["manifest_sha256"] = json!("second");
        let delta = changes(&before, &after);
        assert_eq!(delta[0]["deployed"][0]["test_execution"], "observed");
        assert_eq!(delta[0]["deployed"][0]["image"], "second");
    }
    #[test]
    fn notify_only_material_plan_changes() {
        let mut x = sample("continuing", 1);
        x["plans"] = json!({"baseline":{"stage":"scan_only","candidates":[{"sha256":"a"}]}});
        let mut y = x.clone();
        y["plans"]["baseline"]["database_sha256"] = json!("other");
        assert!(changes(&x, &y).is_empty());
        y["plans"]["baseline"]["candidates"][0]["sha256"] = json!("b");
        assert_eq!(changes(&x, &y)[0]["type"], "plans");
    }
}
