//! A change of scanner data alone cannot prove a deployment fixed an issue.
use super::*;
use alloc::collections::BTreeMap;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Affected,
    Unknown,
    Clear,
}
impl Status {
    pub fn exit(self) -> u8 {
        match self {
            Self::Affected => 3,
            Self::Unknown => 4,
            Self::Clear => 0,
        }
    }
}
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum State {
    New,
    Continuing,
    Resolved,
    Reopened,
    Unknown,
    Clear,
}

#[derive(PartialEq, Eq, Ord, PartialOrd, Clone, Serialize, Deserialize)]
pub(super) struct Key {
    ecosystem: String,
    package: String,
    advisory: String,
}

#[derive(Serialize)]
pub struct Issue {
    #[serde(flatten)]
    key: Key,
    affected_tasks: usize,
    state: State,
    reason: &'static str,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Memory {
    active: bool,
    resolved: bool,
    ever: [bool; 2],
}
#[derive(Default)]
pub(super) struct Tracker(pub(super) BTreeMap<Key, Memory>);

fn by_image(inventory: &[Inventory; 2]) -> BTreeMap<Key, [bool; 2]> {
    let mut index = BTreeMap::new();
    for (i, inv) in inventory.iter().enumerate() {
        for f in &inv.findings {
            let key = Key {
                ecosystem: f.package.ecosystem.clone(),
                package: f.package.name.clone(),
                advisory: f.id.clone(),
            };
            index.entry(key).or_insert([false; 2])[i] = true;
        }
    }
    index
}
impl Tracker {
    pub fn new(signed: &[Inventory; 2]) -> Self {
        Self(
            by_image(signed)
                .into_iter()
                .map(|(k, ever)| {
                    (
                        k,
                        Memory {
                            ever,
                            ..Memory::default()
                        },
                    )
                })
                .collect(),
        )
    }

    pub fn advance(
        &mut self,
        inventory: &[Inventory; 2],
        running: [usize; 2],
        fresh: bool,
        complete: bool,
    ) -> Result<(Vec<Issue>, Status), String> {
        let index = by_image(inventory);
        for key in index.keys() {
            self.0.entry(key.clone()).or_default();
        }
        if self.0.len() > 4096 {
            return Err("too many distinct advisories in history".into());
        }
        let mut status = if fresh && complete {
            Status::Clear
        } else {
            Status::Unknown
        };
        let mut issues = Vec::new();
        for (key, mem) in &mut self.0 {
            let found = index.get(key).copied().unwrap_or_default();
            let mut affected_tasks = 0;
            let mut lost = false;
            for i in 0..2 {
                if found[i] {
                    mem.ever[i] = true;
                    affected_tasks += running[i];
                } else if mem.ever[i] && running[i] > 0 {
                    lost = true;
                }
            }
            let (state, reason) = if !fresh {
                (State::Unknown, "stale")
            } else if affected_tasks > 0 {
                status = Status::Affected;
                let state = if mem.active {
                    State::Continuing
                } else if mem.resolved {
                    State::Reopened
                } else {
                    State::New
                };
                mem.active = true;
                (state, "matched_affected_manifest")
            } else if !complete {
                (State::Unknown, "incomplete_or_unmatched")
            } else if lost || !found.contains(&true) {
                (State::Unknown, "finding_disappeared_from_database")
            } else if mem.active {
                mem.active = false;
                mem.resolved = true;
                (State::Resolved, "deployment_changed")
            } else {
                (State::Clear, "not_on_deployed_images")
            };
            if state == State::Unknown && status != Status::Affected {
                status = Status::Unknown;
            }
            issues.push(Issue {
                key: key.clone(),
                affected_tasks,
                state,
                reason,
            });
        }
        Ok((issues, status))
    }
}
