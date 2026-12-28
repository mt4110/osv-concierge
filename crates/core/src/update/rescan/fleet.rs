//! A manifest identifies independent jobs. Store validation belongs to each worker.
use crate::strict_json;
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fleet {
    schema: u32,
    pub poll_seconds: u64,
    pub timeout_seconds: u64,
    pub projects: Vec<Project>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Paths {
    config: String,
    anchor: String,
}

#[derive(Deserialize)]
struct Row {
    id: String,
    #[serde(flatten)]
    paths: serde_json::Value,
}

// Keep a usable ID even if one project's path fields are malformed.
#[derive(Deserialize)]
#[serde(from = "Row")]
pub struct Project {
    pub id: String,
    pub config: String,
    pub anchor: String,
}
impl From<Row> for Project {
    fn from(row: Row) -> Self {
        let paths = Paths::deserialize(row.paths);
        match paths {
            Ok(p) => Self {
                id: row.id,
                config: p.config,
                anchor: p.anchor,
            },
            Err(_) => Self {
                id: row.id,
                config: String::new(),
                anchor: String::new(),
            },
        }
    }
}
impl Fleet {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let f: Self = strict_json::decode(bytes)?;
        if f.schema != 1
            || !(1..=16).contains(&f.projects.len())
            || !(1..=86400).contains(&f.poll_seconds)
            || !(1..=3600).contains(&f.timeout_seconds)
        {
            return Err("expected 1..16 projects and bounded polling and timeout".into());
        }
        let mut ids = BTreeSet::new();
        for p in &f.projects {
            if p.id.is_empty()
                || p.id.len() > 64
                || !p
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || !ids.insert(&p.id)
            {
                return Err("invalid or duplicate project ID".into());
            }
        }
        Ok(f)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_paths_do_not_drop_identifiable_peers() {
        let f = Fleet::parse(
            br#"{"schema":1,"poll_seconds":2,"timeout_seconds":30,"projects":[
            {"id":"bad","anchor":false},{"id":"ok","config":"/file","anchor":"/dir"},
            {"id":"typo","config":"/file","anchor":"/dir","other":true}]}"#,
        )
        .unwrap();
        assert!(f.projects[0].anchor.is_empty());
        assert_eq!(f.projects[1].anchor, "/dir");
        assert!(f.projects[2].anchor.is_empty());
    }
    #[test]
    fn reject_ambiguous_jobs() {
        let duplicate=br#"{"schema":1,"poll_seconds":1,"timeout_seconds":2,"projects":[{"id":"p","config":"a","anchor":"x"},{"id":"p","config":"b","anchor":"y"}]}"#;
        assert!(Fleet::parse(duplicate).is_err());
    }
}
