//! Measurements describe one isolated invocation of an exact OCI manifest.
//! They do not change OSV eligibility or assert production execution.
use super::graph;
use crate::{
    digest::{digest, valid_digest},
    ecs,
    release::{Evidence, Kind},
    strict_json,
};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub method: String,
    pub manifest_sha256: String,
    pub artifact_sha256: String,
    pub smoke_sha256: String,
    pub raw_sha256: String,
    pub tools_sha256: String,
    pub packages: BTreeMap<String, Package>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub version: String,
    pub path: String,
    pub files: BTreeMap<String, Counts>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub sha256: Option<String>,
    pub total: u64,
    pub hit: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub manifest_sha256: String,
    pub profile_sha256: String,
    pub method: String,
    pub packages: BTreeMap<String, Assessment>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub(super) version: String,
    inclusion: String,
    execution: String,
    files: usize,
    measured: u64,
    hit: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    pub baseline: Summary,
    pub candidate: Summary,
}

pub fn method(kind: Kind) -> &'static str {
    match kind {
        Kind::Next => "v8_startup_get_root_shutdown",
        Kind::Rust => "llvm_instrumented_version",
    }
}

impl Profile {
    pub fn read(
        bytes: &[u8],
        e: &Evidence,
        lock: &[u8],
        names: &[String],
    ) -> Result<(Self, Summary), String> {
        let p: Self = strict_json::decode(bytes)?;
        if p.method != method(e.kind)
            || p.artifact_sha256 != e.artifact_sha256
            || p.manifest_sha256 != e.manifest_sha256
            || p.smoke_sha256 != e.smoke_sha256
            || !valid_digest(&p.raw_sha256)
            || !valid_digest(&p.tools_sha256)
            || names.is_empty()
            || !p.packages.keys().eq(names.iter())
            || digest(lock) != e.lock_sha256
        {
            return Err("runtime evidence differs from signed build".into());
        }
        let installed = graph::installed(lock, e.kind, names)?;
        let mut packages = BTreeMap::new();
        for (name, pkg) in &p.packages {
            let (version, path, _) = installed.get(name).ok_or("missing runtime target")?;
            if version != &pkg.version || path != &pkg.path {
                return Err("runtime package identity mismatch".into());
            }
            packages.insert(name.clone(), pkg.assess(e.kind)?);
        }
        let summary = Summary {
            method: p.method.clone(),
            manifest_sha256: e.manifest_sha256.clone(),
            profile_sha256: digest(bytes),
            packages,
        };
        Ok((p, summary))
    }
}
impl Package {
    fn assess(&self, kind: Kind) -> Result<Assessment, String> {
        let (mut total, mut hit) = (0u64, 0u64);
        if self.files.len() > 50000 {
            return Err("oversized runtime file set".into());
        }
        let mut js = false;
        for (file, c) in &self.files {
            let executable = javascript(file);
            js |= executable;
            if file.len() > 1024
                || file
                    .split('/')
                    .any(|s| matches!(s, "" | "." | ".." | "node_modules"))
                || c.hit > c.total
                || c.total > 100_000_000
                || match kind {
                    Kind::Next => {
                        !c.sha256.as_deref().is_some_and(valid_digest)
                            || (!executable && c.total > 0)
                    }
                    Kind::Rust => c.sha256.is_some() || !file.ends_with(".rs") || c.total == 0,
                }
            {
                return Err("invalid runtime file measurement".into());
            }
            total += c.total;
            hit += c.hit;
        }
        let (inclusion, execution) = match kind {
            Kind::Next if self.files.len() < 2 || !self.files.contains_key("package.json") => {
                return Err("missing standalone package evidence".into());
            }
            Kind::Next => (
                "present",
                if hit > 0 {
                    "observed"
                } else if js {
                    "not_observed"
                } else {
                    "unknown"
                },
            ),
            Kind::Rust if hit > 0 => ("present", "observed"),
            Kind::Rust if total > 0 => ("coverage_map_only", "not_observed"),
            Kind::Rust => ("unknown", "unknown"),
        };
        Ok(Assessment {
            version: self.version.clone(),
            inclusion: inclusion.into(),
            execution: execution.into(),
            files: self.files.len(),
            measured: total,
            hit,
        })
    }
}

pub fn javascript(file: &str) -> bool {
    [".js", ".mjs", ".cjs"]
        .iter()
        .any(|ext| file.ends_with(ext))
}

#[derive(Serialize)]
pub struct Match {
    at: u64,
    complete: bool,
    baseline: usize,
    candidate: usize,
    unknown: usize,
}
impl Pair {
    pub fn matches(
        &self,
        service: &str,
        capture: &[u8],
        earliest: u64,
    ) -> Result<Vec<Match>, String> {
        let (obs, _) = ecs::observations(service, capture, earliest)?;
        Ok(obs
            .into_iter()
            .map(|o| {
                let count = |s: &Summary| {
                    o.running
                        .iter()
                        .filter(|i| i.digest == s.manifest_sha256)
                        .count()
                };
                let baseline = count(&self.baseline);
                let candidate = count(&self.candidate);
                Match {
                    at: o.at,
                    complete: o.complete && o.expected > 0 && o.running.len() == o.expected,
                    baseline,
                    candidate,
                    unknown: o.running.len() - baseline - candidate,
                }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::super::automatic;
    use super::*;
    fn empty() -> Package {
        Package {
            version: "1.2.3".into(),
            path: "lib".into(),
            files: BTreeMap::new(),
        }
    }

    #[test]
    fn explicit_runtime_request_only() {
        let request = br#"{"schema":4,"mode":"runtime"}"#;
        assert!(automatic::enabled(request).unwrap() && automatic::graph_mode(request).unwrap());
        assert!(!automatic::runtime_mode(br#"{"schema":3,"mode":"graph"}"#).unwrap());
        assert!(automatic::enabled(br#"{"schema":4,"mode":"runtime","skip":true}"#).is_err());
    }

    #[test]
    fn map_only_is_not_execution_and_no_mapping_is_unknown() {
        let mut p = empty();
        assert_eq!(p.assess(Kind::Rust).unwrap().execution, "unknown");
        p.files.insert(
            "src/lib.rs".into(),
            Counts {
                sha256: None,
                total: 10,
                hit: 0,
            },
        );
        let a = p.assess(Kind::Rust).unwrap();
        assert_eq!(a.execution, "not_observed");
        assert_eq!(a.inclusion, "coverage_map_only");
        p.files.get_mut("src/lib.rs").unwrap().hit = 11;
        assert!(p.assess(Kind::Rust).is_err());
    }

    #[test]
    fn data_files_and_absent_js_hits_are_distinct() {
        let mut p = empty();
        let data = || Counts {
            sha256: Some(digest(b"data")),
            total: 0,
            hit: 0,
        };
        p.files.insert("package.json".into(), data());
        assert!(p.assess(Kind::Next).is_err());
        p.files.insert("value.json".into(), data());
        assert_eq!(p.assess(Kind::Next).unwrap().execution, "unknown");
        p.files.insert("index.cjs".into(), data());
        assert_eq!(p.assess(Kind::Next).unwrap().execution, "not_observed");
        p.files.insert("../other.js".into(), data());
        assert!(p.assess(Kind::Next).is_err());
    }
}
