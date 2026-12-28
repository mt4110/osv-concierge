//! A signed single release establishes exact deployment identity, not advisory status.
use crate::{
    digest::{digest, valid_digest},
    ecs, strict_json,
};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Next,
    Rust,
}

impl Kind {
    pub fn procedure(self) -> &'static str {
        match self {
            Kind::Next => {
                "tsc --noEmit --incremental false / next build --webpack (standalone) / GET / HTTP 200 HTML"
            }
            Kind::Rust => {
                "cargo test --workspace --frozen --all-targets / cargo build --release --frozen (linux-musl) / --version"
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub schema: u32,
    pub kind: Kind,
    pub procedure: String,
    pub service: String,
    pub built_at: u64,
    pub signer_sha256: String,
    pub architecture: String,
    pub binary: String,
    pub source_sha256: String,
    pub lock_sha256: String,
    pub dependencies_sha256: String,
    pub tools_sha256: String,
    pub validation_sha256: String,
    pub build_sha256: String,
    pub runtime_image: Option<String>,
    pub artifact_sha256: String,
    pub files: usize,
    pub layer_sha256: String,
    pub config_sha256: String,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub smoke_sha256: String,
}

impl Evidence {
    pub fn open(bytes: &[u8], pin: &str, signer: &str) -> Result<Self, String> {
        if digest(bytes) != pin {
            return Err("release pin mismatch".into());
        }
        let v: Self = strict_json::decode(bytes)?;
        v.validate(signer)?;
        Ok(v)
    }
    pub(crate) fn validate(&self, signer: &str) -> Result<(), String> {
        let v = self;
        ecs::validate_target(&v.service)?;
        if v.schema != 2
            || v.procedure != v.kind.procedure()
            || v.built_at == 0
            || signer != v.signer_sha256
            || !matches!(v.architecture.as_str(), "arm64" | "amd64")
            || ![
                &v.signer_sha256,
                &v.source_sha256,
                &v.lock_sha256,
                &v.dependencies_sha256,
                &v.tools_sha256,
                &v.validation_sha256,
                &v.build_sha256,
                &v.artifact_sha256,
                &v.layer_sha256,
                &v.config_sha256,
                &v.manifest_sha256,
                &v.archive_sha256,
                &v.smoke_sha256,
            ]
            .iter()
            .all(|d| valid_digest(d))
            || match v.kind {
                Kind::Next => {
                    v.binary != "server.js"
                        || v.files < 3
                        || !v.runtime_image.as_deref().is_some_and(valid_digest)
                }
                Kind::Rust => {
                    v.lock_sha256 != v.dependencies_sha256
                        || v.files != 1
                        || v.runtime_image.is_some()
                        || !valid_binary(&v.binary)
                }
            }
        {
            return Err("invalid signed release".into());
        }
        Ok(())
    }

    pub fn trace(&self, capture: &[u8], as_of: u64, max_age: u64) -> Result<Trace, String> {
        if as_of < self.built_at || max_age == 0 {
            return Err("invalid release replay window".into());
        }
        let (obs, ecs) = ecs::observations(&self.service, capture, self.built_at)?;
        let mut history = Vec::new();
        let mut last = None;
        let mut status = "unknown";
        for o in obs {
            let mut names = BTreeSet::new();
            if last.is_some_and(|t| t >= o.at)
                || o.at > as_of
                || o.running
                    .iter()
                    .any(|i| !valid_digest(&i.digest) || !names.insert(&i.instance))
            {
                return Err("invalid release observation".into());
            }
            last = Some(o.at);
            let matched = o
                .running
                .iter()
                .filter(|i| i.digest == self.manifest_sha256)
                .count();
            let different = o.running.len() - matched;
            status = if different > 0 {
                "different"
            } else if o.complete && o.expected > 0 && matched == o.expected {
                "matched"
            } else {
                "unknown"
            };
            history.push(Point {
                at: o.at,
                matched,
                different,
                status,
            });
        }
        let fresh = last.is_some_and(|t| as_of - t <= max_age);
        if !fresh {
            status = "unknown"
        }
        Ok(Trace {
            status,
            history,
            ecs,
            as_of,
            max_age,
            observation_fresh: fresh,
            capture_sha256: digest(capture),
        })
    }
}
pub fn valid_binary(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
#[derive(Serialize)]
struct Point {
    at: u64,
    matched: usize,
    different: usize,
    status: &'static str,
}
#[derive(Serialize)]
pub struct Trace {
    pub status: &'static str,
    history: Vec<Point>,
    ecs: Vec<ecs::Coverage>,
    observation_fresh: bool,
    as_of: u64,
    max_age: u64,
    capture_sha256: String,
}
