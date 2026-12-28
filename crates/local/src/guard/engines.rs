//! Single-file adapters for the admitted scanner versions.
//! Neither raw output nor third-party diagnostic text crosses this boundary.
use std::{fs, path::Path, process::Output};

use concierge_core::guard::Key;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Tool, isolate};

pub(super) mod betterleaks;
pub(super) mod code;
mod docker;
pub(super) mod secret;
#[cfg(test)]
mod tests;
pub(super) mod workflow;

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Hit {
    pub rule: String,
    /// Zero denotes a whole-file Dockerfile check without a source range.
    pub line: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Failure {
    Unavailable,
    Incomplete,
    Error,
}

use Failure::{Error, Incomplete};

pub(super) fn scan(
    tool: Tool,
    exe: &Path,
    input: &Path,
    scratch: &Path,
    key: &Key,
) -> Result<Vec<Hit>, Failure> {
    let (path, auxiliary) = match tool {
        Tool::Secret => (input.join("subject.txt"), input.join("gitleaks.toml")),
        Tool::Docker => (input.join("Dockerfile"), scratch.join("cache")),
    };
    // Only the private, read-only copy prepared from the selected blob.
    let source = Zeroizing::new(fs::read(&path).map_err(|_| Error)?);
    if <[u8; 32]>::from(Sha256::digest(&*source)) != key.input {
        return Err(Error);
    }
    if source.is_empty() || source.contains(&0) {
        return Err(Incomplete);
    }
    let path = path.to_str().ok_or(Error)?;
    let auxiliary = auxiliary.to_str().ok_or(Error)?;
    let fixture = if tool == Tool::Secret {
        let config = fs::read(auxiliary).map_err(|_| Error)?;
        match config.as_slice() {
            super::STANDARD => false,
            super::FIXTURE => true,
            _ => return Err(Error),
        }
    } else {
        false
    };
    if fixture != (key.policy == concierge_core::guard::GITLEAKS_FIXTURE_POLICY) {
        return Err(Error);
    }
    let args: &[&str] = match tool {
        // Debug/trace can include decoded data even with redaction enabled.
        Tool::Secret => &[
            "dir",
            "--config",
            auxiliary,
            "--no-banner",
            "--no-color",
            "--ignore-gitleaks-allow",
            "--redact=100",
            "--log-level",
            "info",
            "--exit-code",
            "31",
            "--report-format",
            "json",
            "--report-path",
            "-",
            path,
        ],
        Tool::Docker => {
            if docker::inline_exclusion(&source) {
                return Err(Incomplete);
            }
            &[
                "config",
                "--config=",
                "--ignorefile=",
                "--cache-dir",
                auxiliary,
                "--misconfig-scanners",
                "dockerfile",
                "--disable-telemetry",
                "--skip-version-check",
                "--skip-check-update",
                "--format",
                "json",
                "--include-non-failures",
                "--exit-code",
                "31",
                path,
            ]
        }
    };
    let output = isolate::run(exe, args, input, scratch).map_err(|err| match err {
        isolate::Failure::Unavailable => Failure::Unavailable,
        isolate::Failure::Error => Error,
    })?;
    verify(tool, path, auxiliary, fixture, &source, output)
}

fn verify(
    tool: Tool,
    path: &str,
    auxiliary: &str,
    fixture: bool,
    source: &[u8],
    output: Output,
) -> Result<Vec<Hit>, Failure> {
    let found = match output.status.code() {
        Some(0) => false,
        Some(31) => true,
        _ => return Err(Error),
    };
    let stdout = Zeroizing::new(output.stdout);
    let stderr = Zeroizing::new(output.stderr);
    let report = concierge_core::read_json(&stdout).map_err(|_| Error)?;
    let log = std::str::from_utf8(&stderr).map_err(|_| Error)?;
    if log
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
    {
        return Err(Error);
    }
    let lines = source.split_inclusive(|b| *b == b'\n').count() as u32;
    let hits = match tool {
        Tool::Secret => secret::parse(&report, log, path, fixture, lines, source.len()),
        Tool::Docker => docker::parse(&report, log, path, auxiliary, lines),
    }?;
    if found == hits.is_empty() {
        return Err(Error);
    }
    Ok(hits)
}

fn positive(value: &Value, maximum: u32) -> Result<u32, Failure> {
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=maximum).contains(n))
        .ok_or(Error)
}
