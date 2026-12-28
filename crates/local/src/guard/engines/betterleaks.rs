//! Pinned native Betterleaks 2.0.3. Only one frozen file enters the sandbox.
use super::{Error, Failure, Hit, Incomplete, positive, secret};
use crate::guard::{Issue, isolate, trust, write_input};
use std::{collections::BTreeSet, path::Path};
use zeroize::Zeroizing;

pub(in crate::guard) const CONFIG: &str =
    "ffcfc54b042bbad8dd2e9022697c6432825590d72229a76c4c337235cd3c7b9e";

pub(in crate::guard) fn scan(root: &Path, exe: &Path, bytes: &[u8]) -> Result<Vec<Hit>, Failure> {
    run(root, exe, Some(bytes))
}
fn run(root: &Path, exe: &Path, bytes: Option<&[u8]>) -> Result<Vec<Hit>, Failure> {
    let input = trust::temp(root).map_err(|_| Error)?;
    let scratch = trust::temp(root).map_err(|_| Error)?;
    let file = input.path().join("subject.txt");
    if let Some(bytes) = bytes {
        write_input(input.path(), "subject.txt", bytes).map_err(|_| Error)?;
    }
    let path = file.to_str().ok_or(Error)?;
    let output = isolate::run(
        exe,
        &[
            "filesystem",
            "--no-color",
            "--no-banner",
            "--silent",
            "--redact",
            "--no-allow-signatures",
            "--max-decode-depth=1",
            "--max-archive-depth=0",
            "--jobs=1",
            "--output=-",
            path,
        ],
        input.path(),
        scratch.path(),
    )
    .map_err(|e| match e {
        isolate::Failure::Unavailable => Failure::Unavailable,
        isolate::Failure::Error => Error,
    })?;
    let stdout = Zeroizing::new(output.stdout);
    let stderr = Zeroizing::new(output.stderr);
    let report = concierge_core::read_json(&stdout).map_err(|_| Error)?;
    let scan = &report["scan"];
    let findings = report["findings"].as_array().ok_or(Error)?;
    if report["schema_version"] != "1"
        || scan["betterleaks_version"] != "2.0.3"
        || scan["config_hash"] != CONFIG
        || scan["source"] != serde_json::json!({"type":"filesystem","targets":[path]})
    {
        return Err(Error);
    }
    if scan["state"] == "incomplete" || bytes.is_none() {
        return Err(Incomplete);
    }
    let bytes = bytes.ok_or(Incomplete)?;
    if scan["state"] != "complete"
        || scan["bytes_scanned"].as_u64() != Some(bytes.len() as u64)
        || scan["num_findings"].as_u64() != Some(findings.len() as u64)
        || output.status.code() != Some(i32::from(!findings.is_empty()))
    {
        return Err(Error);
    }
    // Refuse diagnostic warnings/errors other than the exact finding summary.
    let mut log = std::str::from_utf8(&stderr)
        .map_err(|_| Error)?
        .lines()
        .map(|s| s.split_once(' ').map(|(_, m)| m));
    let started = format!("INF starting scan config_hash={CONFIG}");
    let summary = if findings.is_empty() {
        "INF no leaks found".into()
    } else {
        format!("WRN leaks found: {}", findings.len())
    };
    if log.next().flatten() != Some(&started)
        || !log
            .next()
            .flatten()
            .is_some_and(|s| s.starts_with(&format!("INF scanned ~{} bytes (", bytes.len())))
        || log.next().flatten() != Some(&summary)
        || log.next().is_some()
    {
        return Err(Incomplete);
    }
    let lines = bytes.split_inclusive(|&b| b == b'\n').count() as u32;
    let mut seen = BTreeSet::new();
    let hits = findings
        .iter()
        .map(|finding| {
            let id = finding["rule_id"].as_str().ok_or(Error)?;
            let at = &finding["location"];
            let start = positive(&at["start_line"], lines)?;
            let end = positive(&at["end_line"], lines)?;
            let first = positive(&at["start_column"], bytes.len() as u32)?;
            let last = positive(&at["end_column"], bytes.len() as u32)?;
            if at["path"] != path
                || (end, last) < (start, first)
                || finding["match"]["value"] != "REDACTED"
                || finding["match"]["full"] != "REDACTED"
                || !seen.insert((id, start, first, end, last))
            {
                return Err(Error);
            }
            let rule = match secret::trusted_rule(id, false)? {
                "gitleaks-default" => "betterleaks-default",
                rule => rule,
            };
            Ok(Hit {
                rule: rule.into(),
                line: start,
            })
        })
        .collect();
    input.close().and(scratch.close()).map_err(|_| Error)?;
    hits
}

pub(in crate::guard) fn probe(
    root: &Path,
    exe: &Path,
    check: impl Fn() -> Result<(), Issue>,
) -> Result<(), Issue> {
    let failure = |error| match error {
        Failure::Unavailable => Issue::Missing("isolation_unavailable"),
        _ => Issue::Error("guard_probe_failed"),
    };
    let fixture = super::super::probe::test_key();
    check()?;
    let positive = scan(root, exe, fixture.as_bytes()).map_err(failure)?;
    check()?;
    if !matches!(&positive[..],[hit] if hit.rule=="private-key" && hit.line==1)
        || !scan(root, exe, b"MODE=ci\n").map_err(failure)?.is_empty()
    {
        return Err(Issue::Error("guard_probe_failed"));
    }
    check()?;
    if !matches!(run(root, exe, None), Err(Incomplete)) {
        return Err(Issue::Error("guard_probe_failed"));
    }
    check()
}
