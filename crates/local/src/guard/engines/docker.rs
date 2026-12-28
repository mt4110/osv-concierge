//! Trivy config 0.77.0. Only the deliberately selected, embedded Dockerfile
//! rules are accepted. A normal exit may also mean no file parsed at all.
use std::collections::BTreeSet;

use super::{Error, Failure, Hit, Incomplete, Value, positive};

const RULES: [&str; 27] = [
    "DS-0001", "DS-0002", "DS-0004", "DS-0005", "DS-0006", "DS-0007", "DS-0008", "DS-0009",
    "DS-0010", "DS-0011", "DS-0012", "DS-0013", "DS-0014", "DS-0015", "DS-0016", "DS-0017",
    "DS-0019", "DS-0020", "DS-0021", "DS-0022", "DS-0023", "DS-0025", "DS-0026", "DS-0027",
    "DS-0029", "DS-0030", "DS-0031",
];

// Even with --ignorefile=, an inline ignore can hide one of multiple failures
// of the same rule. The rule ID could still be present in the report.
pub(super) fn inline_exclusion(source: &[u8]) -> bool {
    source.split(|b| *b == b'\n').any(|line| {
        let Some(comment) = line.iter().position(|b| *b == b'#') else {
            return false;
        };
        line[comment..]
            .windows(6)
            .any(|s| s.eq_ignore_ascii_case(b"trivy:") || s.eq_ignore_ascii_case(b"tfsec:"))
    })
}

fn completion(log: &str, cache: &str) -> Result<(), Failure> {
    let mut records = log
        .lines()
        .map(|line| line.split_once('\t').map(|(_, msg)| msg));
    // --skip-check-update and a fresh, empty cache intentionally select the
    // embedded bundle. Any other error, cache source or diagnostic is rejected.
    let fallback = format!(
        "ERROR\t[misconfig] Falling back to embedded checks\terr=\"failed to check cache: cache does not exist at \\\"{cache}/policy/content\\\"\""
    );
    for expected in [
        "INFO\t[misconfig] Misconfiguration scanning is enabled",
        "INFO\t[checks-client] No downloadable checks were loaded as --skip-check-update is enabled, loading from existing cache...",
        &fallback,
    ] {
        if records.next().flatten() != Some(expected) {
            return Err(Error);
        }
    }
    match records.next().flatten() {
        Some("INFO\tDetected config files\tnum=1") if records.next().is_none() => Ok(()),
        Some(line)
            if line.starts_with("ERROR\t[dockerfile scanner] Failed to parse file\t")
                && records.next().flatten() == Some("INFO\tDetected config files\tnum=0")
                && records.next().is_none() =>
        {
            Err(Incomplete)
        }
        _ => Err(Error),
    }
}

fn location(cause: &Value, lines: u32) -> Result<u32, Failure> {
    match (cause.get("StartLine"), cause.get("EndLine")) {
        (None, None) => Ok(0),
        (Some(start), Some(end)) => {
            let line = positive(start, lines)?;
            if positive(end, lines)? < line {
                return Err(Error);
            }
            Ok(line)
        }
        _ => Err(Error),
    }
}

pub(super) fn parse(
    report: &Value,
    log: &str,
    path: &str,
    cache: &str,
    lines: u32,
) -> Result<Vec<Hit>, Failure> {
    if report["SchemaVersion"] != 2
        || report["Trivy"]["Version"] != "0.77.0"
        || report["ArtifactType"] != "filesystem"
        || report["ArtifactName"] != path
    {
        return Err(Error);
    }
    completion(log, cache)?;
    let [result] = report["Results"].as_array().ok_or(Error)?.as_slice() else {
        return Err(Error);
    };
    if result["Target"] != "Dockerfile"
        || result["Class"] != "config"
        || result["Type"] != "dockerfile"
        || result.as_object().ok_or(Error)?.len() != 5
    {
        return Err(Error);
    }
    let mut passed = BTreeSet::new();
    let mut failed = BTreeSet::new();
    let mut locations = BTreeSet::new();
    let mut hits = Vec::new();
    for item in result["Misconfigurations"].as_array().ok_or(Error)? {
        let id = item["ID"].as_str().ok_or(Error)?;
        let rule = RULES[RULES.binary_search(&id).map_err(|_| Error)?];
        let namespace = format!("builtin.dockerfile.DS{}", &rule[4..]);
        let cause = &item["CauseMetadata"];
        if item["Namespace"] != namespace
            || item["Query"] != format!("data.{namespace}.deny")
            || item["Type"] != "Dockerfile Security Check"
            || cause["Provider"] != "Dockerfile"
        {
            return Err(Error);
        }
        let line = location(cause, lines)?;
        match item["Status"].as_str() {
            Some("PASS") if line == 0 && !failed.contains(rule) && passed.insert(rule) => {}
            Some("FAIL") if !passed.contains(rule) && locations.insert((rule, line)) => {
                failed.insert(rule);
                hits.push(Hit {
                    rule: rule.into(),
                    line,
                });
            }
            _ => return Err(Error),
        }
    }
    let summary = &result["MisconfSummary"];
    if summary.as_object().ok_or(Error)?.len() != 2
        || summary["Successes"] != passed.len()
        || summary["Failures"] != hits.len()
    {
        return Err(Error);
    }
    if passed.len() + failed.len() != RULES.len() {
        return Err(Incomplete);
    }
    Ok(hits)
}
