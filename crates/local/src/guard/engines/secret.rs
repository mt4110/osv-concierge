//! Gitleaks 8.30.1. Its JSON only describes findings. Bind a single input to
//! the raw byte count (not the rounded human-readable size) and result count.
use std::collections::BTreeSet;

use super::{Error, Failure, Hit, Incomplete, Value, positive};

pub(in crate::guard) fn completion(log: &str, bytes: usize, count: usize) -> Result<(), Failure> {
    let mut records = log
        .lines()
        .map(|line| line.split_once(' ').map(|(_, msg)| msg));
    let scanned = records.next().flatten().ok_or(Error)?;
    let summary = records.next().flatten().ok_or(Error)?;
    if records.next().is_some() {
        return Err(Error);
    }
    let (size, details) = scanned
        .strip_prefix("INF scanned ~")
        .and_then(|s| s.split_once(" bytes ("))
        .ok_or(Error)?;
    let (size_display, duration) = details.split_once(") in ").ok_or(Error)?;
    if size_display.is_empty() || duration.is_empty() {
        return Err(Error);
    }
    if bytes == 0 || size.parse::<usize>().map_err(|_| Error)? != bytes {
        return Err(Incomplete);
    }
    if (count == 0 && summary != "INF no leaks found")
        || (count != 0 && summary != format!("WRN leaks found: {count}"))
    {
        return Err(Error);
    }
    Ok(())
}

pub(super) fn trusted_rule(id: &str, fixture: bool) -> Result<&'static str, Failure> {
    Ok(match id {
        "concierge-test-secret" if fixture => "concierge-test-secret",
        "concierge-test-secret" => return Err(Error),
        "private-key" => "private-key",
        "generic-api-key" => "generic-api-key",
        "github-pat" => "github-pat",
        "github-fine-grained-pat" => "github-fine-grained-pat",
        "github-oauth" => "github-oauth",
        "jwt" => "jwt",
        _ if (1..=96).contains(&id.len())
            && id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
            }) =>
        {
            "gitleaks-default"
        }
        _ => return Err(Error),
    })
}

pub(super) fn parse(
    report: &Value,
    log: &str,
    path: &str,
    fixture: bool,
    lines: u32,
    bytes: usize,
) -> Result<Vec<Hit>, Failure> {
    let findings = report.as_array().ok_or(Error)?;
    completion(log, bytes, findings.len())?;
    let mut seen = BTreeSet::new();
    let mut hits = Vec::new();
    for item in findings {
        hits.push(parse_hit(item, path, fixture, lines, bytes, &mut seen)?);
    }
    Ok(hits)
}

pub(in crate::guard) fn parse_hit<'a>(
    item: &'a Value,
    path: &str,
    fixture: bool,
    lines: u32,
    bytes: usize,
    seen: &mut BTreeSet<(&'a str, u32, u32, u32, u32)>,
) -> Result<Hit, Failure> {
    let id = item["RuleID"].as_str().ok_or(Error)?;
    let line = positive(&item["StartLine"], lines)?;
    let end = positive(&item["EndLine"], lines)?;
    let column = positive(&item["StartColumn"], bytes as u32)?;
    let last = positive(&item["EndColumn"], bytes as u32)?;
    if item["File"] != path
        || item["SymlinkFile"] != ""
        || item["Commit"] != ""
        || item["Secret"] != "REDACTED"
        || item["Fingerprint"] != format!("{path}:{id}:{line}")
        || (end, last) < (line, column)
        || !seen.insert((id, line, column, end, last))
    {
        return Err(Error);
    }
    Ok(Hit {
        rule: trusted_rule(id, fixture)?.into(),
        line,
    })
}
