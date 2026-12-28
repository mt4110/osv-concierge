//! Verify ClamAV's per-file result and its independent summary counters.
use super::{Issue, Result};
use crate::guard::isolate;
use concierge_core::guard::{
    Action,
    artifact::{Detection, Evidence, State},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const INVALID: Issue = Issue::Error("artifact_clamav_report_invalid");

pub(super) fn scan(
    exe: &Path,
    input: &Path,
    scratch: &Path,
    scheduled: &[(usize, PathBuf)],
    files: &mut [Evidence],
) -> Result<()> {
    if scheduled.is_empty() {
        return Ok(());
    }
    let db = input.join("db");
    let database = format!("--database={}", db.to_str().ok_or(INVALID)?);
    let temporary = format!("--tempdir={}", scratch.to_str().ok_or(INVALID)?);
    let mut args = vec![
        database.as_str(),
        temporary.as_str(),
        "--official-db-only=yes",
        "--allmatch=yes",
        "--alert-encrypted=yes",
        "--alert-exceeds-max=yes",
        "--alert-broken=yes",
        "--alert-broken-media=yes",
        "--max-filesize=16M",
        "--max-scansize=32M",
        "--max-files=256",
        "--max-recursion=6",
        "--pcre-max-filesize=16M",
    ];
    let mut paths = BTreeMap::new();
    for (id, path) in scheduled {
        let path = path.to_str().ok_or(INVALID)?;
        args.push(path);
        paths.insert(path, *id);
    }
    let output =
        isolate::run_clamav(exe, &args, input, scratch).map_err(|failure| match failure {
            isolate::Failure::Unavailable => Issue::Missing("isolation_unavailable"),
            isolate::Failure::Error => Issue::Error("artifact_clamav_failed"),
        })?;
    let stdout = Zeroizing::new(output.stdout);
    let stderr = Zeroizing::new(output.stderr);
    let stdout = std::str::from_utf8(&stdout).map_err(|_| INVALID)?;
    let stderr = std::str::from_utf8(&stderr).map_err(|_| INVALID)?;
    let parsed = parse(stdout, &paths, output.status.code())?;
    let unexpected_warning = stderr.lines().any(|line| {
        !matches!(
            line,
            "LibClamAV Warning: **************************************************"
                | "LibClamAV Warning: ***  The virus database is older than 7 days!  ***"
                | "LibClamAV Warning: ***   Please update it as soon as possible.    ***"
        )
    });
    for id in paths.values() {
        let target = &mut files[id - 1];
        let Some(status) = parsed.get(id) else {
            target.state = State::Incomplete("artifact_scan_skipped");
            continue;
        };
        let mut gap = unexpected_warning.then_some("artifact_scan_incomplete");
        for name in &status.found {
            if name.starts_with("Heuristics.Encrypted.") {
                gap = Some("artifact_encrypted");
            } else if name.starts_with("Heuristics.Limits.Exceeded") {
                gap = Some("artifact_scan_limits");
            } else if name.starts_with("Heuristics.Broken.") {
                gap = Some("artifact_container_unverified");
            } else {
                let action = if name.starts_with("PUA.") || name.starts_with("Heuristics.") {
                    Action::Review
                } else {
                    Action::Block
                };
                target.file.matches.push(Detection {
                    signature: (*name).into(),
                    action,
                });
            }
        }
        target.state = if status.skipped {
            State::Incomplete("artifact_scan_skipped")
        } else {
            gap.map_or(State::Scanned, State::Incomplete)
        };
    }
    Ok(())
}

#[derive(Default)]
struct Status<'a> {
    clean: bool,
    found: BTreeSet<&'a str>,
    skipped: bool,
}

fn parse<'a>(
    stdout: &'a str,
    paths: &BTreeMap<&str, usize>,
    code: Option<i32>,
) -> Result<BTreeMap<usize, Status<'a>>> {
    let (rows, summary) = stdout
        .split_once("\n----------- SCAN SUMMARY -----------\n")
        .ok_or(INVALID)?;
    let mut statuses = BTreeMap::<_, Status<'_>>::new();
    for row in rows.lines().filter(|line| !line.is_empty()) {
        let (path, text) = row.split_once(": ").ok_or(INVALID)?;
        let id = *paths.get(path).ok_or(INVALID)?;
        let status = statuses.entry(id).or_default();
        if text == "OK" && !status.clean && status.found.is_empty() && !status.skipped {
            status.clean = true;
        } else if text == "Empty file"
            && !status.clean
            && status.found.is_empty()
            && !status.skipped
        {
            status.skipped = true;
        } else if let Some(name) = text.strip_suffix(" FOUND").filter(|s| signature(s)) {
            if status.clean || status.skipped {
                return Err(INVALID);
            }
            status.found.insert(name);
        } else {
            return Err(INVALID);
        }
    }
    let mut fields = BTreeMap::new();
    for line in summary.lines().filter(|line| !line.is_empty()) {
        let (key, value) = line.split_once(": ").ok_or(INVALID)?;
        if fields.insert(key, value).is_some() {
            return Err(INVALID);
        }
    }
    let summary_number = |key| {
        fields
            .get(key)
            .and_then(|value| value.parse::<usize>().ok())
            .ok_or(INVALID)
    };
    let scanned = statuses.values().filter(|state| !state.skipped).count();
    let infected = statuses.values().filter(|s| !s.found.is_empty()).count();
    if fields.get("Engine version") != Some(&"1.4.7")
        || summary_number("Known viruses")? == 0
        || summary_number("Scanned directories")? != 0
        || summary_number("Scanned files")? != scanned
        || summary_number("Infected files")? != infected
        || fields
            .get("Total errors")
            .is_some_and(|value| *value != "0")
        || code != Some(i32::from(infected != 0))
    {
        return Err(INVALID);
    }
    Ok(statuses)
}

fn signature(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_output_and_duplicated_matches_are_accounted_for() {
        let paths = [("/one", 1), ("/two", 2), ("/three", 3)].into();
        let output = "/one: Eicar-Test-Signature FOUND\n/one: Eicar-Test-Signature FOUND\n/two: OK\n\n----------- SCAN SUMMARY -----------\nKnown viruses: 5\nEngine version: 1.4.7\nScanned directories: 0\nScanned files: 2\nInfected files: 1\n";
        let statuses = parse(output, &paths, Some(1)).unwrap();
        assert_eq!(statuses[&1].found.len(), 1);
        assert!(!statuses.contains_key(&3));
        assert!(parse(output, &paths, Some(0)).is_err());
        assert!(
            parse(
                &output.replace("Scanned files: 2", "Scanned files: 3"),
                &paths,
                Some(1)
            )
            .is_err()
        );
    }
}
