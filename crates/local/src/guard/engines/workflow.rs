//! Offline, single-file GitHub Actions audits with a pinned zizmor release.
use super::{Failure, Hit};
use crate::guard::{isolate, trust, write_input};
use std::{collections::BTreeSet, fs, path::Path};
use zeroize::Zeroizing;

use Failure::{Error, Incomplete, Unavailable};

pub(in crate::guard) const POLICY: &str = "zizmor-1.33.1-offline-auditor-medium-v1";
const START: &str = " INFO zizmor: 🌈 zizmor v1.33.1";
const COMPLETE: &str = " INFO audit: zizmor: 🌈 completed ";

// An isolated audit cannot follow local action definitions or inspect hosted
// action metadata. Quoted YAML keys can spell `uses` with escapes or a line
// continuation. Treat those forms as potentially containing references, too.
pub(in crate::guard) fn needs_online(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|part| part == b"uses")
        || bytes
            .windows(2)
            .any(|part| matches!(part, [b'\\', b'x' | b'u' | b'U' | b'\r' | b'\n']))
}

pub(in crate::guard) fn scan(exe: &Path, path: &[u8], bytes: &[u8]) -> Result<Vec<Hit>, Failure> {
    if bytes.is_empty() || bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        return Err(Incomplete);
    }
    let name = path.rsplit(|byte| *byte == b'/').next().ok_or(Incomplete)?;
    let workflow = path.strip_prefix(b".github/workflows/") == Some(name)
        && [b".yml".as_slice(), b".yaml"].iter().any(|suffix| {
            name.get(name.len().saturating_sub(suffix.len())..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
        });
    if !workflow && !matches!(name, b"action.yml" | b"action.yaml") {
        return Err(Incomplete);
    }

    let input = trust::temp(exe).map_err(|_| Error)?;
    let scratch = trust::temp(exe).map_err(|_| Error)?;
    // Never pass the original path or let zizmor infer the type from an
    // attacker-controlled basename. Only this frozen file is readable.
    let (dir, name, kind) = if workflow {
        let dir = input.path().join(".github/workflows");
        fs::create_dir_all(&dir).map_err(|_| Error)?;
        (dir, "subject.yml", "workflow")
    } else {
        (input.path().to_path_buf(), "action.yml", "action")
    };
    write_input(&dir, name, bytes).map_err(|_| Error)?;
    let subject = dir.join(name);
    let path = subject.to_str().ok_or(Error)?;
    let output = isolate::run(
        exe,
        &[
            "--offline",
            "--no-config",
            "--no-ignores",
            "--strict-collection",
            "--no-progress",
            "--color",
            "never",
            "--format",
            "json-v1",
            "--collect",
            "all",
            "--persona",
            "auditor",
            "--min-severity",
            "medium",
            "--",
            path,
        ],
        input.path(),
        scratch.path(),
    );
    let input_closed = input.close();
    let scratch_closed = scratch.close();
    if input_closed.is_err() || scratch_closed.is_err() {
        return Err(Error);
    }
    let output = output.map_err(|error| match error {
        isolate::Failure::Unavailable => Unavailable,
        isolate::Failure::Error => Error,
    })?;
    let stdout = Zeroizing::new(output.stdout);
    let stderr = Zeroizing::new(output.stderr);
    verify(output.status.code(), &stdout, &stderr, path, kind, bytes)
}

fn verify(
    status: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
    path: &str,
    kind: &str,
    source: &[u8],
) -> Result<Vec<Hit>, Failure> {
    let log = std::str::from_utf8(stderr).map_err(|_| Error)?;
    let mut lines = log.lines();
    if lines.next() != Some(START) {
        return Err(Error);
    }
    if status == Some(1)
        && stdout.is_empty()
        && lines.next() == Some("fatal: no audit was performed")
        && lines.next() == Some(format!("failed to load file://{path} as {kind}").as_str())
    {
        return Err(Incomplete);
    }
    if !matches!(status, Some(0 | 13 | 14)) {
        return Err(Error);
    }
    if lines.next().and_then(|line| line.strip_prefix(COMPLETE)) != Some(path)
        || lines.next().is_some()
    {
        return Err(Incomplete);
    }

    let report = concierge_core::read_json(stdout).map_err(|_| Error)?;
    let findings = report.as_array().ok_or(Error)?;
    let mut hits = BTreeSet::new();
    let mut expected_status = 0;
    let line_count = source.split_inclusive(|byte| *byte == b'\n').count() as u64;
    for finding in findings {
        let rule = allowed_rule(finding["ident"].as_str().ok_or(Error)?).ok_or(Incomplete)?;
        let severity = match finding["determinations"]["severity"].as_str() {
            Some("Medium") => 13,
            Some("High") => 14,
            _ => return Err(Error),
        };
        expected_status = expected_status.max(severity);
        // With --no-ignores, zizmor includes findings bearing ignore comments
        // in the output and preserves the original `ignored` marker.
        if !finding["ignored"].is_boolean() {
            return Err(Error);
        }
        let mut primary = None;
        for location in finding["locations"].as_array().ok_or(Error)? {
            let symbolic = &location["symbolic"];
            let concrete = &location["concrete"]["location"];
            if symbolic["key"]["Local"]["verbatim_path"] != path {
                return Err(Error);
            }
            let row = concrete["start_point"]["row"].as_u64().ok_or(Error)?;
            let end_row = concrete["end_point"]["row"].as_u64().ok_or(Error)?;
            let start = concrete["offset_span"]["start"].as_u64().ok_or(Error)?;
            let end = concrete["offset_span"]["end"].as_u64().ok_or(Error)?;
            if row >= line_count
                || row > end_row
                || end_row > line_count
                || start > end
                || end > source.len() as u64
            {
                return Err(Error);
            }
            if symbolic["kind"] == "Primary" && primary.replace(row + 1).is_some() {
                return Err(Error);
            }
        }
        let line = u32::try_from(primary.ok_or(Error)?).map_err(|_| Error)?;
        hits.insert((rule, line));
    }
    if status != Some(expected_status) {
        return Err(Error);
    }
    Ok(hits
        .into_iter()
        .map(|(rule, line)| Hit {
            rule: rule.into(),
            line,
        })
        .collect())
}

fn allowed_rule(id: &str) -> Option<&'static str> {
    const RULES: &[&str] = &[
        "adhoc-packages",
        "anonymous-definition",
        "archived-uses",
        "artipacked",
        "bot-conditions",
        "cache-poisoning",
        "concurrency-limits",
        "dangerous-triggers",
        "dependabot-cooldown",
        "dependabot-execution",
        "excessive-permissions",
        "forbidden-uses",
        "github-app",
        "github-env",
        "hardcoded-container-credentials",
        "impostor-commit",
        "insecure-commands",
        "insecure-url-scheme",
        "known-vulnerable-actions",
        "misfeature",
        "obfuscation",
        "overprovisioned-secrets",
        "ref-confusion",
        "ref-version-mismatch",
        "secrets-inherit",
        "secrets-outside-env",
        "self-hosted-runner",
        "self-repository",
        "stale-action-refs",
        "superfluous-actions",
        "template-injection",
        "typosquat-uses",
        "undocumented-permissions",
        "unpinned-images",
        "unpinned-tools",
        "unpinned-uses",
        "unredacted-secrets",
        "unsafe-checkout",
        "unsound-condition",
        "unsound-contains",
        "unsound-ternary",
        "use-trusted-publishing",
    ];
    RULES.iter().copied().find(|rule| *rule == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_only_completed_reports_for_the_frozen_input() {
        let path = "/private/tmp/subject.yml";
        let log = format!("{START}\n{COMPLETE}{path}\n");
        let source = b"permissions: write-all\n";
        let mut finding = json!({
            "ident": "excessive-permissions",
            "ignored": true,
            "determinations": {"severity": "High"},
            "locations": [{
                "symbolic": {"key": {"Local": {"verbatim_path": path}}, "kind": "Primary"},
                "concrete": {"location": {
                    "start_point": {"row": 0}, "end_point": {"row": 0},
                    "offset_span": {"start": 0, "end": 22}
                }, "feature": "never returned"}
            }]
        });
        let input = |status, findings: &[u8], log: &str| {
            verify(status, findings, log.as_bytes(), path, "workflow", source)
        };
        assert_eq!(input(Some(0), b"[]", &log), Ok(vec![]));
        let positive = format!("[{finding}]");
        assert_eq!(
            input(Some(14), positive.as_bytes(), &log),
            Ok(vec![Hit {
                rule: "excessive-permissions".into(),
                line: 1,
            }])
        );
        assert_eq!(input(Some(0), positive.as_bytes(), &log), Err(Error));
        assert_eq!(input(Some(0), b"[]", START), Err(Incomplete));

        finding["locations"][0]["symbolic"]["key"]["Local"]["verbatim_path"] = json!("another.yml");
        assert_eq!(
            input(Some(14), format!("[{finding}]").as_bytes(), &log),
            Err(Error)
        );
        finding["ident"] = json!("unknown-user-controlled-string");
        assert_eq!(
            input(Some(14), format!("[{finding}]").as_bytes(), &log),
            Err(Incomplete)
        );

        let invalid = format!(
            "{START}\nfatal: no audit was performed\nfailed to load file://{path} as workflow\n"
        );
        assert_eq!(input(Some(1), b"", &invalid), Err(Incomplete));
        assert_eq!(input(Some(1), b"", START), Err(Error));
    }

    #[test]
    fn marks_explicit_and_escaped_references_as_incomplete() {
        assert!(needs_online(b"- uses: ./local"));
        assert!(needs_online(br#"{ "\x75ses": example/action@v1 }"#));
        assert!(!needs_online(b"- run: echo fixture"));
    }

    #[test]
    #[ignore = "requires GUARD_TEST_ZIZMOR to name the verified local zizmor 1.33.1 executable"]
    fn live_zizmor_audits_positive_negative_and_invalid_inputs() {
        let exe = std::env::var_os("GUARD_TEST_ZIZMOR").expect("verified zizmor path");
        let exe = Path::new(&exe);
        let workflow = b".github/workflows/example.yaml";
        let sample = |permissions| {
            format!(
                "name: Fixture\non: workflow_dispatch\npermissions: {permissions}\njobs:\n  test:\n    name: Fixture\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo fixture\n"
            )
        };
        assert_eq!(scan(exe, workflow, sample("{}").as_bytes()), Ok(vec![]));
        assert_eq!(
            scan(
                exe,
                workflow,
                sample("write-all # zizmor: ignore[excessive-permissions]").as_bytes()
            ),
            Ok(vec![Hit {
                rule: "excessive-permissions".into(),
                line: 3,
            }])
        );
        assert_eq!(scan(exe, workflow, b"invalid yaml"), Err(Incomplete));
        let action = b"name: Fixture\ndescription: Fixture action\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo fixture\n";
        assert_eq!(
            scan(exe, b"actions/fixture/action.yaml", action),
            Ok(vec![])
        );
    }
}
