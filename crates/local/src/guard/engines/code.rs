//! Local, single-file Opengrep rules for the languages admitted by guard.
use std::{collections::BTreeSet, path::Path};

use serde_json::Value;
use zeroize::Zeroizing;

use super::{Error, Failure, Hit, Incomplete};
use crate::guard::{isolate, trust, write_input};

// SPDX-License-Identifier: MIT
pub(in crate::guard) const RULES: &[u8] = br#"rules:
  - id: concierge-rust-shell-command
    languages: [rust]
    severity: WARNING
    message: Review explicit shell invocation.
    patterns:
      - pattern-either:
          - pattern: Command::new($SHELL)
          - pattern: std::process::Command::new($SHELL)
          - pattern: tokio::process::Command::new($SHELL)
      - metavariable-regex:
          metavariable: $SHELL
          regex: '^"(/(usr/)?bin/)?(sh|bash|dash|zsh)"$'
  - id: concierge-rust-accept-invalid-tls-certs
    languages: [rust]
    severity: WARNING
    message: TLS certificate verification is disabled.
    pattern: $BUILDER.danger_accept_invalid_certs(true)
  - id: concierge-js-eval
    languages: [javascript, typescript]
    severity: WARNING
    message: Review dynamic evaluation of a JavaScript expression.
    pattern: eval(...)
"#;

pub(in crate::guard) fn scan(exe: &Path, path: &[u8], bytes: &[u8]) -> Result<Vec<Hit>, Failure> {
    let (filename, expected_rules) = subject(path).ok_or(Incomplete)?;
    let source = std::str::from_utf8(bytes).map_err(|_| Incomplete)?;
    if source.is_empty() || bytes.contains(&0) || inline_suppression(bytes) {
        return Err(Incomplete);
    }

    let root = std::env::current_dir().map_err(|_| Error)?;
    let input = trust::temp(&root).map_err(|_| Error)?;
    let scratch = trust::temp(&root).map_err(|_| Error)?;
    write_input(input.path(), filename, bytes).map_err(|_| Error)?;
    write_input(input.path(), "rules.yaml", RULES).map_err(|_| Error)?;
    let target = input.path().join(filename);
    let target = target.to_str().ok_or(Error)?;
    let rules = input.path().join("rules.yaml");
    let args = [
        "scan",
        "--json",
        "--quiet",
        "--no-progress-bar",
        "--strict",
        "--disable-nosem",
        "--no-git-ignore",
        "--no-rewrite-rule-ids",
        "--optimizations=none",
        "--time",
        "--jobs=1",
        "--config",
        rules.to_str().ok_or(Error)?,
        "--project-root",
        input.path().to_str().ok_or(Error)?,
        target,
    ];
    let output =
        isolate::run(exe, &args, input.path(), scratch.path()).map_err(
            |failure| match failure {
                isolate::Failure::Unavailable => Failure::Unavailable,
                isolate::Failure::Error => Error,
            },
        )?;
    let stdout = Zeroizing::new(output.stdout);
    let stderr = Zeroizing::new(output.stderr);
    match output.status.code() {
        Some(0) if stderr.is_empty() => {
            let report = concierge_core::read_json(&stdout).map_err(|_| Error)?;
            verify(&report, source, target, expected_rules)
        }
        Some(3) => Err(Incomplete),
        _ => Err(Error),
    }
}

const RUST: &[&str] = &[
    "concierge-rust-accept-invalid-tls-certs",
    "concierge-rust-shell-command",
];
const JS: &[&str] = &["concierge-js-eval"];

fn subject(path: &[u8]) -> Option<(&'static str, &'static [&'static str])> {
    let name = path.rsplit(|b| *b == b'/').next()?;
    let dot = name.iter().rposition(|b| *b == b'.')?;
    Some(match name[dot + 1..].to_ascii_lowercase().as_slice() {
        b"rs" => ("subject.rs", RUST),
        b"js" => ("subject.js", JS),
        b"jsx" => ("subject.jsx", JS),
        b"ts" => ("subject.ts", JS),
        b"tsx" => ("subject.tsx", JS),
        b"mjs" => ("subject.mjs", JS),
        b"cjs" => ("subject.cjs", JS),
        _ => return None,
    })
}

fn inline_suppression(bytes: &[u8]) -> bool {
    bytes
        .split(|b| !b.is_ascii_alphanumeric() && *b != b'_')
        .any(|token| {
            [b"nosem".as_slice(), b"nosemgrep", b"noopengrep"]
                .iter()
                .any(|directive| token.eq_ignore_ascii_case(directive))
        })
}

fn same_rules<'a>(rules: impl Iterator<Item = Option<&'a str>>, expected: &[&str]) -> bool {
    let Some(mut actual) = rules.collect::<Option<Vec<_>>>() else {
        return false;
    };
    actual.sort_unstable();
    actual == expected
}

fn verify(
    report: &Value,
    source: &str,
    target: &str,
    expected: &[&str],
) -> Result<Vec<Hit>, Failure> {
    if report["version"] != "2.2.0" {
        return Err(Error);
    }
    for field in ["errors", "skipped_rules", "interfile_languages_used"] {
        if !report[field].as_array().ok_or(Error)?.is_empty() {
            return Err(Incomplete);
        }
    }
    let paths = &report["paths"];
    let [scanned] = paths["scanned"].as_array().ok_or(Error)?.as_slice() else {
        return Err(Incomplete);
    };
    if scanned != target
        || paths
            .get("skipped")
            .is_some_and(|v| v.as_array().is_none_or(|skipped| !skipped.is_empty()))
    {
        return Err(Incomplete);
    }
    // A selected file can still be skipped by prefiltering or have rules omitted.
    // Opengrep 2.2.0 reports the parsed bytes and the per-rule run in --time.
    let time = &report["time"];
    let rules = time["rules"].as_array().ok_or(Error)?;
    let [timing] = time["targets"].as_array().ok_or(Error)?.as_slice() else {
        return Err(Incomplete);
    };
    let match_times = timing["match_times"].as_array().ok_or(Error)?;
    if timing["path"] != target
        || timing["num_bytes"] != source.len()
        || time["total_bytes"] != source.len()
        || !timing["parse_time"].as_f64().is_some_and(|time| time > 0.0)
        || !same_rules(rules.iter().map(Value::as_str), expected)
        || !same_rules(
            match_times
                .iter()
                .map(|row| match row.as_array()?.as_slice() {
                    [rule, duration] if duration.as_f64().is_some_and(|time| time >= 0.0) => {
                        rule.as_str()
                    }
                    _ => None,
                }),
            expected,
        )
    {
        return Err(Incomplete);
    }

    let line_starts: Vec<_> = std::iter::once(0)
        .chain(
            source
                .bytes()
                .enumerate()
                .filter_map(|(i, b)| (b == b'\n').then_some(i + 1)),
        )
        .collect();
    let mut ranges = BTreeSet::new();
    let mut hits = BTreeSet::new();
    for result in report["results"].as_array().ok_or(Error)? {
        let rule = result["check_id"].as_str().ok_or(Error)?;
        if result["extra"]["is_ignored"] == true {
            return Err(Incomplete);
        }
        let (line, start) = position(&result["start"], source, &line_starts)?;
        let (_, end) = position(&result["end"], source, &line_starts)?;
        if result["path"] != target
            || result["extra"]["is_ignored"] != false
            || !expected.contains(&rule)
            || end <= start
            || !ranges.insert((rule, start, end))
        {
            return Err(Error);
        }
        hits.insert((line, rule));
    }
    Ok(hits
        .into_iter()
        .map(|(line, rule)| Hit {
            rule: rule.into(),
            line,
        })
        .collect())
}

fn position(value: &Value, source: &str, line_starts: &[usize]) -> Result<(u32, usize), Failure> {
    let offset = value["offset"]
        .as_u64()
        .and_then(|offset| usize::try_from(offset).ok())
        .filter(|offset| source.is_char_boundary(*offset))
        .ok_or(Error)?;
    let line = line_starts.partition_point(|start| *start <= offset);
    let column = offset - line_starts[line - 1] + 1;
    if value["line"] != line || value["col"] != column {
        return Err(Error);
    }
    Ok((u32::try_from(line).map_err(|_| Error)?, offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn incomplete_parse_and_skipped_file_are_never_clean() {
        let source = "let a = 1;\n";
        let target = "/private/tmp/oc-guard-test/subject.js";
        let mut report = json!({
            "version": "2.2.0",
            "errors": [],
            "skipped_rules": [],
            "interfile_languages_used": [],
            "paths": {"scanned": [target]},
            "time": {
                "rules": JS,
                "total_bytes": source.len(),
                "targets": [{
                    "path": target,
                    "num_bytes": source.len(),
                    "parse_time": 0.001,
                    "match_times": [[JS[0], 0.0001]]
                }]
            },
            "results": []
        });
        assert_eq!(verify(&report, source, target, JS), Ok(vec![]));
        for (pointer, bad) in [
            ("/paths/scanned", json!([])),
            ("/time/targets/0/parse_time", json!(0.0)),
            ("/time/targets/0/match_times", json!([])),
            ("/time/targets/0/num_bytes", json!(0)),
            ("/errors", json!([{"code": 3, "type": "PartialParsing"}])),
            ("/skipped_rules", json!([JS[0]])),
        ] {
            let mut changed = report.clone();
            *changed.pointer_mut(pointer).unwrap() = bad;
            assert_eq!(verify(&changed, source, target, JS), Err(Incomplete));
        }
        report["paths"]["skipped"] = json!([{"reason": "ignored"}]);
        assert_eq!(verify(&report, source, target, JS), Err(Incomplete));
    }

    #[test]
    fn recognizes_all_inline_suppressions_without_matching_larger_identifiers() {
        for source in [
            b"eval(a); // nosemgrep: concierge-js-eval".as_slice(),
            b"// noopengrep",
            b"/* nosem */",
        ] {
            assert!(inline_suppression(source));
        }
        assert!(!inline_suppression(b"const biomarker_nosem = 1;"));
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[ignore = "needs locally verified Opengrep 2.2.0 via GUARD_TEST_OPENGREP"]
    #[test]
    fn real_opengrep_covers_supported_extensions_and_rejects_parse_errors() {
        let exe = std::env::var_os("GUARD_TEST_OPENGREP").expect("approved local Opengrep");
        let exe = Path::new(&exe);
        for (path, source, expected) in [
            (
                b"app.rs".as_slice(),
                b"fn main() { let _ = std::process::Command::new(\"/bin/sh\"); }".as_slice(),
                RUST[1],
            ),
            (
                b"app.rs",
                b"fn check(c: Client) { c.danger_accept_invalid_certs(true); }",
                RUST[0],
            ),
            (b"app.js", b"eval(\"1+1\");", JS[0]),
            (b"app.jsx", b"<div>{eval(\"1+1\")}</div>;", JS[0]),
            (b"app.ts", b"const a: number = eval(\"1+1\");", JS[0]),
            (b"app.tsx", b"<div>{eval(\"1+1\")}</div>;", JS[0]),
            (b"app.mjs", b"eval(\"1+1\");", JS[0]),
            (b"app.cjs", b"eval(\"1+1\");", JS[0]),
        ] {
            assert_eq!(
                scan(exe, path, source),
                Ok(vec![Hit {
                    rule: expected.into(),
                    line: 1,
                }]),
            );
        }
        assert_eq!(scan(exe, b"app.js", b"const a = 1;"), Ok(vec![]));
        assert_eq!(scan(exe, b"app.js", b"const = {"), Err(Incomplete));
        assert_eq!(
            scan(exe, b"app.js", b"eval(\"1+1\"); // nosemgrep"),
            Err(Incomplete),
        );
    }
}
