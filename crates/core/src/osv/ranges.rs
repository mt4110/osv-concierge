//! Evaluate OSV version events for npm and crates.io. No Git revision inference.
use alloc::{format, string::String, vec::Vec};
use semver::{BuildMetadata, Version};
use serde::Deserialize;

#[derive(Deserialize)]
pub(super) struct Range {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<Event>,
}

// Externally tagged variants require exactly one transition per event object.
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

const INVALID: &str = "OSV のバージョン範囲を判定できません。";

fn parse(value: &str, ecosystem_bound: bool) -> Result<Version, &'static str> {
    // Some OSV ECOSYSTEM bounds are major.minor (e.g. next, GHSA-3h52-269p-cp9r).
    let mut version = if ecosystem_bound
        && value.split_once('.').is_some_and(|(a, b)| {
            !a.is_empty() && !b.is_empty() && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())
        }) {
        Version::parse(&format!("{value}.0"))
    } else {
        Version::parse(value)
    }
    .map_err(|_| INVALID)?;
    // OSV compares precedence. Version::Ord also compares build metadata.
    version.build = BuildMetadata::EMPTY;
    Ok(version)
}

impl Range {
    fn contains(&self, target: &Version) -> Result<bool, &'static str> {
        let ecosystem = self.kind == "ECOSYSTEM";
        let mut changes = Vec::new();
        let (mut fixed, mut last) = (false, false);
        let mut before_limit = None;
        for event in &self.events {
            let bound = match event {
                // None sorts below every SemVer, even 0.0.0-0.
                Event::Introduced(v) if v == "0" => None,
                Event::Introduced(v) => Some(parse(v, ecosystem)?),
                Event::Fixed(v) => {
                    fixed = true;
                    Some(parse(v, ecosystem)?)
                }
                Event::LastAffected(v) => {
                    last = true;
                    Some(parse(v, ecosystem)?)
                }
                Event::Limit(v) => {
                    // OSV limits are alternatives. At least one must admit the version.
                    let allowed = v == "*" || target < &parse(v, ecosystem)?;
                    before_limit = Some(allowed || before_limit.unwrap_or(false));
                    continue;
                }
            };
            changes.push((bound, event));
        }
        // Input order is not guaranteed. A single-version inclusive range
        // applies its introduction before its last_affected at the same bound.
        changes.sort_unstable();
        if fixed && last || !matches!(changes.first(), Some((_, Event::Introduced(_)))) {
            return Err(INVALID);
        }
        let mut active = false;
        for (bound, event) in changes {
            if let Some(v) = bound
                && (target < &v || (target == &v && matches!(event, Event::LastAffected(_))))
            {
                break;
            }
            active = matches!(event, Event::Introduced(_));
        }
        Ok(active && before_limit.unwrap_or(true))
    }
}

pub(super) fn affected(
    versions: &[String],
    ranges: &[Range],
    version: &str,
) -> Result<bool, &'static str> {
    if versions.iter().any(|v| v == version) {
        return Ok(true);
    }
    let target = parse(version, false)?;
    let mut known = !versions.is_empty();
    let mut hit = false;
    for range in ranges {
        match range.kind.as_str() {
            "SEMVER" | "ECOSYSTEM" => {
                known = true;
                hit |= range.contains(&target)?;
            }
            // A package version cannot be ordered relative to a commit hash.
            "GIT" => {}
            _ => return Err(INVALID),
        }
    }
    if !known || versions.iter().any(|v| v.trim().is_empty()) {
        return Err(INVALID);
    }
    Ok(hit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges(data: &str) -> Vec<Range> {
        serde_json::from_slice(data.as_bytes()).unwrap()
    }

    #[test]
    fn handles_disjoint_intervals_and_unordered_events() {
        let r = ranges(
            r#"[{"type":"SEMVER","events":[
            {"fixed":"3.0.1"},{"introduced":"0"},{"introduced":"3.0.0"},{"fixed":"2.0.0"}
        ]}]"#,
        );
        for v in ["0.0.0-0", "2.0.0-rc.1", "3.0.0+build", "3.0.1-beta"] {
            assert_eq!(affected(&[], &r, v), Ok(true), "{v}");
        }
        for v in ["2.0.0+build", "3.0.0-rc.1", "3.0.1", "4.0.0"] {
            assert_eq!(affected(&[], &r, v), Ok(false), "{v}");
        }
    }

    #[test]
    fn explicit_versions_are_additive_and_last_affected_is_inclusive() {
        let r = ranges(
            r#"[{"type":"SEMVER","events":[
            {"last_affected":"2.0.0"},{"introduced":"2.0.0"}
        ]},{"type":"SEMVER","events":[{"introduced":"3.0.0"}]}]"#,
        );
        let explicit = ["1.0.0".into()];
        for v in ["1.0.0", "2.0.0", "3.0.1"] {
            assert_eq!(affected(&explicit, &r, v), Ok(true));
        }
        assert_eq!(affected(&explicit, &r, "2.0.1"), Ok(false));
        assert_eq!(affected(&explicit, &[], "1.0.0"), Ok(true));
        assert_eq!(affected(&explicit, &[], "1.0.1"), Ok(false));
    }

    #[test]
    fn limits_are_exclusive_and_any_admitting_limit_suffices() {
        let r = ranges(
            r#"[{"type":"SEMVER","events":[
            {"limit":"2.0.0"},{"limit":"1.0.0"},{"introduced":"0"}
        ]}]"#,
        );
        assert_eq!(affected(&[], &r, "1.0.0"), Ok(true));
        assert_eq!(affected(&[], &r, "2.0.0"), Ok(false));
        let r = ranges(r#"[{"type":"SEMVER","events":[{"limit":"*"},{"introduced":"0"}]}]"#);
        assert_eq!(affected(&[], &r, "42.0.0"), Ok(true));
    }

    #[test]
    fn ecosystem_bounds_can_omit_patch_but_semver_cannot() {
        let r = ranges(
            r#"[{"type":"ECOSYSTEM","events":[{"introduced":"13.0"},{"fixed":"14.2.30"}]}]"#,
        );
        assert_eq!(affected(&[], &r, "13.0.0"), Ok(true));
        assert_eq!(affected(&[], &r, "14.2.30"), Ok(false));
        let strict = ranges(r#"[{"type":"SEMVER","events":[{"introduced":"13.0"}]}]"#);
        assert!(affected(&[], &strict, "13.0.0").is_err());
    }

    #[test]
    fn cannot_infer_safety_from_commit_hashes_or_bad_events() {
        let git = ranges(r#"[{"type":"GIT","events":[{"introduced":"0"}]}]"#);
        assert_eq!(affected(&["1.0.0".into()], &git, "1.0.0"), Ok(true));
        assert_eq!(affected(&["1.0.0".into()], &git, "1.0.1"), Ok(false));
        assert!(affected(&[], &git, "1.0.0").is_err());
        for data in [
            r#"[]"#,
            r#"[{"type":"OTHER","events":[{"introduced":"0"}]}]"#,
            r#"[{"type":"SEMVER","events":[{"fixed":"1.0.0"}]}]"#,
            r#"[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"1.0.0"}]}]"#,
            r#"[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"},{"last_affected":"3.0.0"}]}]"#,
            r#"[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"x"}]}]"#,
        ] {
            assert!(affected(&[], &ranges(data), "1.0.0").is_err(), "{data}");
        }
        let invalid = br#"{"type":"SEMVER","events":[{"introduced":"0","fixed":"1.0.0"}]}"#;
        assert!(serde_json::from_slice::<Range>(invalid).is_err());
    }
}
