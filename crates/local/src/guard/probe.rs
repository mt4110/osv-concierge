//! Exercise the same adapters and sandbox as guard, before switching generations.
//! The caller supplies only a pinned copy in a private staging directory.
use std::{os::unix::fs::PermissionsExt, path::Path};

use concierge_core::guard::{Check, Key};
use sha2::{Digest, Sha256};

use super::{
    STANDARD, Tool,
    engines::{self, Failure, Hit},
    trust::Issue,
    write_input,
};

const FAILED: Issue = Issue::Error("guard_probe_failed");

enum Expected {
    Finding(&'static str, u32),
    Clean,
    Missing,
}

impl Expected {
    fn check(self, result: Result<Vec<Hit>, Failure>) -> Result<(), Issue> {
        match (self, result.as_deref()) {
            (_, Err(Failure::Unavailable)) => Err(Issue::Missing("isolation_unavailable")),
            (Self::Missing, Err(Failure::Error)) => Ok(()),
            (Self::Clean, Ok([])) => Ok(()),
            (Self::Finding(rule, line), Ok([hit])) if hit.rule == rule && hit.line == line => {
                Ok(())
            }
            _ => Err(FAILED),
        }
    }
}

pub(super) fn test_key() -> String {
    // The body decodes to "This is a harmless test fixture only".
    let kind = "PRIVATE KEY";
    let body = "VGhpcyBpcyBhIGhhcm1sZXNzIHRlc3QgZml4dHVyZSBvbmx5";
    format!("-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n")
}

pub(super) fn verify(
    tool: Tool,
    exe: &Path,
    check: impl Fn() -> Result<(), Issue>,
) -> Result<(), Issue> {
    let (positive, clean, finding) = match tool {
        Tool::Secret => (
            test_key(),
            "DESCRIPTION=rotate the PRIVATE KEY before release\n",
            Expected::Finding("private-key", 1),
        ),
        Tool::Docker => (
            "FROM scratch\nUSER root\nHEALTHCHECK NONE\n".to_owned(),
            "FROM scratch\nUSER 1001\nHEALTHCHECK NONE\n",
            Expected::Finding("DS-0002", 2),
        ),
    };
    check()?;
    run(tool, exe, positive.as_bytes(), finding)?;
    check()?;
    run(tool, exe, clean.as_bytes(), Expected::Clean)?;
    // Keep the positive input's expected digest but omit the subject. This
    // exercises the adapter's refusal to launch when the input is missing.
    run(tool, exe, positive.as_bytes(), Expected::Missing)
}

fn run(tool: Tool, exe: &Path, source: &[u8], expected: Expected) -> Result<(), Issue> {
    let parent = exe.parent().ok_or(FAILED)?;
    let private_dir = || {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .map_err(|_| FAILED)
    };
    let input = private_dir()?;
    let scratch = private_dir()?;
    let (name, check, policy) = match tool {
        Tool::Secret => {
            write_input(input.path(), "gitleaks.toml", STANDARD).map_err(|_| FAILED)?;
            (
                "subject.txt",
                Check::Secret,
                concierge_core::guard::GITLEAKS_POLICY,
            )
        }
        Tool::Docker => ("Dockerfile", Check::Dockerfile, "trivy-0.77.0-embedded"),
    };
    if !matches!(expected, Expected::Missing) {
        write_input(input.path(), name, source).map_err(|_| FAILED)?;
    }
    let key = Key {
        file: 1,
        check,
        input: Sha256::digest(source).into(),
        policy,
    };
    let result = engines::scan(tool, exe, input.path(), scratch.path(), &key);
    input.close().and(scratch.close()).map_err(|_| FAILED)?;
    expected.check(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positive_requires_one_expected_rule_at_the_exact_line() {
        let verify = |hits| Expected::Finding("DS-0002", 2).check(Ok(hits));
        let hit = |rule: &str, line| Hit {
            rule: rule.into(),
            line,
        };
        assert_eq!(verify(vec![hit("DS-0002", 2)]), Ok(()));
        assert_eq!(verify(vec![]), Err(FAILED));
        assert_eq!(verify(vec![hit("DS-0002", 1)]), Err(FAILED));
        assert_eq!(verify(vec![hit("DS-0001", 2)]), Err(FAILED));
        assert_eq!(
            verify(vec![hit("DS-0002", 2), hit("DS-0001", 1)]),
            Err(FAILED)
        );
    }

    #[test]
    fn missing_input_and_incomplete_scans_are_never_clean() {
        assert_eq!(Expected::Clean.check(Ok(vec![])), Ok(()));
        let unexpected = Hit {
            rule: "private-key".into(),
            line: 1,
        };
        assert_eq!(Expected::Clean.check(Ok(vec![unexpected])), Err(FAILED));
        assert_eq!(Expected::Missing.check(Err(Failure::Error)), Ok(()));
        assert_eq!(Expected::Missing.check(Ok(vec![])), Err(FAILED));
        assert_eq!(Expected::Clean.check(Err(Failure::Error)), Err(FAILED));
        for case in [
            Expected::Missing,
            Expected::Clean,
            Expected::Finding("private-key", 1),
        ] {
            assert_eq!(case.check(Err(Failure::Incomplete)), Err(FAILED));
        }
        assert_eq!(
            Expected::Clean.check(Err(Failure::Unavailable)),
            Err(Issue::Missing("isolation_unavailable"))
        );
    }
}
