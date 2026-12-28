//! Public dependency identities and review inputs validated against the same lock.
use crate::{
    osv::Finding,
    release::Kind,
    update::daily::{Target, ranked},
};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct ReviewHint {
    pub file: usize,
    pub kind: Kind,
    pub package: String,
}

#[derive(Clone, Serialize)]
pub struct Advisory {
    pub file: usize,
    pub id: String,
    pub package: String,
    pub version: String,
}

fn public_id(id: &str) -> bool {
    const GHSA: &[u8] = b"23456789cfghjmpqrvwx";
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if let Some(id) = id.strip_prefix("GHSA-") {
        let parts: Vec<_> = id.split('-').take(4).collect();
        return parts.len() == 3
            && parts
                .iter()
                .all(|part| part.len() == 4 && part.bytes().all(|b| GHSA.contains(&b)));
    }
    let Some((prefix, remainder)) = id.split_once('-') else {
        return false;
    };
    let Some((year, number)) = remainder.split_once('-') else {
        return false;
    };
    matches!(prefix, "CVE" | "RUSTSEC" | "MAL")
        && year.len() == 4
        && (1..=10).contains(&number.len())
        && digits(year)
        && digits(number)
}

fn package_name(kind: Kind, name: &str) -> bool {
    let segment = |part: &str| {
        !part.is_empty()
            && part.len() <= 128
            && part.as_bytes()[0].is_ascii_alphanumeric()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    match kind {
        Kind::Rust => {
            name.len() <= 64
                && segment(name)
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        }
        Kind::Next => {
            name.len() <= 214
                && if let Some(scoped) = name.strip_prefix('@') {
                    scoped
                        .split_once('/')
                        .is_some_and(|(scope, leaf)| segment(scope) && segment(leaf))
                } else {
                    segment(name)
                }
        }
    }
}

/// Takes findings from LockInventory verification. Unknown display forms still
/// contribute to the generic dependency finding but are never printed verbatim.
pub fn advisory(file: usize, kind: Kind, finding: &Finding) -> Option<Advisory> {
    let package = &finding.package;
    let ecosystem = match kind {
        Kind::Next => "npm",
        Kind::Rust => "crates.io",
    };
    if package.ecosystem != ecosystem
        || !public_id(&finding.id)
        || !package_name(kind, &package.name)
        || package.version.len() > 64
        || !semver::Version::parse(&package.version)
            .is_ok_and(|version| version.pre.is_empty() && version.build.is_empty())
    {
        return None;
    }
    Some(Advisory {
        file,
        id: finding.id.clone(),
        package: package.name.clone(),
        version: package.version.clone(),
    })
}

pub fn targets(kind: Kind, lock: &[u8], findings: &BTreeSet<Finding>) -> Vec<Target> {
    ranked(findings, None)
        .into_iter()
        .take(8)
        .filter(|target| package_name(kind, &target.name) && target.validate(kind, lock).is_ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::Package;

    #[test]
    fn keeps_canonical_advisories_and_rejects_unvalidated_display_forms() {
        let mut finding = Finding {
            id: "GHSA-35jh-r3h4-6jhm".into(),
            package: Package {
                ecosystem: "npm".into(),
                name: "@scope/package".into(),
                version: "2.1.0".into(),
            },
        };
        assert!(advisory(2, Kind::Next, &finding).is_some());
        assert!(advisory(2, Kind::Rust, &finding).is_none());
        for id in [
            "../secret",
            "token:example",
            "CVE-2025-1\n",
            "GHSA-abcd-efgh-ijkm",
        ] {
            finding.id = id.into();
            assert!(advisory(2, Kind::Next, &finding).is_none());
        }
        finding.id = "CVE-2025-1234".into();
        finding.package.version = "1.0.0-secret".into();
        assert!(advisory(2, Kind::Next, &finding).is_none());
        finding.package.version = "1.0.0".into();
        finding.package.name = "https://example.com/token".into();
        assert!(advisory(2, Kind::Next, &finding).is_none());
    }

    #[test]
    fn ambiguous_package_versions_are_visible_but_not_review_targets() {
        let finding = Finding {
            id: "RUSTSEC-2020-0071".into(),
            package: Package {
                ecosystem: "crates.io".into(),
                name: "time".into(),
                version: "0.1.44".into(),
            },
        };
        assert!(advisory(2, Kind::Rust, &finding).is_some());
        let lock = b"version = 4\n[[package]]\nname = \"time\"\nversion = \"0.1.44\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n";
        let duplicate = b"[[package]]\nname = \"time\"\nversion = \"0.1.43\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n";
        let findings = BTreeSet::from([finding]);
        assert_eq!(targets(Kind::Rust, lock, &findings).len(), 1);
        assert!(
            targets(
                Kind::Rust,
                &[lock.as_slice(), duplicate].concat(),
                &findings
            )
            .is_empty()
        );
    }
}
