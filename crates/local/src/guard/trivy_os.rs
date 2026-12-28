//! Validate Trivy's OS package inventory and correlated advisory records.
use super::Issue;
use concierge_core::guard::image::{Advisory, Inventory};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, Issue>;
pub(super) const BAD: Issue = Issue::Error("image_report_invalid");
const NO_OS: Issue = Issue::Missing("image_unsupported_os");
const NO_PKGS: Issue = Issue::Missing("image_package_inventory_missing");

pub(super) fn parse_os(
    value: &Value,
    log: &[u8],
    path: &str,
) -> Result<(Inventory, Option<&'static str>)> {
    let meta = &value["Metadata"];
    let os = &meta["OS"];
    if os.is_null() {
        return Err(NO_PKGS);
    }
    let family = match os["Family"].as_str() {
        Some("alpine") => "alpine",
        Some("debian") => "debian",
        _ => return Err(NO_OS),
    };
    let version = os["Name"]
        .as_str()
        .filter(|s| {
            (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        })
        .ok_or(NO_OS)?;
    let Some(results) = value["Results"].as_array() else {
        return Err(NO_PKGS);
    };
    let [result] = results.as_slice() else {
        return Err(if results.is_empty() { NO_PKGS } else { BAD });
    };
    if result["Class"] != "os-pkgs"
        || result["Type"] != family
        || result["Target"] != format!("{path} ({family} {version})")
    {
        return Err(BAD);
    }
    let packages = result["Packages"]
        .as_array()
        .filter(|p| !p.is_empty())
        .ok_or(NO_PKGS)?;
    let mut installed = BTreeMap::new();
    let mut unverified = false;
    for pkg in packages {
        let id = pkg["ID"].as_str().ok_or(BAD)?;
        let name = package(pkg["Name"].as_str().ok_or(BAD)?).ok_or(BAD)?;
        let found_version = id
            .strip_prefix(name)
            .and_then(|s| s.strip_prefix('@'))
            .and_then(pkg_version)
            .ok_or(BAD)?;
        let class = pkg["Repository"]["Class"].as_str();
        // Debian classifies source provenance. Alpine 0.77 does not export a
        // class for the base repositories; reject explicit nonofficial classes.
        if (family == "debian" && class != Some("official"))
            || class.is_some_and(|c| c != "official")
        {
            unverified = true;
        }
        if installed.insert(id, (name, found_version)).is_some() {
            // A finding keyed only by this ID cannot select between rows.
            unverified = true;
        }
    }
    let mut advisories = BTreeSet::new();
    if let Some(findings) = result.get("Vulnerabilities") {
        for finding in findings.as_array().ok_or(BAD)? {
            let (name, version) = installed
                .get(finding["PkgID"].as_str().ok_or(BAD)?)
                .ok_or(BAD)?;
            advisories.insert(advisory(finding, name, version, |s| {
                pkg_version(s).is_some()
            })?);
        }
    }
    let gap = completion(
        log,
        family,
        version,
        packages.len(),
        os["EOSL"] == true || os["Eosl"] == true,
    )?;
    Ok((
        Inventory {
            family,
            version: version.to_owned(),
            packages: packages.len(),
            advisories: advisories.into_iter().collect(),
        },
        gap.or(unverified.then_some("image_unverified_packages")),
    ))
}

pub(super) fn advisory(
    row: &Value,
    name: &str,
    version: &str,
    valid_fixed: impl FnOnce(&str) -> bool,
) -> Result<Advisory> {
    let id = row["VulnerabilityID"]
        .as_str()
        .filter(|id| advisory_id(id))
        .ok_or(BAD)?;
    if row["PkgName"] != name || row["InstalledVersion"] != version {
        return Err(BAD);
    }
    let fixed = match &row["FixedVersion"] {
        Value::Null => None,
        Value::String(s) if s.is_empty() => None,
        Value::String(s) if valid_fixed(s) => Some(s.clone()),
        _ => return Err(BAD),
    };
    let severity = match row["Severity"].as_str() {
        Some("CRITICAL") => "CRITICAL",
        Some("HIGH") => "HIGH",
        Some("MEDIUM") => "MEDIUM",
        Some("LOW") => "LOW",
        Some("UNKNOWN") => "UNKNOWN",
        _ => return Err(BAD),
    };
    Ok(Advisory {
        id: id.to_owned(),
        package: name.to_owned(),
        installed: version.to_owned(),
        fixed,
        severity,
    })
}

fn completion(
    log: &[u8],
    family: &str,
    version: &str,
    count: usize,
    eol: bool,
) -> Result<Option<&'static str>> {
    let log = std::str::from_utf8(log).map_err(|_| BAD)?;
    let mut completed = 0usize;
    let mut has_os = false;
    let mut warnings = false;
    let mut eol = eol;
    let detection = format!("[{family}] Detecting vulnerabilities...");
    let os = format!("Detected OS\tfamily=\"{family}\" version=\"{version}\"");
    for line in log.lines() {
        let (_, rest) = line.split_once('\t').ok_or(BAD)?;
        let (level, message) = rest.split_once('\t').ok_or(BAD)?;
        if level == "INFO" && message == os {
            has_os = true;
        } else if level == "INFO" && message.starts_with(&detection) {
            let number = message
                .rsplit_once(" pkg_num=")
                .and_then(|(_, n)| n.parse::<usize>().ok())
                .ok_or(BAD)?;
            completed = completed.checked_add(number).ok_or(BAD)?;
        } else if level == "WARN" && message.contains("no longer supported") {
            eol = true;
        } else if level != "INFO"
            && !(level == "WARN" && message.starts_with("Using severities from other vendors"))
        {
            warnings = true;
        }
    }
    Ok(if eol {
        Some("image_os_eol")
    } else if !has_os || completed != count || warnings {
        Some("image_scan_incomplete")
    } else {
        None
    })
}
fn package(s: &str) -> Option<&str> {
    ((1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.-_".contains(&b)))
    .then_some(s)
}
pub(super) fn pkg_version(s: &str) -> Option<&str> {
    ((1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":+~.-_".contains(&b)))
    .then_some(s)
}
fn advisory_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && ["CVE-", "DLA-", "DSA-", "TEMP-", "GHSA-", "CGA-"]
            .into_iter()
            .any(|p| id.starts_with(p))
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_requires_inventory_count_and_retains_explicit_eol() {
        let log=b"now\tINFO\tDetected OS\tfamily=\"alpine\" version=\"3.23.0\"\nnow\tINFO\t[alpine] Detecting vulnerabilities...\tos_version=\"3.23\" pkg_num=16\n";
        assert_eq!(completion(log, "alpine", "3.23.0", 16, false), Ok(None));
        assert_eq!(
            completion(log, "alpine", "3.23.0", 17, false),
            Ok(Some("image_scan_incomplete"))
        );
        assert_eq!(
            completion(log, "alpine", "3.23.0", 16, true),
            Ok(Some("image_os_eol"))
        );
        assert_eq!(
            completion(b"", "alpine", "3.23.0", 16, false),
            Ok(Some("image_scan_incomplete"))
        );
    }
}
