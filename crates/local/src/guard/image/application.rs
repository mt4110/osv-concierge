//! Application evidence is limited to installed npm package metadata.
//! A lockfile result, a binary without metadata, or an empty report cannot pass.
use super::{Issue, Result};
use crate::guard::trivy_os::{BAD, advisory};
use concierge_core::guard::{
    image::{Application, ApplicationAdvisory},
    paths,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MISSING: &str = "image_application_inventory_missing";
const UNSUPPORTED: &str = "image_application_unsupported";
const INCOMPLETE: &str = "image_application_scan_incomplete";

struct Package<'a> {
    id: &'a str,
    name: &'a str,
    version: &'a str,
    path: &'a str,
    uid: &'a str,
    purl: &'a str,
}

impl<'a> Package<'a> {
    fn from_report(package: &'a Value) -> Option<Self> {
        let name = package["Name"].as_str().filter(|s| npm_name(s))?;
        let version = package["Version"]
            .as_str()
            .filter(|s| concrete_version(s))?;
        let id = package["ID"].as_str()?;
        if id.strip_prefix(name).and_then(|s| s.strip_prefix('@')) != Some(version) {
            return None;
        }
        let path = package["FilePath"].as_str().filter(|s| manifest_path(s))?;
        let uid = package["Identifier"]["UID"]
            .as_str()
            .filter(|s| uid_token(s))?;
        let purl = package["Identifier"]["PURL"]
            .as_str()
            .filter(|s| s.starts_with("pkg:npm/"))?;
        Some(Self {
            id,
            name,
            version,
            path,
            uid,
            purl,
        })
    }
}

pub(super) fn parse(value: &Value, log: &[u8]) -> Result<(Application, Option<&'static str>)> {
    let results = match value.get("Results") {
        None | Some(Value::Null) => return Err(Issue::Missing(MISSING)),
        Some(results) => results.as_array().ok_or(BAD)?,
    };
    if results.is_empty() {
        return Err(Issue::Missing(MISSING));
    }
    let mut unsupported = false;
    let mut npm = None;
    for row in results {
        if row["Class"] != "lang-pkgs" {
            return Err(BAD);
        }
        if row["Type"] != "node-pkg" {
            unsupported = true;
        } else if row["Target"] != "Node.js" || npm.replace(row).is_some() {
            return Err(BAD);
        }
    }
    let row = npm.ok_or(Issue::Missing(UNSUPPORTED))?;
    let packages = row["Packages"]
        .as_array()
        .filter(|rows| !rows.is_empty())
        .ok_or(Issue::Missing(MISSING))?;
    let workdir = value["Metadata"]["ImageConfig"]["config"]["WorkingDir"]
        .as_str()
        .unwrap_or_default();
    let workdir = workdir.trim_matches('/');
    let root_manifest = if workdir.is_empty() {
        "package.json".into()
    } else {
        format!("{workdir}/package.json")
    };
    let mut by_location = BTreeMap::new();
    let mut own_package = BTreeSet::new();
    let mut unverified = false;
    for raw in packages {
        let Some(package) = Package::from_report(raw) else {
            unverified = true;
            continue;
        };
        let key = (package.path, package.id);
        if !package.path.split('/').any(|part| part == "node_modules") {
            if package.path == root_manifest {
                own_package.insert(key);
            } else {
                unverified = true;
            }
            continue;
        }
        if by_location.insert(key, package).is_some() {
            return Err(BAD);
        }
    }
    if by_location.is_empty() {
        return Err(Issue::Missing(if unverified {
            INCOMPLETE
        } else {
            MISSING
        }));
    }
    let by_location: BTreeMap<_, _> = by_location
        .into_iter()
        .enumerate()
        .map(|(i, (k, p))| (k, (i + 1, p)))
        .collect();
    let mut advisories = BTreeSet::new();
    if let Some(findings) = row.get("Vulnerabilities") {
        for finding in findings.as_array().ok_or(BAD)? {
            let path = finding["PkgPath"].as_str().ok_or(BAD)?;
            let key = (path, finding["PkgID"].as_str().ok_or(BAD)?);
            if own_package.contains(&key) {
                continue;
            }
            let (occurrence, package) = by_location.get(&key).ok_or(BAD)?;
            if finding["PkgIdentifier"]["UID"] != package.uid
                || finding["PkgIdentifier"]["PURL"] != package.purl
            {
                return Err(BAD);
            }
            advisories.insert(ApplicationAdvisory {
                advisory: advisory(finding, package.name, package.version, valid_fixed)?,
                occurrence: *occurrence,
            });
        }
    }
    let complete = completion(log, results.len())?;
    let gap = if unverified || !complete {
        Some(INCOMPLETE)
    } else if unsupported {
        Some(UNSUPPORTED)
    } else {
        None
    };
    Ok((
        Application {
            evidence: "npm_installed_manifest",
            packages: by_location.len(),
            advisories: advisories.into_iter().collect(),
        },
        gap,
    ))
}

fn completion(log: &[u8], count: usize) -> Result<bool> {
    let log = std::str::from_utf8(log).map_err(|_| BAD)?;
    let mut announced = None;
    let mut detection = false;
    let mut incomplete = false;
    for line in log.lines() {
        let (_, rest) = line.split_once('\t').ok_or(BAD)?;
        let (level, body) = rest.split_once('\t').ok_or(BAD)?;
        if level == "INFO" {
            if let Some(n) = body.strip_prefix("Number of language-specific files\tnum=")
                && announced
                    .replace(n.parse::<usize>().map_err(|_| BAD)?)
                    .is_some()
            {
                return Err(BAD);
            }
            if body == "[node-pkg] Detecting vulnerabilities..." {
                detection = true;
            }
        } else if !(level == "WARN" && body.starts_with("Using severities from other vendors")) {
            incomplete = true;
        }
    }
    Ok(announced == Some(count) && detection && !incomplete)
}
fn manifest_path(s: &str) -> bool {
    s.len() <= 1024
        && (s == "package.json" || s.ends_with("/package.json"))
        && !paths::private(s.as_bytes())
        && s.split('/').all(|p| {
            !matches!(p, "" | "." | "..") && !p.contains('\\') && !p.chars().any(char::is_control)
        })
}
fn uid_token(s: &str) -> bool {
    // Trivy 0.77 emits hexadecimal without padding leading zeroes.
    (1..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn npm_name(s: &str) -> bool {
    fn component(s: &str) -> bool {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            && !matches!(s, "." | "..")
    }
    (1..=214).contains(&s.len())
        && if let Some(s) = s.strip_prefix('@') {
            s.split_once('/')
                .is_some_and(|(scope, name)| component(scope) && component(name))
        } else {
            component(s)
        }
}
fn concrete_version(s: &str) -> bool {
    s.len() <= 128 && semver::Version::parse(s).is_ok()
}
fn valid_fixed(s: &str) -> bool {
    s.len() <= 512 && s.split(',').all(|version| concrete_version(version.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const LOG: &[u8] = b"now\tINFO\tNumber of language-specific files\tnum=1\nnow\tINFO\t[node-pkg] Detecting vulnerabilities...\n";

    fn npm_row(paths: &[&str]) -> Value {
        let id = json!({"UID":"0123456789abcdef","PURL":"pkg:npm/example@1.0.0"});
        json!({"Results":[{
            "Class":"lang-pkgs","Type":"node-pkg","Target":"Node.js",
            "Packages":paths.iter().map(|path|json!({"ID":"example@1.0.0","Name":"example","Version":"1.0.0",
                "FilePath":path,"Identifier":id})).collect::<Vec<_>>(),
            "Vulnerabilities":paths.iter().map(|path|json!({"VulnerabilityID":"CVE-2026-1234","PkgID":"example@1.0.0",
                "PkgName":"example","InstalledVersion":"1.0.0","PkgPath":path,"PkgIdentifier":id,
                "FixedVersion":"1.0.1, 2.0.1","Severity":"HIGH"})).collect::<Vec<_>>()
        }]})
    }

    #[test]
    fn installed_packages_keep_distinct_occurrences_and_require_corroboration() {
        let mut image = npm_row(&[
            "app/node_modules/example/package.json",
            "app/child/node_modules/example/package.json",
        ]);
        image["Results"][0]["Packages"][0]["Identifier"]["UID"] = json!("123456789abcdef");
        image["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"]["UID"] =
            json!("123456789abcdef");
        let (app, gap) = parse(&image, LOG).unwrap();
        assert_eq!(gap, None);
        assert_eq!(app.packages, 2);
        assert_eq!(app.advisories.len(), 2);
        assert_ne!(app.advisories[0].occurrence, app.advisories[1].occurrence);
        let (partial, gap) = parse(&image, b"").unwrap();
        assert_eq!(gap, Some(INCOMPLETE));
        assert_eq!(partial.advisories.len(), 2);
        image["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"]["UID"] =
            json!("1111111111111111");
        assert!(matches!(parse(&image, LOG), Err(BAD)));
    }

    #[test]
    fn lock_only_and_empty_reports_have_distinct_unknowns() {
        assert!(matches!(
            parse(&json!({}), LOG),
            Err(Issue::Missing(MISSING))
        ));
        let mut root = npm_row(&["app/package.json"]);
        root["Metadata"]["ImageConfig"]["config"]["WorkingDir"] = json!("/app");
        assert!(matches!(parse(&root, LOG), Err(Issue::Missing(MISSING))));
        let lock = json!({"Results":[{"Class":"lang-pkgs","Type":"npm","Target":"package-lock.json","Packages":[]}]});
        assert!(matches!(
            parse(&lock, LOG),
            Err(Issue::Missing(UNSUPPORTED))
        ));
        let mut mixed = npm_row(&["app/node_modules/example/package.json"]);
        mixed["Results"]
            .as_array_mut()
            .unwrap()
            .push(lock["Results"][0].clone());
        let (observed,gap)=parse(&mixed,b"now\tINFO\tNumber of language-specific files\tnum=2\nnow\tINFO\t[node-pkg] Detecting vulnerabilities...\n").unwrap();
        assert_eq!(gap, Some(UNSUPPORTED));
        assert_eq!(observed.advisories.len(), 1);
        assert!(matches!(
            parse(
                &npm_row(&["private_docs/node_modules/example/package.json"]),
                LOG
            ),
            Err(Issue::Missing(INCOMPLETE))
        ));
    }
}
