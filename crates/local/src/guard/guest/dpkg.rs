//! Independently enumerate the signed dpkg inventory and its source versions.
use super::{Issue, Result};
use crate::guard::trivy_os::pkg_version;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const BAD: Issue = Issue::Error("guest_inventory_invalid");
const MAX_PACKAGES: usize = 24_000;

struct Package<'a> {
    version: &'a str,
    source: &'a str,
    source_version: &'a str,
}

pub(super) struct Ledger<'a> {
    packages: BTreeMap<(&'a str, &'a str), Package<'a>>,
    unsettled: bool,
}

impl<'a> Ledger<'a> {
    pub fn read(data: &'a [u8]) -> Result<Self> {
        let status = std::str::from_utf8(data).map_err(|_| BAD)?;
        let mut packages = BTreeMap::new();
        let mut unsettled = false;
        if status.contains(['\r', '\0']) {
            return Err(BAD);
        }
        for stanza in status.split("\n\n").filter(|s| !s.trim().is_empty()) {
            let [name, arch, version, state, source] = fields(stanza)?;
            let mut state = state.ok_or(BAD)?.split_whitespace();
            let [Some(_), Some(error), Some(installation), None] =
                [state.next(), state.next(), state.next(), state.next()]
            else {
                return Err(BAD);
            };
            if installation != "installed" {
                unsettled |= !matches!(installation, "not-installed" | "config-files");
                continue;
            }
            unsettled |= error != "ok";
            let name = name.filter(|s| package_name(s)).ok_or(BAD)?;
            let arch = arch.filter(|s| arch_name(s)).ok_or(BAD)?;
            let version = version.and_then(pkg_version).ok_or(BAD)?;
            let (source, source_version) = match source {
                Some(raw) => source_id(raw, version).ok_or(BAD)?,
                None => (name, version),
            };
            if packages.len() >= MAX_PACKAGES {
                return Err(BAD);
            }
            if packages
                .insert(
                    (name, arch),
                    Package {
                        version,
                        source,
                        source_version,
                    },
                )
                .is_some()
            {
                return Err(BAD);
            }
        }
        if packages.is_empty() {
            return Err(Issue::Missing("guest_inventory_missing"));
        }
        Ok(Self {
            packages,
            unsettled,
        })
    }

    /// Reconcile the actual analyzed name, architecture and Debian binary/source
    /// version against the signed package stanzas, with no semver conversion.
    pub fn agrees(&self, report: &[Value]) -> bool {
        if self.packages.len() != report.len() {
            return false;
        }
        let mut observed = BTreeSet::new();
        for row in report {
            let [Some(name), Some(arch)] = ["Name", "Arch"].map(|field| row[field].as_str()) else {
                return false;
            };
            let Some(package) = self.packages.get(&(name, arch)) else {
                return false;
            };
            let Some(version) = reported_version(row, ["Epoch", "Version", "Release"]) else {
                return false;
            };
            let Some(source_version) =
                reported_version(row, ["SrcEpoch", "SrcVersion", "SrcRelease"])
            else {
                return false;
            };
            if row["AnalyzedBy"] != "dpkg"
                || row["ID"] != format!("{name}@{version}")
                || row["SrcName"] != package.source
                || package
                    .version
                    .strip_prefix("0:")
                    .unwrap_or(package.version)
                    != version
                || package
                    .source_version
                    .strip_prefix("0:")
                    .unwrap_or(package.source_version)
                    != source_version
                || !observed.insert((name, arch))
            {
                return false;
            }
        }
        true
    }

    pub fn unsettled(&self) -> bool {
        self.unsettled
    }
}

fn reported_version(row: &Value, fields: [&str; 3]) -> Option<String> {
    let [epoch, upstream, revision] = fields;
    let mut version = String::new();
    if !row[epoch].is_null() {
        let epoch = row[epoch].as_u64()?;
        if epoch != 0 {
            version.push_str(&format!("{epoch}:"));
        }
    }
    version.push_str(pkg_version(row[upstream].as_str()?)?);
    if !row[revision].is_null() && row[revision] != "" {
        version.push('-');
        version.push_str(pkg_version(row[revision].as_str()?)?);
    }
    pkg_version(&version)?;
    Some(version)
}

fn fields(stanza: &str) -> Result<[Option<&str>; 5]> {
    let mut fields: [Option<&str>; 5] = [None; 5];
    for line in stanza.lines() {
        if line.starts_with([' ', '\t']) {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(BAD)?;
        if let Some(i) = ["Package", "Architecture", "Version", "Status", "Source"]
            .iter()
            .position(|key| *key == name)
            && fields[i].replace(value.trim()).is_some()
        {
            return Err(BAD);
        }
    }
    Ok(fields)
}

fn source_id<'a>(source: &'a str, binary: &'a str) -> Option<(&'a str, &'a str)> {
    let (name, version) = if let Some((name, version)) = source.split_once(" (") {
        (name, version.strip_suffix(')')?)
    } else {
        (source, binary)
    };
    package_name(name).then_some((name, pkg_version(version)?))
}

fn package_name(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
}

fn arch_name(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn checks_the_source_version_and_architecture_without_flattening() {
        let status = b"Package: item\nStatus: hold ok installed\nArchitecture: arm64\nVersion: 1:1.2-3+deb13u1+b1\nSource: source-item (1:1.2-3+deb13u1)\nDescription: example\n extended\n";
        let ledger = Ledger::read(status).unwrap();
        assert!(!ledger.unsettled());
        let mut record = json!({"AnalyzedBy":"dpkg","Name":"item","Arch":"arm64",
            "ID":"item@1:1.2-3+deb13u1+b1","Epoch":1,"Version":"1.2","Release":"3+deb13u1+b1",
            "SrcName":"source-item","SrcEpoch":1,"SrcVersion":"1.2","SrcRelease":"3+deb13u1"});
        assert!(ledger.agrees(&[record.clone()]));
        record["SrcRelease"] = json!("3");
        assert!(!ledger.agrees(&[record]));
    }
}
