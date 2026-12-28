//! Read the inventory and advisory subset of OSV-Scanner v2 JSON.
mod native;
mod ranges;
use alloc::collections::BTreeSet;
use alloc::{string::String, vec::Vec};
pub use native::Matcher;
use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize, Serialize)]
pub struct Report {
    results: Vec<Source>,
}
#[derive(Clone, Deserialize, Serialize)]
struct Source {
    packages: Vec<Entry>,
}
#[derive(Clone, Deserialize, Serialize)]
struct Entry {
    package: Package,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    vulnerabilities: Vec<Advisory>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    groups: Vec<Group>,
}
#[derive(Clone, Deserialize, Serialize)]
struct Group {
    ids: Vec<String>,
}
#[derive(Clone, Deserialize, Serialize)]
struct Advisory {
    id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
}
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Package {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub package: Package,
    pub id: String,
}
#[derive(Default)]
pub struct Inventory {
    pub(crate) packages: BTreeSet<Package>,
    pub(crate) findings: BTreeSet<Finding>,
}

impl Report {
    /// Project a shared database pass onto one exact inventory. The caller
    /// still verifies coverage before using it as a scan.
    pub(crate) fn subset(&self, packages: &BTreeSet<Package>) -> Self {
        let mut report = self.clone();
        for source in &mut report.results {
            source
                .packages
                .retain(|entry| packages.contains(&entry.package));
        }
        report.results.retain(|s| !s.packages.is_empty());
        report
    }

    pub fn inventory(&self) -> Result<Inventory, String> {
        let mut data = Inventory::default();
        if self.results.is_empty() || self.results.iter().any(|s| s.packages.is_empty()) {
            return Err("inventory missing; scan with --all-packages".into());
        }
        for e in self.results.iter().flat_map(|s| &s.packages) {
            let p = &e.package;
            if [&p.ecosystem, &p.name, &p.version]
                .iter()
                .any(|s| s.trim().is_empty())
            {
                return Err("missing package identity".into());
            }
            data.packages.insert(p.clone());
            for g in &e.groups {
                if g.ids.is_empty()
                    || g.ids
                        .iter()
                        .any(|id| !e.vulnerabilities.iter().any(|v| &v.id == id))
                {
                    return Err("group without corresponding vulnerability".into());
                }
            }
            for v in &e.vulnerabilities {
                if v.id.trim().is_empty() {
                    return Err("missing advisory id".into());
                }
                data.findings.insert(Finding {
                    package: p.clone(),
                    id: v.id.clone(),
                });
            }
        }
        Ok(data)
    }

    pub(crate) fn affected(
        &self,
        ecosystem: &str,
        name: &str,
        ids: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        self.results
            .iter()
            .flat_map(|s| &s.packages)
            .filter(|e| e.package.ecosystem == ecosystem && e.package.name == name)
            .flat_map(|e| &e.vulnerabilities)
            .filter(|v| ids.contains(&v.id) || v.aliases.iter().any(|a| ids.contains(a)))
            .flat_map(|v| core::iter::once(&v.id).chain(&v.aliases))
            .cloned()
            .collect()
    }
}

#[derive(Serialize)]
pub struct Delta<'a> {
    pub appeared: Vec<&'a Finding>,
    pub(crate) disappeared: Vec<&'a Finding>,
    pub(crate) added_packages: Vec<&'a Package>,
    pub(crate) removed_packages: Vec<&'a Package>,
}

impl Inventory {
    pub fn compare<'a>(&'a self, after: &'a Self) -> Delta<'a> {
        Delta {
            appeared: after.findings.difference(&self.findings).collect(),
            disappeared: self.findings.difference(&after.findings).collect(),
            added_packages: after.packages.difference(&self.packages).collect(),
            removed_packages: self.packages.difference(&after.packages).collect(),
        }
    }
}
