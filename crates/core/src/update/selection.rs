//! Rank candidate lockfiles without filesystem or process access.
use crate::{digest::valid_checksum, npm_lock::Packages, osv::Package, release::Kind, strict_json};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::ToString;
use alloc::{format, string::String};
use semver::Version;
use serde_json::Value;

fn npm_inventory(entries: &BTreeMap<&str, (&str, &str)>) -> BTreeSet<Package> {
    entries
        .values()
        .map(|&(name, version)| Package {
            ecosystem: "npm".into(),
            name: name.into(),
            version: version.into(),
        })
        .collect()
}

fn cargo_document(bytes: &[u8]) -> Result<Value, String> {
    let value: Value =
        toml::from_str(core::str::from_utf8(bytes).map_err(|_| "invalid Cargo.lock")?)
            .map_err(|_| "invalid Cargo.lock TOML")?;
    if !matches!(value["version"].as_u64(), Some(3 | 4)) {
        return Err("expected Cargo.lock v3/v4".into());
    }
    Ok(value)
}

fn cargo_inventory(value: &Value) -> Result<BTreeSet<Package>, String> {
    let mut inventory = BTreeSet::new();
    for pkg in value["package"]
        .as_array()
        .ok_or("missing Cargo packages")?
    {
        let name = pkg["name"].as_str().ok_or("missing crate name")?;
        let version = pkg["version"].as_str().ok_or("missing crate version")?;
        if !inventory.insert(Package {
            ecosystem: "crates.io".into(),
            name: name.into(),
            version: version.into(),
        }) {
            return Err("duplicate crate".into());
        }
        if pkg.get("source").is_some()
            && (pkg["source"] != "registry+https://github.com/rust-lang/crates.io-index"
                || !pkg["checksum"].as_str().is_some_and(valid_checksum))
        {
            return Err("expected checksummed crates.io dependencies".into());
        }
    }
    Ok(inventory)
}

pub(super) fn cargo_sources(
    bytes: &[u8],
) -> Result<(BTreeSet<Package>, BTreeSet<Package>), String> {
    let lock = cargo_document(bytes)?;
    let mut public = BTreeSet::new();
    let mut local = BTreeSet::new();
    for pkg in lock["package"].as_array().ok_or("missing Cargo packages")? {
        let name = pkg["name"]
            .as_str()
            .filter(|n| !n.is_empty())
            .ok_or("invalid crate name")?;
        let version = pkg["version"].as_str().ok_or("missing crate version")?;
        Version::parse(version).map_err(|_| "invalid Cargo version")?;
        let set = match pkg.get("source") {
            None => &mut local,
            Some(Value::String(source))
                if source == "registry+https://github.com/rust-lang/crates.io-index" =>
            {
                if !pkg["checksum"].as_str().is_some_and(valid_checksum) {
                    return Err("invalid crates.io checksum".into());
                }
                &mut public
            }
            Some(Value::String(source))
                if ["git+", "registry+", "sparse+"]
                    .iter()
                    .any(|p| source.starts_with(p)) =>
            {
                return Err("unsupported Cargo source".into());
            }
            _ => return Err("invalid Cargo source".into()),
        };
        if !set.insert(Package {
            ecosystem: "crates.io".into(),
            name: name.into(),
            version: version.into(),
        }) {
            return Err("duplicate crate".into());
        }
    }
    if !public.is_disjoint(&local) {
        return Err("ambiguous Cargo source".into());
    }
    Ok((public, local))
}

/// Only registry entries with exact checksums may enter a test archive.
pub fn cargo_archives(bytes: &[u8]) -> Result<BTreeMap<(String, String), String>, String> {
    let lock = cargo_document(bytes)?;
    cargo_inventory(&lock)?;
    let mut archives = BTreeMap::new();
    for pkg in lock["package"].as_array().ok_or("missing packages")? {
        if pkg.get("source").is_some() {
            let name = pkg["name"].as_str().ok_or("missing name")?;
            let version = pkg["version"].as_str().ok_or("missing version")?;
            Version::parse(version).map_err(|_| "invalid Cargo version")?;
            let checksum = pkg["checksum"].as_str().ok_or("missing checksum")?;
            archives.insert((name.into(), version.into()), checksum.into());
        }
    }
    Ok(archives)
}

pub(super) fn inventory(
    bytes: &[u8],
    kind: Kind,
) -> Result<(BTreeSet<Package>, Option<usize>), String> {
    match kind {
        Kind::Next => {
            let packages = Packages::from_blob(Some(bytes))?;
            Ok((
                npm_inventory(&packages.update_inventory()?),
                Some(packages.script_count()),
            ))
        }
        Kind::Rust => Ok((cargo_inventory(&cargo_document(bytes)?)?, None)),
    }
}

pub(super) struct Lock {
    parsed: Option<Packages>,
    pub(super) kind: Option<Kind>,
    unchanged: Option<Value>,
    pub(super) version: Version,
    pub(super) versions: BTreeMap<String, String>,
    pub(super) inventory: BTreeSet<Package>,
}

pub(super) fn stable(version: &str) -> Result<Version, String> {
    let version = Version::parse(version).map_err(|_| "target version is not SemVer")?;
    if !version.pre.is_empty() || !version.build.is_empty() {
        return Err("target version is not a plain stable SemVer".into());
    }
    Ok(version)
}
impl Lock {
    pub(super) fn parse(bytes: &[u8], target: &str, kind: Option<Kind>) -> Result<Self, String> {
        Self::multi(bytes, &[target.into()], kind)
    }
    pub(super) fn graph(bytes: &[u8], targets: &[String], kind: Kind) -> Result<Self, String> {
        Self::read(bytes, targets, Some(kind), true)
    }
    pub(super) fn multi(
        bytes: &[u8],
        targets: &[String],
        kind: Option<Kind>,
    ) -> Result<Self, String> {
        Self::read(bytes, targets, kind, false)
    }
    fn read(
        bytes: &[u8],
        targets: &[String],
        kind: Option<Kind>,
        graph: bool,
    ) -> Result<Self, String> {
        let target = targets.first().ok_or("no target packages")?;
        if kind == Some(Kind::Rust) {
            return Self::cargo(bytes, targets);
        }
        let parsed = Packages::from_blob(Some(bytes))?;
        let entries = parsed.update_inventory()?;
        let mut versions = BTreeMap::new();
        for name in targets {
            let key = if graph {
                entries
                    .iter()
                    .find(|(_, (n, _))| *n == name)
                    .map(|(p, _)| p.to_string())
                    .ok_or("missing graph target")?
            } else {
                format!("node_modules/{name}")
            };
            let (_, version) = entries
                .get(key.as_str())
                .ok_or("target dependency is absent at the top level")?;
            let version = stable(version)?;
            if kind.is_some() && entries.values().filter(|(n, _)| *n == name).count() != 1 {
                return Err("ambiguous target package".into());
            }
            versions.insert(name.clone(), version.to_string());
        }
        let version = stable(&versions[target])?;
        let inventory = npm_inventory(&entries);
        Ok(Self {
            unchanged: if kind.is_some() && !graph {
                let mut value: Value = strict_json::decode(bytes)?;
                for name in targets {
                    let key = format!("node_modules/{name}");
                    let entry = value["packages"][&key]
                        .as_object_mut()
                        .ok_or("missing target")?;
                    for field in ["version", "resolved", "integrity"] {
                        entry.remove(field);
                    }
                }
                Some(value)
            } else {
                None
            },
            parsed: Some(parsed),
            versions,
            kind,
            version,
            inventory,
        })
    }

    fn cargo(bytes: &[u8], targets: &[String]) -> Result<Self, String> {
        let mut value = cargo_document(bytes)?;
        let inventory = cargo_inventory(&value)?;
        let mut versions = BTreeMap::new();
        for pkg in value["package"]
            .as_array_mut()
            .ok_or("missing Cargo packages")?
        {
            let name = pkg["name"].as_str().ok_or("missing crate name")?;
            let version = pkg["version"].as_str().ok_or("missing crate version")?;
            if targets.iter().any(|n| n == name) {
                if pkg.get("source").is_none() {
                    return Err("local target is not a registry dependency".into());
                }
                let version = stable(version)?;
                if versions
                    .insert(name.to_string(), version.to_string())
                    .is_some()
                {
                    return Err("ambiguous crate".into());
                }
                let entry = pkg.as_object_mut().ok_or("invalid crate entry")?;
                entry.remove("version");
                entry.remove("checksum");
            }
        }
        Ok(Self {
            parsed: None,
            kind: Some(Kind::Rust),
            version: stable(versions.get(&targets[0]).ok_or("missing target crate")?)?,
            versions: if versions.len() == targets.len() {
                versions
            } else {
                return Err("missing target crate".into());
            },
            inventory,
            unchanged: Some(value),
        })
    }
    pub(super) fn upgrades(&self, other: &Self) -> bool {
        self.compatible(other)
            && self.versions.len() == other.versions.len()
            && self.versions.iter().all(|(name, old)| {
                other
                    .versions
                    .get(name)
                    .is_some_and(|next| stable(next).ok() > stable(old).ok())
            })
    }
    pub(super) fn compatible(&self, other: &Self) -> bool {
        self.unchanged == other.unchanged && self.kind == other.kind
    }
    pub(super) fn ecosystem(&self) -> &'static str {
        if self.kind == Some(Kind::Rust) {
            "crates.io"
        } else {
            "npm"
        }
    }
    pub(super) fn rank(&self, baseline: &Self) -> (u8, usize, &Version) {
        let level = if self.version.major != baseline.version.major {
            2
        } else if self.version.minor != baseline.version.minor {
            1
        } else {
            0
        };
        (
            level,
            baseline
                .parsed
                .as_ref()
                .zip(self.parsed.as_ref())
                .map_or(1, |(a, b)| a.changes(b).len()),
            &self.version,
        )
    }
}
