//! Compare the recorded metadata of the same installation path in npm lockfiles.
use crate::strict_json;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lockfile {
    lockfile_version: u32,
    packages: Option<BTreeMap<String, Package>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    name: Option<String>,
    #[serde(default)]
    link: bool,
    version: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
    #[serde(default)]
    has_install_script: bool,
}

pub(crate) struct Packages(BTreeMap<String, Package>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Removed,
    Modified,
}

#[derive(Serialize)]
pub(crate) struct PackageChange {
    pub(crate) path: String,
    pub(crate) change: Change,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<Change>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resolved: Option<Change>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) integrity: Option<Change>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) has_install_script: Option<ScriptChange>,
    #[serde(skip)]
    pub(crate) same_version: bool,
}

#[derive(Serialize)]
pub(crate) struct ScriptChange {
    before: bool,
    pub(crate) after: bool,
}

impl Packages {
    pub(crate) fn script_count(&self) -> usize {
        self.0
            .iter()
            .filter(|(path, p)| !path.is_empty() && p.has_install_script)
            .count()
    }

    pub(crate) fn update_inventory(&self) -> Result<BTreeMap<&str, (&str, &str)>, String> {
        self.0
            .iter()
            .filter(|(path, _)| !path.is_empty())
            .map(|(path, package)| {
                let (_, name) = path
                    .rsplit_once("node_modules/")
                    .ok_or("workspaces are unsupported")?;
                if package.link || package.name.as_deref().is_some_and(|actual| actual != name) {
                    return Err("workspace links and aliased dependencies are unsupported".into());
                }
                if !package.resolved.as_deref().is_some_and(|url| {
                    url.strip_prefix("https://registry.npmjs.org/")
                        .is_some_and(|path| !path.is_empty())
                }) {
                    return Err("unsupported npm source".into());
                }
                if integrity(Some(package)).is_none() {
                    return Err("missing npm integrity".into());
                }
                let version = package
                    .version
                    .as_deref()
                    .ok_or("lockfile entry has no version")?;
                Ok((path.as_str(), (name, version)))
            })
            .collect()
    }
    pub(crate) fn from_blob(blob: Option<&[u8]>) -> Result<Self, String> {
        let Some(blob) = blob else {
            return Ok(Self(BTreeMap::new()));
        };
        if blob.starts_with(b"version https://git-lfs.github.com/spec/v1\n")
            || blob.starts_with(b"version https://git-lfs.github.com/spec/v1\r\n")
        {
            return Err("Git LFS pointer; the lockfile blob is unavailable".into());
        }
        // Accept a UTF-8 BOM in an otherwise valid JSON file.
        let blob = blob.strip_prefix(b"\xef\xbb\xbf").unwrap_or(blob);
        if blob.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err("invalid JSON; expected a lockfile object".into());
        }
        let lock: Lockfile = strict_json::decode(blob)?;
        if !matches!(lock.lockfile_version, 2 | 3) {
            return Err("unsupported npm lockfile version; expected 2 or 3".into());
        }
        let packages = lock.packages.ok_or("npm lockfile has no packages map")?;
        Ok(Self(packages))
    }

    pub(crate) fn changes(&self, after: &Self) -> Vec<PackageChange> {
        let paths: BTreeSet<_> = self.0.keys().chain(after.0.keys()).collect();
        paths
            .into_iter()
            .filter(|path| !path.is_empty()) // The root entry describes the project.
            .filter_map(|path| PackageChange::compare(path, self.0.get(path), after.0.get(path)))
            .collect()
    }
}

impl PackageChange {
    /// Adapt a registry checksum/source pair to the same policy used for Git blobs.
    pub(crate) fn registry(
        path: &str,
        before: Option<(&str, &str, &str)>,
        after: Option<(&str, &str, &str)>,
    ) -> Option<Self> {
        let package = |(version, source, checksum): (&str, &str, &str)| Package {
            name: None,
            link: false,
            version: Some(version.into()),
            resolved: Some(source.into()),
            integrity: Some(checksum.into()),
            has_install_script: false,
        };
        Self::compare(
            path,
            before.map(package).as_ref(),
            after.map(package).as_ref(),
        )
    }
    fn compare(path: &str, before: Option<&Package>, after: Option<&Package>) -> Option<Self> {
        let old_version = before.and_then(|p| p.version.as_deref());
        let new_version = after.and_then(|p| p.version.as_deref());
        let version = change(old_version, new_version);
        let same_version =
            old_version.is_some_and(|v| !v.trim().is_empty()) && old_version == new_version;
        let resolved = change(
            before.and_then(|p| p.resolved.as_deref()),
            after.and_then(|p| p.resolved.as_deref()),
        );
        let integrity = change(integrity(before), integrity(after));
        let had_script = before.is_some_and(|p| p.has_install_script);
        let has_script = after.is_some_and(|p| p.has_install_script);
        let has_install_script = (had_script != has_script).then_some(ScriptChange {
            before: had_script,
            after: has_script,
        });

        let change = match (before, after) {
            (None, Some(_)) => Change::Added,
            (Some(_), None) => Change::Removed,
            (Some(_), Some(_))
                if version.is_some()
                    || resolved.is_some()
                    || integrity.is_some()
                    || has_install_script.is_some() =>
            {
                Change::Modified
            }
            _ => return None,
        };
        Some(Self {
            path: path.into(),
            change,
            version,
            resolved,
            integrity,
            has_install_script,
            same_version,
        })
    }
}

fn integrity(package: Option<&Package>) -> Option<&str> {
    package
        .and_then(|p| p.integrity.as_deref())
        .filter(|value| !value.trim().is_empty())
}

fn change(before: Option<&str>, after: Option<&str>) -> Option<Change> {
    match (before, after) {
        (None, Some(_)) => Some(Change::Added),
        (Some(_), None) => Some(Change::Removed),
        (Some(before), Some(after)) if before != after => Some(Change::Modified),
        _ => None,
    }
}
