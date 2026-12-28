//! Compare staged inputs once for both JSON output and commit policy.
pub(crate) mod policy;

pub use crate::npm_lock::Change;
use crate::npm_lock::{PackageChange, Packages};
use alloc::{borrow::ToOwned, format, string::String, vec::Vec};
use serde::Serialize;

#[derive(Serialize)]
pub struct Report {
    schema: u32,
    lockfiles: Vec<LockfileChange>,
    configuration_changes: Vec<ConfigurationChange>,
}

#[derive(Serialize)]
struct LockfileChange {
    #[serde(flatten)]
    path: RepositoryPath,
    change: Change,
    packages: Vec<PackageChange>,
}

#[derive(Serialize)]
struct ConfigurationChange {
    #[serde(flatten)]
    path: RepositoryPath,
    change: Change,
}

#[derive(Serialize)]
pub struct RepositoryPath {
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_hex: Option<String>,
}

impl RepositoryPath {
    pub fn label(&self) -> String {
        if let Some(path) = &self.path {
            format!("{path:?}")
        } else if let Some(hex) = &self.path_hex {
            format!("[Git path hex: {hex}]")
        } else {
            "[unknown Git path]".into()
        }
    }

    fn from_bytes(path: &[u8]) -> Self {
        match core::str::from_utf8(path) {
            Ok(path) => Self {
                path: Some(path.to_owned()),
                path_hex: None,
            },
            Err(_) => Self {
                path: None,
                path_hex: Some(path.iter().map(|b| format!("{b:02x}")).collect()),
            },
        }
    }
}

impl Default for Report {
    fn default() -> Self {
        Self {
            schema: 1,
            lockfiles: Vec::new(),
            configuration_changes: Vec::new(),
        }
    }
}

impl Report {
    pub fn lockfile_count(&self) -> usize {
        self.lockfiles.len()
    }

    pub fn configuration_count(&self) -> usize {
        self.configuration_changes.len()
    }

    pub fn add_lockfile(
        &mut self,
        path: &[u8],
        change: Change,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
    ) -> Result<(), String> {
        let display = || format!("{:?}", String::from_utf8_lossy(path));
        let before =
            Packages::from_blob(before).map_err(|e| format!("{} in HEAD: {e}", display()))?;
        let after =
            Packages::from_blob(after).map_err(|e| format!("{} in index: {e}", display()))?;
        self.lockfiles.push(LockfileChange {
            path: RepositoryPath::from_bytes(path),
            change,
            packages: before.changes(&after),
        });
        Ok(())
    }

    pub fn add_configuration(&mut self, path: &[u8], change: Change) {
        self.configuration_changes.push(ConfigurationChange {
            path: RepositoryPath::from_bytes(path),
            change,
        });
    }

    /// Stream findings in diff order, even when the CLI limits displayed details.
    pub fn notices(&self) -> impl Iterator<Item = Notice<'_>> {
        let locks = self.lockfiles.iter().flat_map(|lock| {
            let path = &lock.path;
            let removed = (lock.change == Change::Removed).then_some(Notice::Removed(path));
            let packages = lock.packages.iter().filter_map(move |package| {
                let (block, reasons) = policy::classify(package);
                (!reasons.is_empty()).then_some(Notice::Package {
                    path,
                    package: &package.path,
                    block,
                    reasons,
                })
            });
            removed.into_iter().chain(packages)
        });
        locks.chain(
            self.configuration_changes
                .iter()
                .map(|config| Notice::Configuration(&config.path, config.change)),
        )
    }
}

pub enum Notice<'a> {
    Removed(&'a RepositoryPath),
    Configuration(&'a RepositoryPath, Change),
    Package {
        path: &'a RepositoryPath,
        package: &'a str,
        block: bool,
        reasons: Vec<&'static str>,
    },
}
