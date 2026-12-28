//! Compare the installed npm manifests with the exact lock and scan.
use super::proof::Image;
use crate::{digest::digest, osv::Report, strict_json};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::Deserialize;

pub struct Job<'a> {
    pub lockfile: &'a [u8],
    pub input_sha256: &'a str,
    pub package: &'a str,
    pub version: &'a str,
}

impl Job<'_> {
    /// Every package requested by the lock must exist at the same path in the layer.
    pub fn check_installed(&self, files: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
        #[derive(Deserialize)]
        struct Package {
            name: String,
            version: String,
        }
        let lock = crate::npm_lock::Packages::from_blob(Some(self.lockfile))?;
        let entries = lock.update_inventory()?;
        for (path, (name, version)) in &entries {
            let bytes = files
                .get(&alloc::format!("{path}/package.json"))
                .ok_or("installed package absent")?;
            let pkg: Package = strict_json::decode(bytes)?;
            if pkg.name != *name || pkg.version != *version {
                return Err("installed package mismatch".into());
            }
        }
        for path in files.keys() {
            if let Some(root) = path.strip_suffix("/package.json")
                && let Some((_, name)) = root.rsplit_once("node_modules/")
                && (if name.starts_with('@') {
                    name.split('/').count() == 2
                } else {
                    !name.contains('/')
                })
                && !entries.contains_key(root)
            {
                return Err("unexpected installed package".into());
            }
        }
        Ok(())
    }
}

pub struct Expected<'a> {
    pub image: &'a Image,
    pub(super) scan: &'a Report,
    pub(super) version: &'a str,
    pub(super) package: &'a str,
}
impl Expected<'_> {
    pub fn verify(
        &self,
        lockfile: &[u8],
        input: &str,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), String> {
        if self.image.package_lock_sha256 != digest(lockfile) || input != self.image.source_sha256 {
            return Err("image source differs from tested snapshot".into());
        }
        let lock = super::Lock::parse(lockfile, self.package, None)?;
        if self.version != alloc::format!("{}", lock.version)
            || self.scan.inventory()?.packages != lock.inventory
        {
            return Err("image inventory differs from scan".into());
        }
        Job {
            lockfile,
            input_sha256: input,
            package: self.package,
            version: self.version,
        }
        .check_installed(files)
    }
}
