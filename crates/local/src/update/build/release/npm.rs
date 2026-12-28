//! Replace the selected dependencies in memory. Never extract an untrusted
//! archive onto the host or reuse an installed copy of the target package.
use super::{
    Bundle,
    files::{Files, fingerprint},
};
use crate::{files::Input, update::build::layer::safe};
use base64::{Engine, engine::general_purpose::STANDARD};
use concierge_core::{MAX_INPUT, update::remediation::check_npm};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha512};
use std::{
    io::Read,
    sync::{Arc, OnceLock},
};

pub struct Overlay {
    prefix: String,
    files: Files,
    common: Arc<OnceLock<String>>,
}

impl Overlay {
    pub fn read(
        dir: &Bundle,
        manifest: &[u8],
        lock: &[u8],
        package: &str,
        version: &str,
        common: Arc<OnceLock<String>>,
    ) -> Result<Self, String> {
        let integrity = check_npm(manifest, lock, package, version)?;
        Self::load(
            dir,
            package,
            version,
            integrity,
            format!("{package}/"),
            None,
            common,
        )
    }
    pub(super) fn graph(
        dir: &Bundle,
        lock: &[u8],
        package: &str,
        version: &str,
        path: &str,
        common: Arc<OnceLock<String>>,
    ) -> Result<Self, String> {
        let parsed: serde_json::Value = serde_json::from_slice(lock).map_err(|_| "invalid lock")?;
        let entry = &parsed["packages"][path];
        let integrity = entry["integrity"]
            .as_str()
            .ok_or("missing integrity")?
            .to_string();
        let prefix = format!(
            "{}/",
            path.strip_prefix("node_modules/")
                .ok_or("invalid npm path")?
        );
        Self::load(
            dir,
            package,
            version,
            integrity,
            prefix,
            Some(entry),
            common,
        )
    }
    pub(super) fn absent(path: &str, common: Arc<OnceLock<String>>) -> Result<Self, String> {
        Ok(Self {
            prefix: format!(
                "{}/",
                path.strip_prefix("node_modules/")
                    .ok_or("invalid npm path")?
            ),
            files: Files::new(),
            common,
        })
    }
    fn load(
        dir: &Bundle,
        package: &str,
        version: &str,
        integrity: String,
        prefix: String,
        entry: Option<&serde_json::Value>,
        common: Arc<OnceLock<String>>,
    ) -> Result<Self, String> {
        let bytes = dir
            .read(&format!("{version}.tgz"))
            .map_err(|e| e.to_string())?;
        if integrity != format!("sha512-{}", STANDARD.encode(Sha512::digest(&bytes))) {
            return Err("npm integrity mismatch".into());
        }
        let files = unpack(&bytes, &prefix).map_err(|e| e.to_string())?;
        let pkg = files
            .get(&format!("{prefix}package.json"))
            .ok_or("missing package.json")?;
        let meta: serde_json::Value =
            serde_json::from_slice(&pkg.bytes).map_err(|_| "invalid package")?;
        if meta["name"] != package
            || meta["version"] != version
            || entry.map_or_else(
                || meta.get("dependencies").is_some(),
                |e| {
                    e["dependencies"] != meta["dependencies"]
                        || e["hasInstallScript"] == true
                        || meta.get("bin").is_some()
                        || files.contains_key(&format!("{prefix}binding.gyp"))
                },
            )
            || [
                "optionalDependencies",
                "peerDependencies",
                "bundledDependencies",
                "bundleDependencies",
            ]
            .iter()
            .any(|k| meta.get(k).is_some())
            || ["preinstall", "install", "postinstall"]
                .iter()
                .any(|k| meta["scripts"].get(k).is_some())
        {
            return Err("unsafe npm scripts, identity or dependency metadata".into());
        }
        Ok(Self {
            prefix,
            files,
            common,
        })
    }
    /// A build ID alone changes between Next builds. Require actual traced target
    /// files and compare their bytes with the integrity-checked package.
    pub fn check_standalone(&self, files: &Files) -> Result<(), String> {
        let mut manifest = false;
        let mut payload = false;
        for (path, file) in files {
            if let Some(name) = path
                .strip_prefix("node_modules/")
                .filter(|name| name.starts_with(&self.prefix))
            {
                if name[self.prefix.len()..].starts_with("node_modules/") {
                    continue;
                }
                if self
                    .files
                    .get(name)
                    .is_none_or(|input| input.bytes != file.bytes)
                {
                    return Err("standalone dependency differs from verified tarball".into());
                }
                if name == format!("{}package.json", self.prefix) {
                    manifest = true
                } else {
                    payload = true
                }
            }
        }
        if self.files.is_empty() {
            return Ok(());
        }
        if !manifest || !payload {
            return Err(format!(
                "missing traced manifest or payload in standalone for {}",
                self.prefix
            ));
        }
        Ok(())
    }
    pub fn apply(overlays: &[Self], modules: &mut Files) -> Result<(), String> {
        let Some(first) = overlays.first() else {
            return Ok(());
        };
        modules.remove(".package-lock.json");
        modules.retain(|key, _| {
            !overlays.iter().any(|o| {
                key.strip_prefix(&o.prefix)
                    .is_some_and(|suffix| !suffix.starts_with("node_modules/"))
            })
        });
        let hash = fingerprint(modules);
        if first.common.get_or_init(|| hash.clone()) != &hash {
            return Err("other dependencies changed".into());
        }
        for o in overlays {
            modules.extend(o.files.clone());
        }
        Ok(())
    }
}

// Platform-specific optional packages can be absent. A present package must
// agree with the scanned identity, including nested and scoped installations.
pub fn check_modules(modules: &Files, lock: &serde_json::Value) -> Result<(), String> {
    let packages = lock["packages"].as_object().ok_or("missing packages")?;
    for (key, entry) in packages {
        if key.is_empty() {
            continue;
        }
        let path = key
            .strip_prefix("node_modules/")
            .ok_or("invalid install path")?;
        let Some(file) = modules.get(&format!("{path}/package.json")) else {
            if entry["optional"] == true {
                continue;
            }
            return Err("missing non-optional npm package".into());
        };
        let metadata: serde_json::Value =
            serde_json::from_slice(&file.bytes).map_err(|_| "invalid installed metadata")?;
        let name = path
            .rsplit("node_modules/")
            .next()
            .ok_or("invalid dependency path")?;
        if metadata["name"] != name || metadata["version"] != entry["version"] {
            return Err("installed npm package differs from scan".into());
        }
    }
    for path in modules
        .keys()
        .filter_map(|s| s.strip_suffix("/package.json"))
    {
        let name = path.rsplit("node_modules/").next().unwrap_or_default();
        if name.split('/').count() == if name.starts_with('@') { 2 } else { 1 }
            && !packages.contains_key(&format!("node_modules/{path}"))
        {
            return Err("unlocked npm dependency".into());
        }
    }
    Ok(())
}

pub(super) fn unpack(bytes: &[u8], prefix: &str) -> std::io::Result<Files> {
    let bad = || std::io::Error::other("unsafe or oversized npm package");
    let mut files = Files::new();
    let mut data = Vec::new();
    GzDecoder::new(bytes)
        .take(MAX_INPUT + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_INPUT {
        return Err(bad());
    }
    for entry in tar::Archive::new(data.as_slice()).entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_dir() {
            continue;
        }
        // macOS tar may include AppleDouble metadata beside package/ and its files.
        if entry.header().entry_type().is_file()
            && entry
                .path()?
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with("._"))
        {
            continue;
        }
        let path = entry
            .path()?
            .to_str()
            .and_then(|s| s.strip_prefix("package/"))
            .ok_or_else(bad)?
            .to_owned();
        if !entry.header().entry_type().is_file()
            || !safe(&path)
            || path.len() > 1024
            || path.split('/').any(|p| {
                matches!(p, "node_modules" | ".bin" | ".git" | ".npmrc") || p.starts_with(".env")
            })
            || files.len() >= 8192
        {
            return Err(bad());
        }
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        if files
            .insert(format!("{prefix}{path}"), Input { bytes, mode: 0o644 })
            .is_some()
        {
            return Err(bad());
        }
    }
    Ok(files)
}
