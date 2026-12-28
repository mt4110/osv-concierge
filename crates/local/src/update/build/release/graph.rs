//! Offline resolution and pre-execution inspection for the signed graph mode.
use super::{
    Bundle, Kind,
    catalog::{Catalog, npm_dir},
    host, npm,
};
use concierge_core::{
    digest::digest,
    update::{
        automatic::{Generator, Versions},
        graph::{self, Assessment, Resolver},
    },
};
use flate2::read::GzDecoder;
use std::{collections::BTreeSet, env, io::Read, path::PathBuf, sync::Arc};

fn crate_code(name: &str, version: &str, checksum: &str) -> Result<(bool, bool), String> {
    let cache = PathBuf::from(env::var_os("HOME").ok_or("HOME required")?)
        .join(".cargo/registry/cache/index.crates.io-1949cf8c6b5b557f");
    let dir = Bundle::open(&cache).map_err(|e| e.to_string())?;
    inspect_crate(&dir, name, version, checksum)
}

pub(super) fn inspect_crate(
    dir: &Bundle,
    name: &str,
    version: &str,
    checksum: &str,
) -> Result<(bool, bool), String> {
    let id = format!("{name}-{version}");
    let bytes = dir
        .read(&format!("{id}.crate"))
        .map_err(|_| format!("missing crate archive {id}"))?;
    if digest(&bytes) != format!("sha256:{checksum}") {
        return Err("cached crate checksum mismatch".into());
    }
    let io = |e: std::io::Error| e.to_string();
    let mut manifest = None;
    let mut build = false;
    let stream = GzDecoder::new(bytes.as_slice()).take(64 * 1024 * 1024);
    for item in tar::Archive::new(stream).entries().map_err(io)? {
        let mut entry = item.map_err(io)?;
        let path = entry.path().map_err(io)?;
        if !entry.header().entry_type().is_file() {
            return Err("unexpected crate archive entry".into());
        }
        if path == std::path::Path::new(&format!("{id}/build.rs")) {
            build = true
        }
        if path == std::path::Path::new(&format!("{id}/Cargo.toml")) {
            if manifest.is_some() || entry.size() > 1024 * 1024 {
                return Err("invalid crate manifest".into());
            }
            let mut data = Vec::new();
            entry.read_to_end(&mut data).map_err(io)?;
            manifest = Some(data);
        }
    }
    graph::crate_code(
        &manifest.ok_or("crate missing manifest")?,
        name,
        version,
        build,
    )
}

impl Resolver for Catalog<'_> {
    fn resolve_graph(
        &self,
        before: &Versions,
        requested: &Versions,
    ) -> Result<Option<Vec<u8>>, String> {
        if self.kind == Kind::Rust {
            return host::resolve(self.source, self.dir, before, requested);
        }
        let mut catalog = Catalog {
            inputs: self.inputs,
            source: self.source,
            docker: self.docker,
            kind: self.kind,
            dir: self.dir,
        };
        graph::npm::resolve(
            &self.source.files["package-lock.json"].bytes,
            &self.source.files["package.json"].bytes,
            requested,
            |name| {
                Ok(catalog
                    .available(&[name.into()])?
                    .remove(name)
                    .unwrap_or_default())
            },
            |name| {
                npm_dir(self.inputs, Some(name))?
                    .read("registry.json")
                    .map_err(|_| format!("missing registry metadata for {name}"))
            },
        )
    }

    fn check_code(&self, lock: &[u8], risk: &Assessment) -> Result<BTreeSet<String>, String> {
        let mut blockers = BTreeSet::new();
        let names: Vec<_> = risk.changes.iter().map(|c| c.package.clone()).collect();
        let base = &self.source.files[super::remediation::lock_name(self.kind)].bytes;
        let before = graph::installed(base, self.kind, &names)?;
        let after = graph::installed(lock, self.kind, &names)?;
        for name in names {
            if self.kind == Kind::Next {
                let dir = npm_dir(self.inputs, Some(&name))?;
                for (graph, data) in [(&before, base.as_slice()), (&after, lock)] {
                    if let Some((v, path, _)) = graph.get(&name)
                        && npm::Overlay::graph(&dir, data, &name, v, path, Arc::default()).is_err()
                    {
                        blockers.insert(format!(
                            "{name}: unverified archive, executable hooks or metadata mismatch"
                        ));
                    }
                }
            } else if let Some((v, _, checksum)) = after.get(&name) {
                let (build, proc_macro) = crate_code(&name, v, checksum)?;
                let (old_build, old_macro) = before
                    .get(&name)
                    .map(|(v, _, hash)| crate_code(&name, v, hash))
                    .transpose()?
                    .unwrap_or_default();
                if build && !old_build {
                    blockers.insert(format!("{name}: new Cargo build script"));
                }
                if proc_macro && !old_macro {
                    blockers.insert(format!("{name}: new procedural macro"));
                }
            }
        }
        Ok(blockers)
    }
}
