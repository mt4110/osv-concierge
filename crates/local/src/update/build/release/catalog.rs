//! Offline candidate sources for initial plans and rescans. Unsigned proposals
//! go to a new directory outside the input.
use super::{
    Bundle, Docker, Kind, check_destination, files::Source, host, npm, output, read_file, store,
};
use crate::update::bundle::{DATABASE_LIMIT, open_dir, scanner_input};
use concierge_core::{
    digest::digest,
    update::{
        Capture,
        automatic::{self, Generator, Versions},
    },
};
use rustix::fs::Dir;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) fn database(inputs: &Bundle, kind: Kind) -> Result<Vec<u8>, String> {
    let name = match kind {
        Kind::Next => "npm-osv.zip",
        Kind::Rust => "crates.io-osv.zip",
    };
    Ok(
        read_file(&inputs.0, name, DATABASE_LIMIT, "database too large")
            .map_err(|e| e.to_string())?
            .bytes,
    )
}

pub(super) fn npm_dir(bundle: &Bundle, package: Option<&str>) -> Result<Bundle, String> {
    let mut dir = Bundle(open_dir(&bundle.0, "npm").map_err(|e| e.to_string())?);
    if let Some(package) = package {
        for part in package.split('/') {
            dir = Bundle(
                open_dir(&dir.0, part).map_err(|_| format!("missing npm cache for {package}"))?,
            );
        }
    }
    Ok(dir)
}

pub(super) struct Catalog<'a> {
    pub inputs: &'a Bundle,
    pub source: &'a Source,
    pub docker: &'a Docker<'a>,
    pub kind: Kind,
    pub dir: &'a Path,
}
impl Generator for Catalog<'_> {
    fn scan(&self, db: &[u8], lock: &[u8]) -> Result<Capture, String> {
        self.docker
            .scan(scanner_input(lock, db, self.kind == Kind::Rust).map_err(|e| e.to_string())?)
    }
    fn available(&mut self, names: &[String]) -> Result<BTreeMap<String, Vec<String>>, String> {
        let mut found = BTreeMap::new();
        for name in names {
            let (dir, prefix, suffix) = match self.kind {
                Kind::Rust => {
                    let cache = PathBuf::from(env::var_os("HOME").ok_or("HOME required")?)
                        .join(".cargo/registry/cache/index.crates.io-1949cf8c6b5b557f");
                    (
                        Bundle::open(&cache).map_err(|_| "local crates.io cache required")?,
                        format!("{name}-"),
                        ".crate",
                    )
                }
                Kind::Next => match npm_dir(self.inputs, Some(name)) {
                    Ok(dir) => (dir, String::new(), ".tgz"),
                    Err(_) => {
                        found.insert(name.clone(), Vec::new());
                        continue;
                    }
                },
            };
            let mut versions = Vec::new();
            for item in Dir::read_from(&dir.0).map_err(|e| e.to_string())? {
                let entry = item.map_err(|e| e.to_string())?;
                if let Some(v) = entry
                    .file_name()
                    .to_str()
                    .ok()
                    .and_then(|s| s.strip_prefix(&prefix))
                    .and_then(|s| s.strip_suffix(suffix))
                {
                    if versions.len() >= 4096 {
                        return Err("too many cached versions".into());
                    }
                    versions.push(v.to_string());
                }
            }
            found.insert(name.clone(), versions);
        }
        Ok(found)
    }
    fn resolve(&self, before: &Versions, after: &Versions) -> Result<Option<Vec<u8>>, String> {
        if self.kind == Kind::Rust {
            return host::resolve(self.source, self.dir, before, after);
        }
        let mut lock: Value = serde_json::from_slice(&self.source.files["package-lock.json"].bytes)
            .map_err(|_| "invalid npm baseline")?;
        for (name, version) in after {
            let dir = npm_dir(self.inputs, Some(name))?;
            let registry = dir
                .read("registry.json")
                .map_err(|_| format!("missing registry.json for {name}"))?;
            let (url, integrity) = automatic::npm_dist(&registry, name, version)?;
            let entry = &mut lock["packages"][format!("node_modules/{name}")];
            entry["version"] = json!(version);
            entry["resolved"] = json!(url);
            entry["integrity"] = json!(integrity);
        }
        let bytes = serde_json::to_vec_pretty(&lock).map_err(|e| e.to_string())?;
        for (name, version) in after {
            let dir = npm_dir(self.inputs, Some(name))?;
            let manifest = &self.source.files["package.json"].bytes;
            if concierge_core::update::remediation::check_npm(manifest, &bytes, name, version)
                .is_err()
            {
                return Ok(None);
            }
            npm::Overlay::read(&dir, manifest, &bytes, name, version, Arc::default())?;
        }
        Ok(Some(bytes))
    }
}

pub fn plan_remediation(
    kind: Kind,
    dir: &Path,
    image: &str,
    out: &Path,
    socket: &str,
) -> Result<Value, String> {
    check_destination(dir, out)?;
    let inputs = Bundle::open(dir).map_err(|e| e.to_string())?;
    let plan = inputs.read("plan.json").map_err(|e| e.to_string())?;
    if !automatic::enabled(&plan)? {
        return Err("automatic plan required".into());
    }
    let graph = automatic::graph_mode(&plan)?;
    let db = database(&inputs, kind)?;
    let path = dir.join("source");
    let source = Source::read(&path, kind)?;
    let base = &source.files[super::remediation::lock_name(kind)].bytes;
    let docker = Docker::new(image, socket)?;
    let mut catalog = Catalog {
        inputs: &inputs,
        source: &source,
        docker: &docker,
        kind,
        dir: &path,
    };
    let generated = if graph {
        concierge_core::update::graph::generate(kind, base, &db, &mut catalog)?
    } else {
        automatic::generate(kind, base, &db, &mut catalog)?
    };
    let summary = json!({"kind":kind,"stage":"scan_only","generation":generated.generation,"image":image,"database_sha256":digest(&db),"source_sha256":source.hash,"lock_sha256":source.lock,"candidates":generated.locks().count()});
    let dest = output(out)?;
    for (name, bytes) in generated.locks() {
        store(&dest, name, bytes).map_err(|e| e.to_string())?
    }
    store(
        &dest,
        "generation.json",
        serde_json::to_vec_pretty(&summary)
            .map_err(|e| e.to_string())?
            .as_slice(),
    )
    .map_err(|e| e.to_string())?;
    Ok(summary)
}
