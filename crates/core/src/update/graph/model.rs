//! Lockfile edges. Keys are package names when unambiguous, otherwise qualified
//! Cargo coordinates or npm installation paths. Never infer parentage from npm directory depth alone.
use super::*;
use crate::{digest::valid_checksum, npm_lock::Packages, strict_json};
use serde_json::Value;

#[derive(Clone, PartialEq)]
pub(super) struct Node {
    pub name: String,
    pub version: String,
    pub path: String,
    pub source: String,
    pub checksum: String,
    pub edges: Set,
    pub raw: Value,
}
impl Node {
    pub fn identity(&self) -> (&str, &str, &str) {
        (&self.version, &self.source, &self.checksum)
    }
}
pub(super) struct Graph {
    pub nodes: BTreeMap<String, Node>,
    pub roots: Set,
    pub metadata: Value,
}
pub(super) fn reachable(nodes: &BTreeMap<String, Node>, start: &Set) -> Set {
    let mut result = Set::new();
    let mut todo: Vec<_> = start.iter().cloned().collect();
    while let Some(name) = todo.pop() {
        if result.insert(name.clone())
            && let Some(node) = nodes.get(&name)
        {
            todo.extend(node.edges.iter().cloned());
        }
    }
    result
}
impl Graph {
    pub fn parse(bytes: &[u8], kind: Kind) -> Result<Self, String> {
        let graph = match kind {
            Kind::Rust => cargo(bytes)?,
            Kind::Next => npm(strict_json::decode(bytes)?)?,
        };
        if graph.nodes.len() > 10000 || graph.roots.is_empty() {
            return Err("empty or oversized dependency graph".into());
        }
        Ok(graph)
    }
    pub fn parents(&self, target: &str) -> BTreeMap<String, usize> {
        let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (n, node) in &self.nodes {
            for dep in &node.edges {
                reverse.entry(dep).or_default().push(n);
            }
        }
        let mut result = BTreeMap::new();
        let mut queue = alloc::collections::VecDeque::from([(target, 0)]);
        while let Some((n, d)) = queue.pop_front() {
            if result.contains_key(n) {
                continue;
            }
            result.insert(n.to_string(), d);
            if let Some(ps) = reverse.get(n) {
                for p in ps {
                    queue.push_back((p, d + 1));
                }
            }
        }
        result
    }
    pub fn paths(&self, names: &[String]) -> Result<BTreeMap<String, Vec<String>>, String> {
        let mut paths = BTreeMap::new();
        for name in names {
            let distance = self.parents(name);
            let mut n = self
                .roots
                .iter()
                .filter(|r| distance.contains_key(*r))
                .min_by_key(|r| distance[*r])
                .ok_or("target unreachable from declared roots")?;
            let mut path = vec![n.clone()];
            while n != name {
                n = self
                    .nodes
                    .get(n)
                    .ok_or("missing parent")?
                    .edges
                    .iter()
                    .find(|c| distance.get(*c).is_some_and(|d| *d < distance[n]))
                    .ok_or("missing edge")?;
                path.push(n.clone());
            }
            paths.insert(name.clone(), path);
        }
        Ok(paths)
    }
}

fn cargo(bytes: &[u8]) -> Result<Graph, String> {
    let mut data: Value =
        toml::from_str(core::str::from_utf8(bytes).map_err(|_| "invalid cargo input")?)
            .map_err(|_| "invalid Cargo.lock")?;
    let packages = data.get_mut("package").ok_or("missing crates")?.take();
    let entries = packages.as_array().ok_or("missing crates")?;
    let mut counts = BTreeMap::new();
    for p in entries {
        *counts
            .entry(p["name"].as_str().ok_or("missing crate name")?)
            .or_insert(0usize) += 1;
    }
    let key = |n: &str, v: Option<&str>| -> Result<String, String> {
        if !plan::component(n) {
            return Err("invalid crate name".into());
        }
        Ok(if counts.get(n) == Some(&1) {
            n.into()
        } else {
            format!("{}@{}", n, v.ok_or("ambiguous Cargo dependency")?)
        })
    };
    let mut nodes = BTreeMap::new();
    let mut roots = Set::new();
    for p in entries {
        let name = p["name"].as_str().ok_or("missing crate name")?;
        let version = p["version"].as_str().ok_or("missing version")?;
        let id = key(name, Some(version))?;
        let source = p["source"].as_str().unwrap_or_default();
        let checksum = p["checksum"].as_str().unwrap_or_default();
        if !p
            .as_object()
            .ok_or("invalid package")?
            .contains_key("source")
        {
            roots.insert(id.clone());
        } else if source != "registry+https://github.com/rust-lang/crates.io-index"
            || !valid_checksum(checksum)
        {
            return Err("untrusted Cargo source or checksum".into());
        }
        let mut edges = Set::new();
        if let Some(deps) = p.get("dependencies") {
            for d in deps.as_array().ok_or("invalid Cargo dependency list")? {
                let mut parts = d.as_str().ok_or("invalid Cargo edge")?.split_whitespace();
                let n = parts.next().ok_or("invalid Cargo edge")?;
                edges.insert(key(n, parts.next())?);
            }
        }
        if nodes
            .insert(
                id,
                Node {
                    name: name.into(),
                    version: version.into(),
                    source: source.into(),
                    path: name.into(),
                    checksum: checksum.into(),
                    edges,
                    raw: p.clone(),
                },
            )
            .is_some()
        {
            return Err("duplicate Cargo coordinate".into());
        }
    }
    if nodes
        .values()
        .any(|n| n.edges.iter().any(|d| !nodes.contains_key(d)))
    {
        return Err("dangling Cargo edge".into());
    }
    Ok(Graph {
        nodes,
        roots,
        metadata: data,
    })
}

pub(super) fn npm(mut data: Value) -> Result<Graph, String> {
    if data["lockfileVersion"] != 3 || data.get("dependencies").is_some() {
        return Err("graph mode requires npm lockfile v3 without legacy dependency records".into());
    }
    let packages = data
        .get_mut("packages")
        .ok_or("missing npm packages")?
        .take();
    let entries = packages.as_object().ok_or("missing npm packages")?;
    let mut seen = Set::new();
    let mut duplicate = Set::new();
    for path in entries.keys().filter(|k| !k.is_empty()) {
        let parts = path
            .strip_prefix("node_modules/")
            .ok_or("invalid npm path")?;
        if !parts.split("/node_modules/").all(plan::valid_package) {
            return Err("invalid npm install path".into());
        }
        let name = parts
            .rsplit("/node_modules/")
            .next()
            .ok_or("missing name")?;
        if !seen.insert(name.into()) {
            duplicate.insert(name.into());
        }
    }
    let key = |name: &str, path: &str| {
        if duplicate.contains(name) {
            path.to_string()
        } else {
            name.to_string()
        }
    };
    let mut nodes = BTreeMap::new();
    let mut roots = Set::new();
    for (path, p) in entries {
        let mut edges = Set::new();
        for field in [
            "dependencies",
            "optionalDependencies",
            "devDependencies",
            "peerDependencies",
        ] {
            if (field == "devDependencies" && !path.is_empty()) || p.get(field).is_none() {
                continue;
            }
            for dep in p[field].as_object().ok_or("invalid npm edges")?.keys() {
                if !plan::valid_package(dep) {
                    return Err("invalid npm dependency".into());
                }
                if let Some(installed) = locate(entries, path, dep) {
                    edges.insert(key(dep, &installed));
                } else if field == "dependencies" || field == "devDependencies" {
                    return Err("unresolved required npm dependency".into());
                }
            }
        }
        if path.is_empty() {
            roots = edges;
            continue;
        }
        let name = path
            .rsplit_once("node_modules/")
            .ok_or("invalid npm path")?
            .1;
        let node = Node {
            name: name.into(),
            path: path.clone(),
            version: p["version"].as_str().ok_or("missing npm version")?.into(),
            source: p["resolved"].as_str().unwrap_or_default().into(),
            checksum: p["integrity"].as_str().unwrap_or_default().into(),
            edges,
            raw: p.clone(),
        };
        if nodes.insert(key(name, path), node).is_some() {
            return Err("duplicate npm coordinate".into());
        }
    }
    data["packages"] = packages[""].clone();
    Ok(Graph {
        nodes,
        roots,
        metadata: data,
    })
}

fn locate(entries: &serde_json::Map<String, Value>, path: &str, name: &str) -> Option<String> {
    let mut p = path;
    loop {
        let prefix = if p.is_empty() {
            String::new()
        } else {
            format!("{p}/")
        };
        let candidate = format!("{prefix}node_modules/{name}");
        if entries.contains_key(&candidate) {
            return Some(candidate);
        }
        if p.is_empty() {
            return None;
        }
        p = p
            .rsplit_once("/node_modules/")
            .map_or("", |(parent, _)| parent);
    }
}
pub(super) fn git_changes(
    before: &[u8],
    after: &[u8],
) -> Result<BTreeMap<String, crate::npm_lock::PackageChange>, String> {
    Ok(Packages::from_blob(Some(before))?
        .changes(&Packages::from_blob(Some(after))?)
        .into_iter()
        .map(|c| (c.path.clone(), c))
        .collect())
}
