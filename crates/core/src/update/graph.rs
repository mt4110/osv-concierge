//! Compare entire resolved graphs, including changes outside the requested set.
mod model;
pub mod npm;
mod search;
#[cfg(test)]
mod tests;
use super::{automatic::Versions, plan, selection::stable};
use crate::{npm_lock::PackageChange, release::Kind, staged::policy};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use model::{Graph, Node, reachable};
pub use search::{Resolver, Search, generate};
mod origins;
pub use origins::{Origin, origins};
use serde::{Deserialize, Serialize};
type Set = BTreeSet<String>;

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub package: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub added_edges: Vec<String>,
    pub removed_edges: Vec<String>,
    pub warnings: Vec<String>,
}
#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub changes: Vec<Change>,
    pub blockers: Set,
    pub paths_before: BTreeMap<String, Vec<String>>,
    pub paths_after: BTreeMap<String, Vec<String>>,
    pub rank: [usize; 5],
}
impl Assessment {
    pub fn versions(&self) -> Versions {
        self.changes
            .iter()
            .filter_map(|ch| Some((ch.package.clone(), ch.after.clone()?)))
            .collect()
    }
}

pub fn compare(
    kind: Kind,
    before: &[u8],
    after: &[u8],
    names: &[String],
) -> Result<Assessment, String> {
    let old = Graph::parse(before, kind)?;
    let new = Graph::parse(after, kind)?;
    let paths_before = old.paths(names)?;
    let paths_after = new.paths(names)?;
    let git = if kind == Kind::Next {
        model::git_changes(before, after)?
    } else {
        BTreeMap::new()
    };
    let mut blockers = Set::new();
    let mut changes = Vec::new();
    let mut rank = [0; 5];
    if old.roots != new.roots || old.metadata != new.metadata {
        blockers.insert("root_or_lock_metadata_changed".into());
    }
    let ancestors: Set = names
        .iter()
        .flat_map(|name| old.parents(name).into_keys())
        .collect();
    let anchors = ancestors
        .iter()
        .filter(|n| {
            old.nodes
                .get(*n)
                .is_some_and(|a| new.nodes.get(*n).is_some_and(|b| a.version != b.version))
        })
        .cloned()
        .collect();
    let mut allowed = reachable(&old.nodes, &anchors);
    allowed.extend(reachable(&new.nodes, &anchors));
    let live = reachable(&new.nodes, &new.roots);
    let empty = Set::new();
    for name in old
        .nodes
        .keys()
        .chain(new.nodes.keys())
        .collect::<BTreeSet<_>>()
    {
        let a = old.nodes.get(name);
        let b = new.nodes.get(name);
        if a == b {
            continue;
        }
        let mut warn = Vec::new();
        let mut block = |reason: &str| {
            blockers.insert(format!("{name}: {reason}"));
        };
        if !allowed.contains(name) {
            block("change outside affected dependency closure")
        }
        if !plan::valid_package(name) {
            block("ambiguous changed package")
        }
        if let Some(node) = b {
            if stable(&node.version).is_err() {
                block("non-stable version");
            }
            if !live.contains(name) {
                block("unreachable dependency")
            }
            if kind == Kind::Next {
                let leaf = name.rsplit('/').next().unwrap_or_default();
                if node.source
                    != format!(
                        "https://registry.npmjs.org/{name}/-/{leaf}-{}.tgz",
                        node.version
                    )
                    || !node.checksum.starts_with("sha512-")
                {
                    block("untrusted npm source or integrity")
                }
                if node.raw["hasInstallScript"] == true {
                    block("install script in changed package")
                }
            }
        }
        let diff = if kind == Kind::Next {
            git.get(&a.or(b).ok_or("missing node")?.path)
        } else {
            None
        };
        let cargo = if kind == Kind::Rust {
            PackageChange::registry(name, a.map(Node::identity), b.map(Node::identity))
        } else {
            None
        };
        if let Some(d) = diff.or(cargo.as_ref()) {
            let (stop, reasons) = policy::classify(d);
            for r in reasons {
                if stop { block(r) } else { warn.push(r.into()) }
            }
        }
        match (a, b) {
            (Some(a), Some(b)) => {
                if a.path != b.path {
                    block("installation path moved")
                }
                if a.version == b.version {
                    block("metadata or edges changed at same version")
                } else {
                    let (v, w) = (stable(&a.version)?, stable(&b.version)?);
                    if w <= v {
                        block("downgrade")
                    }
                    if w.major != v.major {
                        rank[0] += 1;
                        warn.push("major upgrade".into())
                    } else if w.minor != v.minor {
                        rank[3] += 1;
                        warn.push("minor upgrade".into())
                    }
                }
            }
            (None, Some(_)) => {
                rank[1] += 1;
                warn.push("new dependency".into())
            }
            _ => warn.push("dependency removed".into()),
        }
        let from = a.map_or(&empty, |n| &n.edges);
        let to = b.map_or(&empty, |n| &n.edges);
        rank[2] += 1;
        rank[4] += warn.len();
        changes.push(Change {
            package: name.clone(),
            before: a.map(|n| n.version.clone()),
            after: b.map(|n| n.version.clone()),
            warnings: warn,
            added_edges: to.difference(from).cloned().collect(),
            removed_edges: from.difference(to).cloned().collect(),
        });
    }
    if changes.len() > 32 {
        blockers.insert("more than 32 changed packages".into());
    }
    if names
        .iter()
        .any(|n| old.nodes[n].version == new.nodes[n].version)
    {
        blockers.insert("affected version unchanged".into());
    }
    Ok(Assessment {
        changes,
        blockers,
        rank,
        paths_before,
        paths_after,
    })
}

pub fn installed(
    bytes: &[u8],
    kind: Kind,
    scope: &[String],
) -> Result<BTreeMap<String, (String, String, String)>, String> {
    let g = Graph::parse(bytes, kind)?;
    Ok(scope
        .iter()
        .filter_map(|name| {
            g.nodes.get(name).map(|n| {
                (
                    name.clone(),
                    (n.version.clone(), n.path.clone(), n.checksum.clone()),
                )
            })
        })
        .collect())
}

pub fn crate_code(
    bytes: &[u8],
    name: &str,
    version: &str,
    default_build: bool,
) -> Result<(bool, bool), String> {
    let value: serde_json::Value =
        toml::from_str(core::str::from_utf8(bytes).map_err(|_| "invalid crate metadata")?)
            .map_err(|_| "invalid crate TOML")?;
    let package = &value["package"];
    if package["name"] != name || package["version"] != version {
        return Err("crate identity mismatch".into());
    }
    let build = match package.get("build") {
        None => default_build,
        Some(value) => value.as_bool().unwrap_or(true),
    };
    Ok((
        build,
        value["lib"]["proc-macro"] == true || value["lib"]["proc_macro"] == true,
    ))
}
