//! One shortest route to a finding, for orientation only. Never affects OSV coverage.
use super::{Graph, Kind};
use crate::osv::Finding;
use alloc::{
    collections::{BTreeSet, VecDeque},
    string::String,
    vec::Vec,
};
use serde::Serialize;

#[derive(Serialize)]
pub struct Origin {
    pub name: String,
    pub version: String,
    pub direct_dependency: String,
    pub direct_version: String,
    pub depth: usize,
}

pub fn origins(bytes: &[u8], kind: Kind, findings: &BTreeSet<Finding>) -> Vec<Origin> {
    let mut result = Vec::new();
    if findings.is_empty() {
        return result;
    }
    let Ok(graph) = Graph::parse(bytes, kind) else {
        return result;
    };
    let mut wanted: BTreeSet<_> = findings
        .iter()
        .map(|f| (&f.package.name, &f.package.version))
        .collect();
    // npm roots are dependencies. Cargo roots are local workspace packages.
    let mut queue = VecDeque::new();
    for root in &graph.roots {
        if kind == Kind::Next {
            queue.push_back((root, root, 1));
        } else {
            for name in &graph.nodes[root].edges {
                queue.push_back((name, name, 1));
            }
        }
    }
    let mut seen = BTreeSet::new();
    while let Some((key, first, depth)) = queue.pop_front() {
        if !seen.insert(key) {
            continue;
        }
        let node = &graph.nodes[key];
        if wanted.remove(&(&node.name, &node.version)) {
            let direct = &graph.nodes[first];
            result.push(Origin {
                name: node.name.clone(),
                version: node.version.clone(),
                direct_dependency: direct.name.clone(),
                direct_version: direct.version.clone(),
                depth,
            });
            if wanted.is_empty() {
                break;
            }
        }
        queue.extend(node.edges.iter().map(|child| (child, first, depth + 1)));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::Package;

    #[test]
    fn route_is_version_specific_and_unavailable_graph_is_not_an_all_clear() {
        for (bytes, kind, name, version, direct) in [
            (
                &include_bytes!("../../../../../tests/fixtures/graph/npm/source/package-lock.json")
                    [..],
                Kind::Next,
                "concierge-addon",
                "2.0.0",
                "concierge-fixture",
            ),
            (
                &include_bytes!("../../../../../tests/fixtures/graph/cargo/source/Cargo.lock")[..],
                Kind::Rust,
                "hashbrown",
                "0.16.1",
                "indexmap",
            ),
        ] {
            let findings = BTreeSet::from([Finding {
                package: Package {
                    name: name.into(),
                    version: version.into(),
                    ecosystem: "fixture".into(),
                },
                id: "example".into(),
            }]);
            let routes = origins(bytes, kind, &findings);
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].depth, 2);
            assert_eq!(routes[0].direct_dependency, direct);
            assert!(origins(b"{}", kind, &findings).is_empty());
        }
    }
}
