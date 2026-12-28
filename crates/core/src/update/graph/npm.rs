//! Resolve a bounded npm runtime subgraph from saved package records. No scripts.
//! Other subgraphs retain their exact lock entries.
use super::*;
use crate::strict_json;
use semver::VersionReq;
use serde_json::{Value, json};

fn satisfies(range: &str, version: &str) -> bool {
    if range == version || range == "*" {
        return true;
    }
    if !range.starts_with(['^', '~']) || stable(&range[1..]).is_err() {
        return false;
    }
    stable(version).is_ok_and(|v| VersionReq::parse(range).is_ok_and(|r| r.matches(&v)))
}

pub fn resolve(
    base: &[u8],
    manifest: &[u8],
    requested: &Versions,
    mut cached: impl FnMut(&str) -> Result<Vec<String>, String>,
    mut registry: impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<Option<Vec<u8>>, String> {
    let old = Graph::parse(base, Kind::Next)?;
    let pkg: Value = strict_json::decode(manifest)?;
    let mut data: Value = strict_json::decode(base)?;
    if pkg.get("workspaces").is_some() {
        return Err("npm workspaces require a full resolver".into());
    }
    // Preserve independent, exact overrides. Never synthesize a change across them.
    if let Some(overrides) = pkg.get("overrides") {
        for (name, pin) in overrides.as_object().ok_or("invalid npm overrides")? {
            let v = pin.as_str().ok_or("nested npm overrides are unsupported")?;
            stable(v)?;
            if !plan::valid_package(name)
                || old
                    .nodes
                    .values()
                    .any(|node| node.name == *name && node.version != v)
            {
                return Err("unsupported or inconsistent npm override".into());
            }
        }
    }
    for key in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if pkg[key] != data["packages"][""][key] {
            return Err("manifest differs from npm lock roots".into());
        }
    }
    let mut queue: alloc::collections::VecDeque<_> = requested.clone().into_iter().collect();
    let mut selected = Versions::new();
    while let Some((name, version)) = queue.pop_front() {
        if let Some(v) = selected.get(&name) {
            if v != &version {
                return Ok(None);
            }
            continue;
        }
        if selected.len() >= 32
            || !plan::valid_package(&name)
            || pkg["overrides"].get(&name).is_some()
        {
            return Ok(None);
        }
        let src = registry(&name)?;
        let (url, sri) = crate::update::automatic::npm_dist(&src, &name, &version)?;
        let doc: Value = strict_json::decode(&src)?;
        let rec = &doc["versions"][&version];
        let path = old
            .nodes
            .get(&name)
            .map(|n| n.path.clone())
            .unwrap_or_else(|| format!("node_modules/{name}"));
        let original = &data["packages"][&path];
        if [
            "peerDependencies",
            "optionalDependencies",
            "bundleDependencies",
            "bundledDependencies",
            "os",
            "cpu",
            "bin",
            "dev",
            "optional",
        ]
        .iter()
        .any(|k| rec.get(k).is_some() || original.get(k).is_some())
        {
            return Ok(None);
        }
        let mut entry = json!({"version":version,"resolved":url,"integrity":sri});
        if rec["hasInstallScript"] == true
            || ["preinstall", "install", "postinstall"]
                .iter()
                .any(|s| rec["scripts"].get(s).is_some())
        {
            entry["hasInstallScript"] = json!(true);
        }
        selected.insert(name.clone(), version);
        if let Some(deps) = rec.get("dependencies") {
            entry["dependencies"] = deps.clone();
            for (dep, range) in deps.as_object().ok_or("invalid dependency record")? {
                if pkg["overrides"].get(dep).is_some()
                    || (!old.nodes.contains_key(dep) && old.nodes.values().any(|n| n.name == *dep))
                {
                    return Ok(None);
                }
                if !plan::valid_package(dep) {
                    return Err("invalid registry package name".into());
                }
                let range = range.as_str().ok_or("invalid npm range")?;
                if let Some(v) = selected.get(dep).or_else(|| requested.get(dep)) {
                    if !satisfies(range, v) {
                        return Ok(None);
                    }
                } else if old
                    .nodes
                    .get(dep)
                    .is_none_or(|node| !satisfies(range, &node.version))
                {
                    let version = cached(dep)?
                        .into_iter()
                        .filter(|s| satisfies(range, s))
                        .filter_map(|s| stable(&s).ok())
                        .min();
                    let Some(v) = version else { return Ok(None) };
                    queue.push_back((dep.clone(), v.to_string()))
                }
            }
        }
        data["packages"][path] = entry;
    }
    let graph = model::npm(data.clone())?;
    let live = reachable(&graph.nodes, &graph.roots);
    let was_live = reachable(&old.nodes, &old.roots);
    for (name, node) in &graph.nodes {
        if !live.contains(name) && was_live.contains(name) {
            data["packages"]
                .as_object_mut()
                .ok_or("missing npm graph")?
                .remove(&node.path);
            continue;
        }
        for dep in &node.edges {
            if selected.contains_key(dep) || selected.contains_key(name) {
                let v = &graph.nodes[dep].version;
                if !node.raw["dependencies"][dep]
                    .as_str()
                    .is_some_and(|s| satisfies(s, v))
                {
                    return Ok(None);
                }
            }
        }
    }
    for (name, v) in &selected {
        if graph.roots.contains(name)
            && (!pkg["dependencies"][name]
                .as_str()
                .is_some_and(|s| satisfies(s, v))
                || [
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ]
                .iter()
                .any(|field| pkg[field].get(name).is_some()))
        {
            return Ok(None);
        }
    }
    let bytes = serde_json::to_vec_pretty(&data).map_err(|_| "cannot encode npm graph")?;
    Ok(Some(bytes))
}
