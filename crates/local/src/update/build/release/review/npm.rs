//! Propose a single lock entry change from trusted local npm cache records.
//! Unsupported resolutions are left to a full package manager.
mod cache;
#[cfg(test)]
mod tests;

use super::super::npm::unpack;
use cache::Cache;
use concierge_core::{MAX_INPUT, read_json, update::automatic};
use semver::{Version, VersionReq};
use serde_json::{Value, json};
use std::path::Path;

/// Additional diagnostics after an offline install failure, never used to
/// authorize a candidate. Only render conventional public registry identities.
pub(super) fn missing(cache: &Path, lock: &[u8]) -> Result<Vec<String>, String> {
    let lock = read_json(lock.strip_prefix(b"\xef\xbb\xbf").unwrap_or(lock))?;
    let packages = lock["packages"].as_object().ok_or(BLOCKED)?;
    let cache = Cache::open(cache)?;
    let mut missing = std::collections::BTreeSet::new();
    let mut remaining = 768 * 1024 * 1024;
    for (path, package) in packages {
        if package["optional"] == true || package["inBundle"] == true || path.is_empty() {
            continue;
        }
        let Some((_, name)) = path.rsplit_once("node_modules/") else {
            continue;
        };
        let Some(version) = package["version"].as_str() else {
            continue;
        };
        let part = |s: &str| {
            !s.is_empty()
                && s.as_bytes()[0].is_ascii_alphanumeric()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        let leaf = match name.strip_prefix('@').and_then(|s| s.split_once('/')) {
            Some((scope, leaf)) if part(scope) && part(leaf) => leaf,
            None if part(name) => name,
            _ => continue,
        };
        if name.len() > 214
            || version.len() > 128
            || Version::parse(version).is_err()
            || package["resolved"]
                != format!("https://registry.npmjs.org/{name}/-/{leaf}-{version}.tgz")
        {
            continue;
        }
        let Some(sri) = package["integrity"].as_str() else {
            continue;
        };
        if !cache.available(sri, &mut remaining)? {
            missing.insert(format!("{name}@{version}"));
            if missing.len() == 10 {
                break;
            }
        }
    }
    Ok(missing.into_iter().collect())
}

const EDGES: [&str; 4] = [
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "devDependencies",
];
const BLOCKED: &str = "npm の版指定、overrides または依存経路のため単独更新できません。";

fn stable(text: &str) -> Option<Version> {
    Version::parse(text)
        .ok()
        .filter(|v| v.pre.is_empty() && v.build.is_empty())
}

fn constraints(
    manifest: &Value,
    lock: &Value,
    name: &str,
    current: &str,
) -> Result<Vec<VersionReq>, String> {
    let packages = lock["packages"].as_object().ok_or(BLOCKED)?;
    let target = &lock["packages"][format!("node_modules/{name}")];
    // package-lock v2 can have a second legacy dependency tree. Never edit just one.
    if !manifest.is_object()
        || manifest.get("workspaces").is_some()
        || lock.get("dependencies").is_some()
        || target["version"] != current
        || target["hasInstallScript"] == true
        || packages
            .keys()
            .filter(|p| p.rsplit("node_modules/").next() == Some(name))
            .count()
            != 1
        || EDGES.iter().any(|k| manifest[k] != lock["packages"][""][k])
    {
        return Err(BLOCKED.into());
    }
    if let Some(overrides) = manifest.get("overrides") {
        for (package, version) in overrides.as_object().ok_or(BLOCKED)? {
            // Scoped, nested and version-qualified selectors need npm's full override rules.
            if package == name
                || package.trim_start_matches('@').contains('@')
                || version.as_str().and_then(stable).is_none()
            {
                return Err(BLOCKED.into());
            }
        }
    }
    let mut requirements = Vec::new();
    for (path, parent) in packages {
        for field in EDGES {
            if field == "devDependencies" && !path.is_empty() {
                continue;
            }
            let Some(spec) = parent[field].get(name) else {
                continue;
            };
            let spec = spec.as_str().ok_or(BLOCKED)?;
            // Exact npm pins are not Cargo-style caret requirements.
            if stable(spec).is_some() {
                return Err(
                    "npm の版が固定されています。マニフェストの変更を伴う更新は保留します。".into(),
                );
            }
            if spec != "*" && spec.strip_prefix(['^', '~']).and_then(stable).is_none() {
                return Err(BLOCKED.into());
            }
            let req = VersionReq::parse(spec).map_err(|_| BLOCKED)?;
            if !stable(current).is_some_and(|v| req.matches(&v)) {
                return Err(BLOCKED.into());
            }
            requirements.push(req);
        }
    }
    if requirements.is_empty() {
        return Err(BLOCKED.into());
    }
    Ok(requirements)
}

fn install_risk(meta: &Value) -> bool {
    meta.get("hasInstallScript").is_some_and(|v| v != false)
        || meta.get("scripts").is_some_and(|v| !v.is_object())
        || ["preinstall", "install", "postinstall"]
            .iter()
            .any(|k| meta["scripts"].get(k).is_some())
        || [
            "bundleDependencies",
            "bundledDependencies",
            "_hasShrinkwrap",
        ]
        .iter()
        .any(|k| meta.get(k).is_some_and(|v| v != false))
}

fn compatible(
    bytes: &[u8],
    name: &str,
    version: &str,
    original: &Value,
    record: &Value,
) -> Result<bool, String> {
    let files = unpack(bytes, "").map_err(|_| "npm アーカイブを安全に読み取れません。")?;
    let meta = read_json(
        &files
            .get("package.json")
            .ok_or("missing npm package.json")?
            .bytes,
    )?;
    if meta["name"] != name
        || meta["version"] != version
        || install_risk(&meta)
        || files.contains_key("binding.gyp")
        || files.contains_key("npm-shrinkwrap.json")
    {
        return Ok(false);
    }
    // The lock change is limited to version, resolved and integrity. Abbreviated
    // packuments can omit metadata, so always check the actual package.json.
    for field in [
        "dependencies",
        "peerDependencies",
        "peerDependenciesMeta",
        "optionalDependencies",
        "os",
        "cpu",
        "libc",
        "engines",
        "bin",
        "license",
    ] {
        if meta[field] != original[field] || record.get(field).is_some_and(|v| v != &meta[field]) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn candidates(
    cache: &Path,
    manifest: &[u8],
    lock: &[u8],
    name: &str,
    current: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let original = read_json(lock)?;
    let requirements = constraints(&read_json(manifest)?, &original, name, current)?;
    let base = stable(current).ok_or(BLOCKED)?;
    let cache = Cache::open(cache)?;
    let registry = cache.registry(name)?;
    let versions = registry["versions"]
        .as_object()
        .ok_or("npm の版一覧がありません。")?;
    if versions.len() > 8192 {
        return Err("npm の版一覧が上限を超えています。".into());
    }
    let mut order: Vec<_> = versions
        .keys()
        .filter_map(|v| stable(v))
        .filter(|v| v > &base && v.major == base.major && requirements.iter().all(|r| r.matches(v)))
        .collect();
    order.sort_unstable();
    let path = format!("node_modules/{name}");
    let mut result = Vec::new();
    let mut inspected = 0;
    for version in order {
        let version = version.to_string();
        let record = &versions[&version];
        if record.get("deprecated").is_some() || install_risk(record) {
            continue;
        }
        let one = json!({"name":name,"versions":{(version.as_str()):record}});
        let (url, integrity) = automatic::npm_dist(
            &serde_json::to_vec(&one).map_err(|_| BLOCKED)?,
            name,
            &version,
        )?;
        let Some(bytes) = cache.content(&integrity)? else {
            continue;
        };
        inspected += 1;
        if compatible(&bytes, name, &version, &original["packages"][&path], record)? {
            let mut candidate = original.clone();
            let entry = &mut candidate["packages"][&path];
            entry["version"] = json!(version);
            entry["resolved"] = json!(url);
            entry["integrity"] = json!(integrity);
            let data = serde_json::to_vec_pretty(&candidate).map_err(|_| BLOCKED)?;
            if data.len() as u64 > MAX_INPUT {
                return Err("npm lockfile exceeds size limit".into());
            }
            result.push((version, data));
        }
        if result.len() == 3 || inspected == 12 {
            break;
        }
    }
    Ok(result)
}
