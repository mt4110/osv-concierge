//! Preserve the notices shipped with the CLI's resolved dependencies.
//! Paths and Cargo IDs are local inputs only. Never include them in the archive.
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::Path,
    process::Command,
};

const INVALID: &str = "unexpected cargo metadata for osv-concierge";

pub(crate) fn collect(root: &Path, target: &str) -> Result<String, String> {
    let output = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .current_dir(root)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--offline",
            "--filter-platform",
            target,
        ])
        .output()
        .map_err(|_| "could not run cargo metadata")?;
    if !output.status.success() {
        return Err(
            "offline cargo metadata failed, check the target and locked dependencies".into(),
        );
    }
    let graph: Value = serde_json::from_slice(&output.stdout).map_err(|_| INVALID)?;
    let mut text = String::from(
        "osv-concierge third-party notices\n\nRust packages in the target dependency graph, including build dependencies.\n",
    );
    for package in dependencies(&graph)? {
        let name = package["name"].as_str().ok_or(INVALID)?;
        let version = package["version"].as_str().ok_or(INVALID)?;
        let license = package["license"]
            .as_str()
            .ok_or_else(|| format!("review the custom license for {name} {version}"))?;
        let dir = Path::new(package["manifest_path"].as_str().ok_or(INVALID)?)
            .parent()
            .ok_or(INVALID)?;
        text.push_str(&format!("\n=== {name} {version} ({license}) ===\n"));
        append_files(dir, &mut text)
            .map_err(|_| format!("missing or unreadable license material for {name} {version}"))?;
    }
    library_notices(&mut text)?;
    Ok(text)
}

// The standard library is linked into the binary but absent from Cargo metadata.
fn library_notices(text: &mut String) -> Result<(), String> {
    let compiler = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let sysroot = Command::new(compiler)
        .args(["--print", "sysroot"])
        .output()
        .map_err(|_| "could not locate the Rust toolchain")?;
    let path = std::str::from_utf8(&sysroot.stdout)
        .map_err(|_| "invalid Rust sysroot")?
        .trim();
    if !sysroot.status.success() || !Path::new(path).is_absolute() {
        return Err("invalid Rust sysroot".into());
    }
    let base = Path::new(path).join("share/doc");
    let docs = if base.join("rustc/COPYRIGHT-library.html").is_file() {
        base.join("rustc")
    } else {
        base.join("rust")
    };
    text.push_str("\n=== Rust Standard Library ===\n");
    for name in [
        "COPYRIGHT-library.html",
        "licenses/MIT.txt",
        "licenses/Apache-2.0.txt",
        "licenses/Unicode-3.0.txt",
        "licenses/LLVM-exception.txt",
        "licenses/BSD-2-Clause.txt",
    ] {
        let source = fs::read_to_string(docs.join(name)).map_err(|_| {
            format!(
                "Rust 配布用ツールチェーンの {} を確認してください。",
                docs.join(name).display()
            )
        })?;
        text.push_str(&format!("\n--- {name} ---\n{source}\n"));
    }
    Ok(())
}

// Workspace metadata also contains tests and unrelated tools. Walk from the CLI
// and retain a package if any edge to it participates in a non-dev build.
fn dependencies(graph: &Value) -> Result<Vec<&Value>, String> {
    let resolve = &graph["resolve"];
    let root = resolve["root"].as_str().ok_or(INVALID)?;
    let nodes = resolve["nodes"]
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .map(|node| Ok((node["id"].as_str().ok_or(INVALID)?, node)))
        .collect::<Result<BTreeMap<_, _>, &str>>()?;
    let mut queue = vec![root];
    let mut seen = BTreeSet::new();
    while let Some(id) = queue.pop() {
        if !seen.insert(id) {
            continue;
        }
        for dep in nodes.get(id).ok_or(INVALID)?["deps"]
            .as_array()
            .ok_or(INVALID)?
        {
            let kinds = dep["dep_kinds"]
                .as_array()
                .filter(|k| !k.is_empty())
                .ok_or(INVALID)?;
            if kinds.iter().any(|k| k["kind"] != "dev") {
                queue.push(dep["pkg"].as_str().ok_or(INVALID)?);
            }
        }
    }
    let workspace = graph["workspace_members"].as_array().ok_or(INVALID)?;
    let mut external = BTreeMap::new();
    for package in graph["packages"].as_array().ok_or(INVALID)? {
        let id = package["id"].as_str().ok_or(INVALID)?;
        if !seen.remove(id) {
            continue;
        }
        let name = package["name"].as_str().ok_or(INVALID)?;
        if root == id && name != "osv-concierge" {
            return Err(INVALID.into());
        }
        if workspace.contains(&package["id"]) {
            continue;
        }
        let key = (name, package["version"].as_str().ok_or(INVALID)?);
        if external.insert(key, package).is_some() {
            return Err(format!("multiple sources for {name}, review notices"));
        }
    }
    if !seen.is_empty() || external.is_empty() {
        return Err(INVALID.into());
    }
    Ok(external.into_values().collect())
}

fn append_files(dir: &Path, text: &mut String) -> std::io::Result<()> {
    use std::io::{Error, Read};
    let mut files = BTreeSet::new();
    let mut licensed = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let upper = name.to_ascii_uppercase();
        let stem = upper.split(['.', '-', '_']).next().unwrap_or_default();
        match stem {
            "LICENSE" | "LICENCE" | "COPYING" | "UNLICENSE" => licensed = true,
            "NOTICE" | "COPYRIGHT" => (),
            _ => continue,
        }
        if !entry.file_type()?.is_file() || name.chars().any(char::is_control) {
            return Err(Error::other("invalid notice file"));
        }
        files.insert(name);
    }
    if !licensed {
        return Err(Error::other("missing license"));
    }
    const LIMIT: u64 = 1024 * 1024;
    for name in files {
        let mut contents = String::new();
        fs::File::open(dir.join(&name))?
            .take(LIMIT + 1)
            .read_to_string(&mut contents)?;
        if contents.trim().is_empty() || contents.len() as u64 > LIMIT || contents.contains('\0') {
            return Err(Error::other("invalid notice contents"));
        }
        text.push_str(&format!("\n--- {name} ---\n"));
        text.push_str(&contents);
        if !contents.ends_with('\n') {
            text.push('\n');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn non_dev_closure_excludes_unrelated_workspace_members_and_sorts_packages() {
        let graph = json!({
            "workspace_members": ["app", "tool"],
            "packages": [
                {"id":"tool","name":"dist"},
                {"id":"app","name":"osv-concierge"},
                {"id":"z","name":"zulu","version":"1"},
                {"id":"a","name":"alfa","version":"2"}
            ],
            "resolve":{"root":"app","nodes":[
                {"id":"app","deps":[
                    {"pkg":"z","dep_kinds":[{"kind":"dev"},{"kind":null}]},
                    {"pkg":"tests","dep_kinds":[{"kind":"dev"}]}
                ]},
                {"id":"z","deps":[{"pkg":"a","dep_kinds":[{"kind":"build"}]}]},
                {"id":"a","deps":[]}
            ]}
        });
        let packages = dependencies(&graph).unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0]["name"], "alfa");
        assert_eq!(packages[1]["name"], "zulu");
    }
}
