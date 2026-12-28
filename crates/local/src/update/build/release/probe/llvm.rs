//! Decode untrusted profile bytes in the same filesystem/network sandbox as Cargo.
use super::super::host;
use super::*;
use serde_json::Value;
use std::{fs, path::Path};

pub(super) fn measure(
    raw: &[u8],
    packages: &mut BTreeMap<String, Package>,
    binary: &[u8],
) -> Result<String, String> {
    let tmp = host::workspace()?;
    let io = |e: std::io::Error| e.to_string();
    let root = tmp.path().canonicalize().map_err(io)?;
    fs::write(root.join("app"), binary).map_err(io)?;
    fs::write(root.join("run.profraw"), raw).map_err(io)?;
    let mut tools = String::new();
    let mut execute = |tool: &str, args: &[&str]| {
        let path = host::program(tool)?;
        tools.push_str(&digest(&fs::read(&path).map_err(io)?));
        let mut cmd = host::command(&path, &root, &root, &root)?;
        cmd.args(args);
        let out = limited(cmd, None, Duration::from_secs(40), 32 * 1024 * 1024)?;
        if out.code != Some(0) || out.failure.is_some() || !out.stderr.is_empty() {
            return Err(format!(
                "cannot decode coverage with {tool} (check LLVM version)"
            ));
        }
        Ok(out.stdout)
    };
    execute(
        "llvm-profdata",
        &["merge", "-sparse", "run.profraw", "-o", "run.profdata"],
    )?;
    let json = execute(
        "llvm-cov",
        &[
            "export",
            "-summary-only",
            "-instr-profile=run.profdata",
            "app",
        ],
    )?;
    parse(&json, packages)?;
    Ok(digest(tools.as_bytes()))
}

fn parse(json: &[u8], packages: &mut BTreeMap<String, Package>) -> Result<(), String> {
    let data: Value = serde_json::from_slice(json).map_err(|_| "invalid llvm-cov report")?;
    let unit = &data["data"][0];
    if data["type"] != "llvm.coverage.json.export"
        || unit["totals"]["regions"]["covered"].as_u64().unwrap_or(0) == 0
    {
        return Err("no LLVM execution evidence".into());
    }
    for file in unit["files"].as_array().ok_or("missing llvm-cov files")? {
        let path = file["filename"]
            .as_str()
            .ok_or("invalid LLVM source path")?;
        let Some(src) = path.strip_prefix("/concierge/registry/") else {
            continue;
        };
        for (name, pkg) in packages.iter_mut() {
            let Some(relative) = src.strip_prefix(&format!("{name}-{}/", pkg.version)) else {
                continue;
            };
            if Path::new(relative)
                .extension()
                .is_none_or(|ext| ext != "rs")
            {
                continue;
            }
            let r = &file["summary"]["regions"];
            let total = r["count"].as_u64().ok_or("missing LLVM regions")?;
            let hit = r["covered"].as_u64().ok_or("missing LLVM hits")?;
            if total > 0
                && pkg
                    .files
                    .insert(
                        relative.into(),
                        Counts {
                            sha256: None,
                            total,
                            hit,
                        },
                    )
                    .is_some()
            {
                return Err("ambiguous LLVM coverage path".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ignores_other_versions_and_similar_paths() {
        let mut pkgs = BTreeMap::from([(
            "foo".into(),
            Package {
                version: "1.0.0".into(),
                path: "foo".into(),
                files: BTreeMap::new(),
            },
        )]);
        let file =
            |s: &str, n: u64| json!({"filename":s,"summary":{"regions":{"count":5,"covered":n}}});
        let data = json!({"type":"llvm.coverage.json.export","data":[{"totals":{"regions":{"covered":8}},"files":[
            file("/concierge/registry/foo-1.0.0/src/main.rs",0),
            file("/concierge/registry/foo-1.0.1/src/lib.rs",2),
            file("/concierge/registry/foo-1.0.00/src/lib.rs",3),
            file("/other/concierge/registry/foo-1.0.0/src/lib.rs",3)
        ]}]});
        parse(data.to_string().as_bytes(), &mut pkgs).unwrap();
        assert_eq!(pkgs["foo"].files.len(), 1);
        assert_eq!(pkgs["foo"].files["src/main.rs"].hit, 0);
        assert!(parse(br#"{"data":[]}"#, &mut pkgs).is_err());
    }
}
