use super::*;
use concierge_core::update::runtime::javascript;
use serde_json::Value;

pub(super) fn payload(
    name: &str,
    pkg: &Package,
    files: &Files,
) -> Result<BTreeMap<String, String>, String> {
    let prefix = format!("{}/", pkg.path);
    let manifest = files
        .get(&format!("{prefix}package.json"))
        .ok_or("missing traced npm manifest")?;
    let meta: Value =
        serde_json::from_slice(&manifest.bytes).map_err(|_| "invalid traced manifest")?;
    if meta["name"] != name || meta["version"] != pkg.version {
        return Err("traced npm identity differs".into());
    }
    Ok(files
        .iter()
        .filter_map(|(path, f)| {
            let relative = path.strip_prefix(&prefix)?;
            (!relative.starts_with("node_modules/")).then(|| (relative.into(), digest(&f.bytes)))
        })
        .collect())
}

pub(super) fn measure(
    raw: &[u8],
    packages: &mut BTreeMap<String, Package>,
    files: &Files,
) -> Result<(), String> {
    let data: Value = serde_json::from_slice(raw).map_err(|_| "invalid V8 coverage")?;
    let mut coverage = BTreeMap::<&str, (u64, u64)>::new();
    for script in data["result"].as_array().ok_or("missing V8 scripts")? {
        let Some(path) = script["url"]
            .as_str()
            .and_then(|s| s.strip_prefix("file:///app/"))
        else {
            continue;
        };
        if !javascript(path) || !files.contains_key(path) {
            continue;
        }
        let counts = coverage.entry(path).or_default();
        for f in script["functions"]
            .as_array()
            .ok_or("missing V8 functions")?
        {
            let range = &f["ranges"][0];
            let from = range["startOffset"].as_u64().ok_or("invalid V8 start")?;
            let to = range["endOffset"].as_u64().ok_or("invalid V8 end")?;
            let hit = range["count"].as_u64().ok_or("invalid V8 counter")?;
            if to > from {
                counts.0 += 1;
                counts.1 += u64::from(hit > 0);
            }
        }
    }
    if coverage.get("server.js").is_none_or(|(_, hits)| *hits == 0) {
        return Err("V8 did not observe the standalone entrypoint".into());
    }
    for (name, pkg) in packages {
        for (file, sha256) in payload(name, pkg, files)? {
            let path = format!("{}/{file}", pkg.path);
            let (total, hit) = coverage.get(path.as_str()).copied().unwrap_or_default();
            pkg.files.insert(
                file,
                Counts {
                    sha256: Some(sha256),
                    total,
                    hit,
                },
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::Input;
    use serde_json::json;

    fn file(bytes: &[u8]) -> Input {
        Input {
            mode: 0o644,
            bytes: bytes.into(),
        }
    }
    fn script(url: &str, count: u64) -> Value {
        json!({"url":url,"functions":[{"ranges":[{"startOffset":0,"endOffset":1,"count":count}]}]})
    }

    #[test]
    fn exact_path_and_manifest_required_for_traced_payload() {
        let prefix = "node_modules/parent/node_modules/child";
        let entry = "file:///app/server.js";
        let direct = "file:///app/node_modules/child/index.js";
        let nested = format!("file:///app/{prefix}/index.js");
        let files = Files::from([
            ("server.js".into(), file(b"s")),
            ("node_modules/child/index.js".into(), file(b"a")),
            (
                format!("{prefix}/package.json"),
                file(br#"{"name":"child","version":"2.0.0"}"#),
            ),
            (format!("{prefix}/index.js"), file(b"b")),
            (format!("{prefix}/node_modules/sub/index.js"), file(b"c")),
        ]);
        let mut pkgs = BTreeMap::from([(
            "child".into(),
            Package {
                path: prefix.into(),
                version: "2.0.0".into(),
                files: BTreeMap::new(),
            },
        )]);
        for count in [0, 1] {
            let report = json!({"result":[script(entry,1),script(direct,1),script(&nested,count)]});
            measure(report.to_string().as_bytes(), &mut pkgs, &files).unwrap();
            let matched = &pkgs["child"].files;
            assert_eq!(matched.len(), 2);
            assert_eq!(matched["index.js"].hit, count);
            assert_eq!(matched["index.js"].sha256, Some(digest(b"b")));
        }
        assert!(measure(br#"{"result":[]}"#, &mut pkgs, &files).is_err());
        pkgs.get_mut("child").unwrap().version = "1.0.0".into();
        assert!(payload("child", &pkgs["child"], &files).is_err());
    }
}
