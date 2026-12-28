//! Decode only the offline, Nix-only Syft and Grype pair produced by the collector.
use super::super::utc;
use base64::{Engine, engine::general_purpose::STANDARD};
use concierge_core::{
    digest::valid_digest,
    guard::{
        Outcome,
        nixos::anchore::{GRYPE, Package, SYFT, Scan},
    },
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn nar(hash: &str) -> Option<String> {
    let raw = hash.strip_prefix("sha256:")?;
    if !valid_digest(hash) {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (i, n) in bytes.iter_mut().enumerate() {
        *n = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(format!("sha256-{}", STANDARD.encode(bytes)))
}

fn token(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| {
        !s.is_empty()
            && s.len() <= 211
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+._?=-".contains(&c))
    })
}

fn cve(id: &str) -> bool {
    let Some((year, number)) = id.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    year.len() == 4
        && number.len() >= 4
        && year
            .bytes()
            .chain(number.bytes())
            .all(|b| b.is_ascii_digit())
}

fn validate(s: &Value, g: &Value, pin: &str) -> bool {
    let target = format!("nix-{}", &pin[7..]);
    let config = &g["descriptor"]["configuration"];
    let status = &g["descriptor"]["db"]["status"];
    s["descriptor"]["name"] == "syft"
        && s["descriptor"]["version"] == SYFT
        && s["descriptor"]["configuration"]["catalogers"]["used"]
            == serde_json::json!(["nix-cataloger"])
        && s["source"]["type"] == "directory"
        && s["source"]["name"] == target
        && s["source"]["metadata"]["path"] == target
        && g["source"]["type"] == "directory"
        && g["source"]["target"] == target
        && g["descriptor"]["name"] == "grype"
        && g["descriptor"]["version"] == GRYPE
        && status["schemaVersion"] == "v6.1.11"
        && status["valid"] == true
        && status["from"] == "manual import"
        && config["db"]["auto-update"] == false
        && config["db"]["validate-by-hash-on-start"] == true
        && config["db"]["validate-age"] == true
        && config["check-for-app-update"] == false
        && config["externalSources"]["enable"] == false
        && config["match"]["stock"]["using-cpes"] == true
        && config["only-fixed"] == false
        && config["only-notfixed"] == false
        && ["exclude", "vex-documents"]
            .iter()
            .all(|k| config[*k].as_array().is_some_and(Vec::is_empty))
        && config["ignore"].as_array().is_some_and(|list| {
            list.iter()
                .all(|item| matches!(item["package"]["type"].as_str(), Some("deb" | "rpm")))
        })
        && (g.get("ignoredMatches").is_none()
            || g["ignoredMatches"].as_array().is_some_and(Vec::is_empty))
}

fn decode(v: &Value) -> Option<Scan> {
    let pin = v["closure_sha256"].as_str().filter(|s| valid_digest(s))?;
    let archive = v["db_sha256"].as_str().filter(|s| valid_digest(s))?;
    let s = &v["syft"];
    let g = &v["grype"];
    if !validate(s, g, pin) {
        return None;
    }
    let built = utc::timestamp(g["descriptor"]["db"]["status"]["built"].as_str()?)?;
    let artifacts = s["artifacts"].as_array()?;
    let matches = g["matches"].as_array()?;
    if artifacts.is_empty() || artifacts.len() > 32768 || matches.len() > 16384 {
        return None;
    }
    let mut packages = Vec::new();
    let mut ids = BTreeMap::new();
    for a in artifacts {
        let meta = &a["metadata"];
        let path = meta["path"].as_str()?;
        let name = token(&a["name"])?;
        let version = token(&a["version"])?;
        let hash = meta["outputHash"].as_str()?;
        let nar = nar(hash)?;
        let (expected, qualifier) = match meta.get("output") {
            None | Some(Value::Null) => (format!("{name}-{version}"), String::new()),
            Some(o) => {
                let output = token(o)?;
                (
                    format!("{name}-{version}-{output}"),
                    format!("output={output}&"),
                )
            }
        };
        let purl = format!(
            "pkg:nix/{name}@{version}?{qualifier}outputhash=sha256%3A{}",
            &hash[7..]
        )
        .replace('+', "%2B");
        if a["type"] != "nix"
            || a["foundBy"] != "nix-cataloger"
            || a["metadataType"] != "nix-store-entry"
            || a["purl"] != purl
            || !a["locations"].as_array()?.iter().any(|l| l["path"] == path)
            || ids.insert(token(&a["id"])?, packages.len()).is_some()
        {
            return None;
        }
        let basename = path.strip_prefix("/nix/store/")?.split_once('-')?.1;
        packages.push(Package {
            path: path.into(),
            name: name.into(),
            version: version.into(),
            nar,
            version_exact: basename == expected,
            ids: BTreeSet::new(),
        });
    }
    for m in matches {
        let a = &m["artifact"];
        let i = *ids.get(token(&a["id"])?)?;
        let pkg = &mut packages[i];
        let id = token(&m["vulnerability"]["id"])?;
        let [detail] = m["matchDetails"].as_array()?.as_slice() else {
            return None;
        };
        if !cve(id)
            || m["vulnerability"]["namespace"] != "nvd:cpe"
            || detail["searchedBy"]["namespace"] != "nvd:cpe"
            || detail["type"] != "cpe-match"
            || detail["matcher"] != "stock-matcher"
            || detail["found"]["vulnerabilityID"] != id
            || detail["searchedBy"]["package"]["name"] != pkg.name
            || detail["searchedBy"]["package"]["version"] != pkg.version
            || ["name", "version", "type", "purl", "locations"]
                .iter()
                .any(|key| a[*key] != artifacts[i][*key])
            || !pkg.ids.insert(id.to_owned())
        {
            return None;
        }
    }
    Some(Scan {
        closure_sha256: pin.into(),
        archive_sha256: archive.into(),
        built,
        packages,
    })
}

pub(super) fn load(bytes: &[u8]) -> Result<Option<Scan>, Outcome> {
    let raw = concierge_core::read_json(bytes).map_err(|_| Outcome::Failed("nix_db_invalid"))?;
    if raw["schema"] != 2 {
        return Ok(None);
    }
    decode(&raw)
        .map(Some)
        .ok_or(Outcome::Failed("nix_anchore_invalid"))
}
