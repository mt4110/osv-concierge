//! Import the exact release lists from a reviewed local curl.se/docs/vuln.json snapshot.
//! No elapsed-time inference from file mtimes. Only the operator supplies the review time.
use concierge_core::{MAX_INPUT, digest::digest, read_json};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Write},
};

fn read(path: &str) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    let file = File::open(path).map_err(|_| "input unavailable")?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_INPUT)
    {
        return Err("invalid input");
    }
    file.take(MAX_INPUT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read failed")?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err("input too large");
    }
    Ok(bytes)
}

fn import(source: &[u8]) -> Result<Vec<Value>, &'static str> {
    let invalid = "not a curl advisory snapshot with explicit release lists";
    let raw = read_json(source).map_err(|_| invalid)?;
    let entries = raw
        .as_array()
        .filter(|entries| !entries.is_empty())
        .ok_or(invalid)?;
    let mut seen = BTreeSet::new();
    let mut rules = Vec::new();
    for item in entries {
        let id = item["aliases"][0]
            .as_str()
            .filter(|id| id.starts_with("CVE-"))
            .ok_or(invalid)?;
        if item["database_specific"]["package"] != "curl"
            || item["id"] != format!("CURL-{id}")
            || !item["withdrawn"].is_null()
            || !seen.insert(id)
            || item["affected"].as_array().is_none_or(|v| v.len() != 1)
        {
            return Err(invalid);
        }
        let versions = item["affected"][0]["versions"]
            .as_array()
            .filter(|list| !list.is_empty() && list.iter().all(Value::is_string))
            .ok_or(invalid)?;
        rules.push(json!({"id":id,"package":"curl","versions":versions}));
    }
    Ok(rules)
}
fn main() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [source, at, out, extra @ ..] = args.as_slice() else {
        return Err(
            "usage: nix_curl_db VULN_JSON CHECKED_UNIX_SECONDS NEW_DB [REVIEWED_FIXES_JSON]",
        );
    };
    let at = at
        .parse::<u64>()
        .ok()
        .filter(|n| *n != 0)
        .ok_or("invalid review time")?;
    let source = read(source)?;
    let rules = import(&source)?;
    let fixes = match extra {
        [] => json!([]),
        [path] => read_json(&read(path)?)
            .ok()
            .filter(Value::is_array)
            .ok_or("expected reviewed fix array")?,
        _ => return Err("too many arguments"),
    };
    let db=json!({"schema":1,"checked_at":at,"source_sha256":digest(&source),"advisories":rules,"fixes":fixes}).to_string();
    File::create_new(out)
        .and_then(|mut f| f.write_all(db.as_bytes()))
        .map_err(|_| "cannot write new DB")?;
    println!("{}", digest(db.as_bytes()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imports_only_explicit_affected_versions_and_rejects_duplicates() {
        let entry = json!({"id":"CURL-CVE-2026-12345","aliases":["CVE-2026-12345"],"database_specific":{"package":"curl"},"affected":[{"versions":["8.1.0","8.3.0"]}]});
        let result = import(json!([entry]).to_string().as_bytes()).unwrap();
        assert_eq!(result[0]["versions"], json!(["8.1.0", "8.3.0"]));
        assert!(import(json!([entry, entry]).to_string().as_bytes()).is_err());
        let mut bad = entry;
        bad["affected"][0]["versions"] = Value::Null;
        assert!(import(json!([bad]).to_string().as_bytes()).is_err());
    }
}
