//! Single-crate proposals from the same offline crates.io store as RustReview.
//! Only inspect data here. Cargo resolves and tests with --frozen inside Docker.
use super::super::graph::inspect_crate;
use crate::update::bundle::{Bundle, open_dir};
use concierge_core::{digest::valid_digest, read_json, release::Kind, update::graph};
use rustix::fs::{self, AtFlags};
use semver::{Version, VersionReq};
use serde_json::Value;
use std::{collections::BTreeMap, env, path::PathBuf};

pub(super) mod export;
const STORE: &str = "index.crates.io-1949cf8c6b5b557f";
const BAD_INDEX: &str = "crates.io のローカル索引が不正か、未対応の形式です。";
const MISSING: &str = "Cargo の crates.io 索引またはアーカイブが手元にありません。";
const UNSUPPORTED: &str = "単一の crates.io 依存を Cargo.lock から特定できません。";
const MAX_ARCHIVES: usize = 12;

fn index_parts(name: &str) -> Result<Vec<&str>, String> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(UNSUPPORTED.into());
    }
    Ok(match name.len() {
        1 => vec!["1"],
        2 => vec!["2"],
        3 => vec!["3", &name[..1]],
        _ => vec![&name[..2], &name[2..4]],
    })
}

fn index_bytes(registry: &Bundle, name: &str) -> Result<Vec<u8>, String> {
    let key = name.to_ascii_lowercase();
    let mut dir = open_dir(&registry.0, "index")
        .and_then(|d| open_dir(&d, STORE))
        .and_then(|d| open_dir(&d, ".cache"))
        .map_err(|_| MISSING)?;
    for part in index_parts(&key)? {
        dir = open_dir(&dir, part).map_err(|_| MISSING)?;
    }
    Bundle(dir).read(&key).map_err(|_| MISSING.into())
}

// Cargo's private sparse cache v3: schema (LE u32), validator, then NUL-separated
// version/JSON pairs. Never search raw cache bytes for a checksum substring.
fn records(bytes: &[u8]) -> Result<BTreeMap<Version, &[u8]>, String> {
    let [3, 1 | 2, 0, 0, 0, body @ ..] = bytes else {
        return Err(BAD_INDEX.into());
    };
    let mut fields = body.strip_suffix(&[0]).ok_or(BAD_INDEX)?.split(|b| *b == 0);
    fields.next().filter(|v| !v.is_empty()).ok_or(BAD_INDEX)?;
    let mut map = BTreeMap::new();
    while let Some(field) = fields.next() {
        let version = std::str::from_utf8(field)
            .ok()
            .and_then(|s| Version::parse(s).ok())
            .ok_or(BAD_INDEX)?;
        let data = fields.next().filter(|v| !v.is_empty()).ok_or(BAD_INDEX)?;
        if map.len() >= 4096 || map.insert(version, data).is_some() {
            return Err(BAD_INDEX.into());
        }
    }
    Ok(map)
}

struct Release {
    checksum: String,
    yanked: bool,
    deps: Vec<Value>,
}

fn release(raw: &[u8], name: &str, version: &str) -> Result<Release, String> {
    let mut value = read_json(raw).map_err(|_| BAD_INDEX)?;
    if value["name"] != name
        || value["vers"] != version
        || value
            .get("v")
            .is_some_and(|s| !matches!(s.as_u64(), Some(1 | 2)))
    {
        return Err(BAD_INDEX.into());
    }
    let checksum = value["cksum"]
        .as_str()
        .filter(|s| valid_digest(&format!("sha256:{s}")))
        .ok_or(BAD_INDEX)?
        .into();
    let yanked = value["yanked"].as_bool().ok_or(BAD_INDEX)?;
    let deps = value["deps"]
        .as_array_mut()
        .ok_or(BAD_INDEX)?
        .iter_mut()
        .filter(|dep| dep["kind"] != "dev")
        .map(Value::take)
        .collect();
    Ok(Release {
        checksum,
        yanked,
        deps,
    })
}

fn updated(
    lock: &[u8],
    name: &str,
    current: &str,
    checksum: &str,
    next: &str,
    new_checksum: &str,
) -> Result<Vec<u8>, String> {
    // Restrict edits to a unique, standard Cargo-generated package header.
    let text = std::str::from_utf8(lock).map_err(|_| UNSUPPORTED)?;
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let header = |version: &str, hash: &str| {
        format!(
            "{nl}[[package]]{nl}name = \"{name}\"{nl}version = \"{version}\"{nl}source = \"registry+https://github.com/rust-lang/crates.io-index\"{nl}checksum = \"{hash}\""
        )
    };
    let before = header(current, checksum);
    if text.matches(&before).count() != 1 {
        return Err(UNSUPPORTED.into());
    }
    let output = text
        .replacen(&before, &header(next, new_checksum), 1)
        .into_bytes();
    let diff = graph::compare(Kind::Rust, lock, &output, &[name.into()])?;
    let [change] = diff.changes.as_slice() else {
        return Err(UNSUPPORTED.into());
    };
    if !diff.blockers.is_empty()
        || change.package != name
        || change.after.as_deref() != Some(next)
        || !change.added_edges.is_empty()
        || !change.removed_edges.is_empty()
    {
        return Err(UNSUPPORTED.into());
    }
    Ok(output)
}

fn registry() -> Result<Bundle, String> {
    let home = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".cargo")))
        .filter(|p| p.is_absolute())
        .ok_or(MISSING)?;
    Bundle::open(&home.join("registry")).map_err(|_| MISSING.into())
}

pub(super) fn candidates(
    lock: &[u8],
    name: &str,
    current: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let registry = registry()?;
    let bytes = index_bytes(&registry, name)?;
    let cache = open_dir(&registry.0, "cache")
        .and_then(|d| open_dir(&d, STORE))
        .map_err(|_| MISSING)?;
    let cache = Bundle(cache);
    propose(lock, name, current, &bytes, |version, checksum| {
        let filename = format!("{name}-{version}.crate");
        match fs::statat(&cache.0, filename.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(_) => Err(MISSING.into()),
            Ok(_) => inspect_crate(&cache, name, version, checksum).map(Some),
        }
    })
}

fn propose(
    lock: &[u8],
    name: &str,
    current: &str,
    bytes: &[u8],
    inspect: impl Fn(&str, &str) -> Result<Option<(bool, bool)>, String>,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let rows = records(bytes)?;
    let old = Version::parse(current).map_err(|_| UNSUPPORTED)?;
    if !old.pre.is_empty() || !old.build.is_empty() {
        return Err(UNSUPPORTED.into());
    }
    let allowed = VersionReq::parse(&format!("^{current}")).map_err(|_| UNSUPPORTED)?;
    let base = release(rows.get(&old).ok_or(MISSING)?, name, current)?;
    let installed = graph::installed(lock, Kind::Rust, &[name.into()])?;
    if !installed
        .get(name)
        .is_some_and(|(v, _, hash)| v == current && hash == &base.checksum)
    {
        return Err(UNSUPPORTED.into());
    }
    let (build, proc_macro) = inspect(current, &base.checksum)?.ok_or(MISSING)?;
    let mut result = Vec::new();
    let mut inspected = 0;
    for (version, raw) in rows {
        // Bound archive decompression even when every newer release adds hooks.
        if inspected == MAX_ARCHIVES || result.len() == 3 {
            break;
        }
        if version <= old || !version.build.is_empty() || !allowed.matches(&version) {
            continue;
        }
        let next = version.to_string();
        let candidate = release(raw, name, &next)?;
        if candidate.yanked || candidate.deps != base.deps {
            continue;
        }
        let Some((new_build, new_macro)) = inspect(&next, &candidate.checksum)? else {
            continue;
        };
        inspected += 1;
        if (new_build && !build) || (new_macro && !proc_macro) {
            continue;
        }
        let proposed = updated(
            lock,
            name,
            current,
            &base.checksum,
            &next,
            &candidate.checksum,
        )?;
        result.push((next, proposed));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const CHECKSUM: &str = "92ecc6618181def0457392ccd0ee51198e065e016d1d527a7ac1b6dc7c1f09d2";
    const BASE: &[u8] =
        include_bytes!("../../../../../../../tests/fixtures/remediation/source/Cargo.lock");

    fn sparse(versions: &[&str]) -> Vec<u8> {
        let mut bytes = b"\x03\x02\x00\x00\x00etag: local\x00".to_vec();
        for &v in versions {
            let deps = if v == "1.0.20" {
                json!([{"name":"new","kind":"normal"}])
            } else {
                json!([])
            };
            let record = json!({"name":"itoa","vers":v,"yanked":v=="1.0.18","deps":deps,
                "cksum":if v=="1.0.17"{CHECKSUM.to_owned()}else{"b".repeat(64)}});
            bytes.extend(format!("{v}\0{record}\0").as_bytes());
        }
        bytes
    }

    #[test]
    fn only_cached_stable_compatible_updates_without_new_dependencies_or_executable_hooks() {
        let index = sparse(&[
            "1.0.17",
            "1.0.18",
            "1.0.19",
            "1.0.20",
            "1.0.21",
            "1.0.22",
            "1.0.23",
            "1.0.24-rc.1",
            "1.0.25+bundled",
            "2.0.0",
            "1.0.35",
            "1.0.34",
            "1.0.33",
        ]);
        let proposals = propose(BASE, "itoa", "1.0.17", &index, |v, hash| {
            if v == "1.0.17" {
                assert_eq!(hash, CHECKSUM)
            } else {
                assert_eq!(hash, "b".repeat(64))
            }
            Ok(match v {
                "1.0.21" => Some((true, false)),
                "1.0.22" => Some((false, true)),
                "1.0.23" => None,
                "1.0.17" | "1.0.19" | "1.0.33" | "1.0.34" => Some((false, false)),
                _ => panic!("unexpected archive {v}"),
            })
        })
        .unwrap();
        assert_eq!(
            proposals
                .iter()
                .map(|(v, _)| v.as_str())
                .collect::<Vec<_>>(),
            ["1.0.19", "1.0.33", "1.0.34"]
        );
        let expected = std::str::from_utf8(BASE)
            .unwrap()
            .replace("1.0.17", "1.0.19")
            .replace(CHECKSUM, &"b".repeat(64));
        assert_eq!(proposals[0].1, expected.as_bytes());
    }

    #[test]
    fn stops_after_bounded_archive_reads_for_blocked_updates() {
        let names: Vec<_> = (17..50).map(|patch| format!("1.0.{patch}")).collect();
        let data = sparse(&names.iter().map(String::as_str).collect::<Vec<_>>());
        let count = std::cell::Cell::new(0);
        let proposed = propose(BASE, "itoa", "1.0.17", &data, |v, _| {
            count.set(count.get() + 1);
            Ok(Some((false, v != "1.0.17")))
        })
        .unwrap();
        assert!(proposed.is_empty());
        assert_eq!(count.get(), 1 + MAX_ARCHIVES);
    }

    #[test]
    fn damaged_cache_ambiguous_or_mismatched_coordinates_are_rejected() {
        assert!(records(&sparse(&["1.0.17", "1.0.17"])).is_err());
        let mut index = sparse(&["1.0.17", "1.0.19"]);
        let failed = propose(BASE, "itoa", "1.0.17", &index, |v, _| {
            if v == "1.0.17" {
                Ok(Some((false, false)))
            } else {
                Err("checksum mismatch".into())
            }
        });
        assert_eq!(failed.unwrap_err(), "checksum mismatch");
        let row = records(&index).unwrap()[&Version::new(1, 0, 17)];
        assert!(release(row, "other", "1.0.17").is_err());
        assert!(release(row, "itoa", "1.0.18").is_err());
        index.pop();
        assert!(records(&index).is_err());
    }

    #[test]
    #[ignore = "requires a crates.io sparse cache and a known-good lockfile pair"]
    fn local_crates_reproduce_an_independently_resolved_lock() {
        let base = std::fs::read(env::var_os("CONCIERGE_TEST_CARGO_LOCK").unwrap()).unwrap();
        let expected = std::fs::read(env::var_os("CONCIERGE_TEST_CANDIDATE").unwrap()).unwrap();
        let name = env::var("CONCIERGE_TEST_CRATE").unwrap();
        let coordinates = graph::installed(&base, Kind::Rust, std::slice::from_ref(&name)).unwrap();
        let proposals = candidates(&base, &name, &coordinates[&name].0).unwrap();
        assert!(proposals.iter().any(|(_, bytes)| bytes == &expected));
    }
}
