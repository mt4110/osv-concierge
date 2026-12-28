//! Export only the npm content digests requested by the exact lockfile.
use crate::{
    files::{invalid, read_file},
    update::bundle::{Bundle, append, open_dir},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustix::fd::OwnedFd;
use serde_json::Value;
use std::{collections::BTreeSet, fmt::Write, fs::File, io, path::Path};

const CONTENT_LIMIT: u64 = 768 * 1024 * 1024;
const BLOB_LIMIT: u64 = 128 * 1024 * 1024;

pub(super) struct Cache(OwnedFd);

impl Cache {
    pub(super) fn open(dir: &Path) -> Result<Self, String> {
        let dir = Bundle::open(dir)
            .and_then(|root| open_dir(&root.0, "_cacache"))
            .and_then(|cache| open_dir(&cache, "content-v2"))
            .map_err(|e| format!("cannot open offline npm content cache: {e}"))?;
        Ok(Self(dir))
    }

    pub(super) fn append(&self, tar: &mut tar::Builder<File>, lock: &[u8]) -> io::Result<()> {
        let lock: Value =
            serde_json::from_slice(lock.strip_prefix(b"\xef\xbb\xbf").unwrap_or(lock))
                .map_err(|_| invalid("invalid npm lockfile"))?;
        let packages = lock["packages"]
            .as_object()
            .ok_or_else(|| invalid("missing npm packages"))?;
        let mut digests = BTreeSet::new();
        for (name, entry) in packages {
            if name.is_empty() {
                continue;
            }
            let integrity = entry["integrity"]
                .as_str()
                .ok_or_else(|| invalid("missing npm integrity"))?;
            let mut found = false;
            for (algorithm, hex) in integrity
                .split_ascii_whitespace()
                .filter_map(content_digest)
            {
                digests.insert((algorithm, hex));
                found = true;
            }
            if !found {
                return Err(invalid("unsupported npm integrity format"));
            }
        }

        let mut remaining = CONTENT_LIMIT;
        for (algorithm, hex) in digests {
            let (first, rest) = hex.split_at(2);
            let (second, name) = rest.split_at(2);
            let result = open_dir(&self.0, algorithm)
                .and_then(|dir| open_dir(&dir, first))
                .and_then(|dir| open_dir(&dir, second))
                .and_then(|dir| {
                    read_file(
                        &dir,
                        name,
                        remaining.min(BLOB_LIMIT),
                        "npm cache archive exceeds limit",
                    )
                });
            let data = match result {
                Ok(data) => data,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            remaining -= data.bytes.len() as u64;
            let target = Path::new("npm-cache/_cacache/content-v2")
                .join(algorithm)
                .join(first)
                .join(second)
                .join(name);
            append(tar, &target, &data.bytes, 0o644)?;
        }
        Ok(())
    }
}

fn content_digest(spec: &str) -> Option<(&str, String)> {
    let (algorithm, value) = spec.split_once('-')?;
    let length = match algorithm {
        "sha512" => 64,
        "sha384" => 48,
        "sha256" => 32,
        "sha1" => 20,
        _ => return None,
    };
    let bytes = STANDARD.decode(value.split('?').next()?).ok()?;
    if bytes.len() != length {
        return None;
    }
    let mut hex = String::with_capacity(length * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("write to string");
    }
    Some((algorithm, hex))
}
