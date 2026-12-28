//! Read only the public registry key and the exact content digests it references.
//! npm's HTTP metadata can include sensitive headers. Never emit the raw record.
use crate::{
    files::read_file,
    update::bundle::{Bundle, open_dir},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use concierge_core::{MAX_INPUT, read_json};
use rustix::fd::OwnedFd;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{fmt::Write, io, path::Path};

pub(super) struct Cache(OwnedFd);

pub(super) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 * bytes.len());
    for b in bytes {
        write!(out, "{b:02x}").expect("writing to string");
    }
    out
}

impl Cache {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        Bundle::open(path)
            .and_then(|root| open_dir(&root.0, "_cacache"))
            .map(Self)
            .map_err(|_| "npm キャッシュを読み取れません。".into())
    }

    fn blob(&self, dirs: &[&str], key: &str, limit: u64) -> io::Result<Vec<u8>> {
        let root = open_dir(&self.0, dirs[0])?;
        let root = dirs[1..]
            .iter()
            .try_fold(root, |fd, part| open_dir(&fd, part))?;
        let first = open_dir(&root, &key[..2])?;
        let second = open_dir(&first, &key[2..4])?;
        Ok(read_file(&second, &key[4..], limit, "npm cache entry too large")?.bytes)
    }

    pub(super) fn content(&self, integrity: &str) -> Result<Option<Vec<u8>>, String> {
        const BAD: &str = "npm キャッシュの SHA-512 が一致しません。";
        let hash = integrity
            .strip_prefix("sha512-")
            .and_then(|s| STANDARD.decode(s).ok())
            .filter(|b| b.len() == 64)
            .ok_or(BAD)?;
        let bytes = match self.blob(&["content-v2", "sha512"], &hex(&hash), MAX_INPUT) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("npm キャッシュのファイルまたは容量を確認してください。".into()),
        };
        if hash != Sha512::digest(&bytes).as_slice() {
            return Err(BAD.into());
        }
        Ok(Some(bytes))
    }

    /// Mirror the test runner's cache paths and size limits. Legacy SHA-1
    /// entries are checked for presence only. npm ci verifies the installed data.
    pub(super) fn available(&self, sri: &str, remaining: &mut u64) -> Result<bool, String> {
        for token in sri.split_ascii_whitespace() {
            let Some((algorithm, value)) = token.split_once('-') else {
                continue;
            };
            let length = match algorithm {
                "sha512" => 64,
                "sha384" => 48,
                "sha256" => 32,
                "sha1" => 20,
                _ => continue,
            };
            let Ok(hash) = STANDARD.decode(value.split('?').next().unwrap_or_default()) else {
                continue;
            };
            if hash.len() != length {
                continue;
            }
            let limit = (*remaining).min(128 * 1024 * 1024);
            let bytes = match self.blob(&["content-v2", algorithm], &hex(&hash), limit) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    return Err("npm キャッシュのファイルまたは容量を確認してください。".into());
                }
            };
            *remaining -= bytes.len() as u64;
            if !bytes.is_empty()
                && match algorithm {
                    "sha512" => hash == Sha512::digest(&bytes).as_slice(),
                    "sha384" => hash == Sha384::digest(&bytes).as_slice(),
                    "sha256" => hash == Sha256::digest(&bytes).as_slice(),
                    _ => true,
                }
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn registry(&self, name: &str) -> Result<Value, String> {
        const MISSING: &str = "npm キャッシュに公開レジストリのバージョン情報がありません。";
        const INVALID: &str = "npm キャッシュのレジストリ情報が不正です。";
        let url = format!("https://registry.npmjs.org/{}", name.replace('/', "%2f"));
        let key = format!("make-fetch-happen:request-cache:{url}");
        let hash = hex(&Sha256::digest(key.as_bytes()));
        let index = self.blob(&["index-v5"], &hash, 1024 * 1024).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                MISSING
            } else {
                INVALID
            }
        })?;
        // The last entry supersedes earlier ones, including tombstones.
        let line = index
            .rsplit(|b| *b == b'\n')
            .find(|l| !l.is_empty())
            .ok_or(MISSING)?;
        if line.get(40) != Some(&b'\t') || !line[..40].iter().all(u8::is_ascii_hexdigit) {
            return Err(INVALID.into());
        }
        let record = read_json(&line[41..])?;
        if record["key"] != key || record["metadata"]["url"] != url {
            return Err(INVALID.into());
        }
        let bytes = self
            .content(record["integrity"].as_str().ok_or(MISSING)?)?
            .ok_or(MISSING)?;
        if record["size"] != bytes.len() {
            return Err(INVALID.into());
        }
        let doc = read_json(&bytes)?;
        if doc["name"] != name {
            return Err(INVALID.into());
        }
        Ok(doc)
    }
}
