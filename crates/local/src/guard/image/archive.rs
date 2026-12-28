//! Identify exactly one Docker-save image. Never extract its files.
use super::{Issue, Result, input::Frozen};
use concierge_core::{
    digest::{artifact_id, digest, valid_digest},
    guard::{image::Identity, paths},
    read_json,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const BAD: Issue = Issue::Error("image_archive_invalid");
const UNSUPPORTED: Issue = Issue::Missing("unsupported_image_archive");
const JSON_LIMIT: u64 = 1024 * 1024;

pub(super) struct Saved {
    pub identity: Identity,
    pub architecture: &'static str,
    pub diff_ids: Vec<String>,
    pub config: Value,
    pub layers: Vec<Entry>,
}

#[derive(Clone, Copy)]
pub(super) struct Entry {
    offset: u64,
    len: u64,
}
impl Entry {
    pub(super) fn reader(self, file: &mut File) -> Result<std::io::Take<&mut File>> {
        file.seek(SeekFrom::Start(self.offset)).map_err(|_| BAD)?;
        Ok(file.take(self.len))
    }
    fn json(self, file: &mut File) -> Result<(Value, String)> {
        if self.len > JSON_LIMIT {
            return Err(BAD);
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        self.reader(file)?
            .read_to_end(&mut bytes)
            .map_err(|_| BAD)?;
        if bytes.len() as u64 != self.len {
            return Err(BAD);
        }
        Ok((read_json(&bytes).map_err(|_| BAD)?, digest(&bytes)))
    }
    fn digest(self, file: &mut File) -> Result<String> {
        let mut hash = Sha256::new();
        let mut reader = self.reader(file)?;
        let mut buf = vec![0; 128 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(|_| BAD)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        if reader.limit() != 0 {
            return Err(BAD);
        }
        Ok(artifact_id(&hash.finalize().into()))
    }
}

fn name(raw: &[u8]) -> Result<&str> {
    let path = std::str::from_utf8(raw).map_err(|_| BAD)?;
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.len() > 256
        || paths::private(path.as_bytes())
        || path.split('/').any(|part| {
            matches!(part, "" | "." | "..")
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
    {
        return Err(BAD);
    }
    Ok(path)
}

pub(super) fn identify(frozen: &Frozen) -> Result<Saved> {
    let mut file = frozen.read()?;
    let bytes = file.metadata().map_err(|_| BAD)?.len();
    let mut tar = tar::Archive::new(&mut file);
    let mut files = BTreeMap::new();
    let mut unique = BTreeSet::new();
    for entry in tar.entries_with_seek().map_err(|_| BAD)?.raw(true) {
        let entry = entry.map_err(|_| BAD)?;
        let path = name(&entry.path_bytes())?.to_owned();
        if unique.len() >= 1024 || !unique.insert(path.clone()) {
            return Err(BAD);
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() && entry.size() == 0 {
            continue;
        }
        if !kind.is_file() {
            return Err(BAD);
        }
        let offset = entry.raw_file_position();
        let len = entry.size();
        if offset.checked_add(len).is_none_or(|end| end > bytes) {
            return Err(BAD);
        }
        files.insert(path, Entry { offset, len });
    }
    let manifest = files
        .get("manifest.json")
        .ok_or(UNSUPPORTED)?
        .json(&mut file)?
        .0;
    let [manifest] = manifest.as_array().ok_or(BAD)?.as_slice() else {
        return Err(Issue::Missing("image_multiplatform"));
    };
    let config_path = manifest["Config"].as_str().ok_or(BAD)?;
    let (config, config_sha256) = files.get(config_path).ok_or(BAD)?.json(&mut file)?;
    let expected = if let Some(hash) = config_path.strip_prefix("blobs/sha256/") {
        hash
    } else {
        config_path.strip_suffix(".json").ok_or(BAD)?
    };
    if expected != &config_sha256[7..] {
        return Err(BAD);
    }
    let architecture = match config["architecture"].as_str() {
        Some("arm64") => "arm64",
        Some("amd64") => "amd64",
        _ => return Err(Issue::Missing("image_unsupported_platform")),
    };
    if config["os"] != "linux" {
        return Err(Issue::Missing("image_unsupported_platform"));
    }
    let layers = manifest["Layers"].as_array().ok_or(BAD)?;
    let diffs = config["rootfs"]["diff_ids"].as_array().ok_or(BAD)?;
    if config["rootfs"]["type"] != "layers" || layers.len() != diffs.len() || layers.len() > 128 {
        return Err(BAD);
    }
    let mut diff_ids = Vec::with_capacity(diffs.len());
    let mut verified = BTreeMap::new();
    for (layer, id) in layers.iter().zip(diffs) {
        let layer = layer.as_str().ok_or(BAD)?;
        let id = id.as_str().filter(|s| valid_digest(s)).ok_or(BAD)?;
        let expected = layer.strip_prefix("blobs/sha256/").unwrap_or(&id[7..]);
        let digest = match verified.entry(layer) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(files.get(layer).ok_or(BAD)?.digest(&mut file)?)
            }
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
        };
        if &digest[7..] != expected {
            return Err(BAD);
        }
        diff_ids.push(id.to_owned());
    }
    let platform = if architecture == "arm64" {
        "linux/arm64"
    } else {
        "linux/amd64"
    };
    Ok(Saved {
        identity: Identity {
            archive_sha256: frozen.digest(),
            config_sha256,
            platform,
        },
        architecture,
        diff_ids,
        config,
        layers: layers
            .iter()
            .map(|layer| files[layer.as_str().expect("verified layer")])
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(os: &str, arch: &str, copies: usize, layer_file: &[u8]) -> Result<Saved> {
        let work = tempfile::tempdir().unwrap();
        let mut archive = tar::Builder::new(File::create(work.path().join("source")).unwrap());
        let id = digest(b"fixture layer");
        let config =
            json!({"architecture":arch,"os":os,"rootfs":{"type":"layers","diff_ids":[id]}});
        let config = config.to_string();
        let filename = format!("{}.json", &digest(config.as_bytes())[7..]);
        let manifest = json!(vec![
            json!({"Config":filename,"Layers":["fixture/layer.tar"]});
            copies
        ])
        .to_string();
        for (name, bytes) in [
            ("manifest.json", manifest.as_bytes()),
            (filename.as_str(), config.as_bytes()),
            ("fixture/layer.tar", layer_file),
        ] {
            let mut header = tar::Header::new_ustar();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o400);
            archive.append_data(&mut header, name, bytes).unwrap();
        }
        archive.finish().unwrap();
        let frozen = Frozen::create(
            &work.path().join("source"),
            work.path().join("copy"),
            64 * 1024,
            "image_archive_invalid",
        )
        .unwrap();
        identify(&frozen)
    }

    #[test]
    fn reads_declared_platform_and_refuses_ambiguous_or_detached_layers() {
        assert_eq!(
            fixture("linux", "arm64", 1, b"fixture layer")
                .unwrap()
                .identity
                .platform,
            "linux/arm64"
        );
        assert_eq!(
            fixture("linux", "amd64", 1, b"fixture layer")
                .unwrap()
                .identity
                .platform,
            "linux/amd64"
        );
        assert!(matches!(
            fixture("linux", "arm64", 2, b"fixture layer"),
            Err(Issue::Missing("image_multiplatform"))
        ));
        assert!(matches!(
            fixture("windows", "amd64", 1, b"fixture layer"),
            Err(Issue::Missing("image_unsupported_platform"))
        ));
        assert!(matches!(
            fixture("linux", "arm64", 1, b"other layer"),
            Err(BAD)
        ));
    }
}
