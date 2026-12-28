//! Verify the pinned bytes without loading or running the images. Only accept the
//! single-manifest layouts produced by the built-in and Dockerfile builders.
use super::{layer::safe, oci::parse};
use crate::{
    files::Input,
    update::bundle::{Snapshot, archive_digest},
};
use concierge_core::{
    digest::{digest, valid_digest},
    update::proof::Expected,
};
use std::{collections::BTreeMap, io::Cursor, path::Path};

pub(super) fn entries(
    bytes: &[u8],
    limit: usize,
) -> Result<BTreeMap<String, (u32, &[u8])>, String> {
    let mut result = BTreeMap::new();
    let bad = || "invalid or ambiguous proof archive";
    let mut tar = tar::Archive::new(Cursor::new(bytes));
    for entry in tar.entries_with_seek().map_err(|_| bad())? {
        let entry = entry.map_err(|_| bad())?;
        if entry.header().entry_type().is_dir() {
            continue;
        }
        let path = entry
            .path()
            .map_err(|_| bad())?
            .to_str()
            .ok_or_else(bad)?
            .to_owned();
        if !entry.header().entry_type().is_file() || !safe(&path) || result.len() >= limit {
            return Err(bad().into());
        }
        let start = usize::try_from(entry.raw_file_position()).map_err(|_| bad())?;
        let len = usize::try_from(entry.size()).map_err(|_| bad())?;
        let content = bytes
            .get(start..start.checked_add(len).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        let mode = entry.header().mode().map_err(|_| bad())?;
        if result.insert(path, (mode, content)).is_some() {
            return Err(bad().into());
        }
    }
    Ok(result)
}

pub(super) fn built(file: std::fs::File, bytes: &[u8]) -> Result<super::oci::Built, String> {
    let files = entries(bytes, 262)?;
    let get = |path: &str| {
        files
            .get(path)
            .map(|(_, b)| *b)
            .ok_or("missing Dockerfile OCI object")
    };
    let read = |id: &str| -> Result<serde_json::Value, String> {
        if !valid_digest(id) {
            return Err("invalid Dockerfile image digest".into());
        }
        let raw = get(&format!("blobs/sha256/{}", &id[7..]))?;
        if digest(raw) != id {
            return Err("Dockerfile blob digest mismatch".into());
        }
        parse(raw)
    };
    let index = parse(get("index.json")?)?;
    let manifest = index["manifests"][0]["digest"]
        .as_str()
        .ok_or("missing build manifest")?;
    let body = read(manifest)?;
    let config = body["config"]["digest"]
        .as_str()
        .ok_or("missing build config")?;
    let meta = read(config)?;
    let layer = body["layers"]
        .as_array()
        .and_then(|l| l.last())
        .and_then(|v| v["digest"].as_str())
        .ok_or("missing final layer")?;
    let arch = meta["architecture"].as_str().ok_or("no architecture")?;
    if !matches!(arch, "arm64" | "amd64")
        || meta["os"] != "linux"
        || index["manifests"].as_array().map(Vec::len) != Some(1)
        || !valid_digest(layer)
    {
        return Err("expected single Linux OCI image".into());
    }
    Ok(super::oci::Built {
        file,
        manifest: manifest.into(),
        config: config.into(),
        layer: layer.into(),
        platform: format!("linux/{arch}"),
    })
}

pub(super) fn archive(
    bytes: &[u8],
    expected: Expected<'_>,
    base: Option<&[String]>,
) -> Result<(), String> {
    let image = expected.image;
    if digest(bytes) != image.archive_sha256 {
        return Err("OCI archive digest mismatch".into());
    }
    let files = entries(bytes, 262)?;
    let get = |path: &str| files.get(path).map(|(_, b)| *b).ok_or("missing OCI file");
    let blob = |id: &str| -> Result<&[u8], String> {
        if !valid_digest(id) {
            return Err("invalid OCI digest".into());
        }
        let data = get(&format!("blobs/sha256/{}", &id[7..]))?;
        if digest(data) != id {
            return Err("OCI blob digest mismatch".into());
        }
        Ok(data)
    };
    let index = parse(get("index.json")?)?;
    if index["manifests"].as_array().map(Vec::len) != Some(1)
        || index["manifests"][0]["digest"] != image.manifest_sha256
    {
        return Err("OCI manifest does not match proof".into());
    }
    let manifest = parse(blob(&image.manifest_sha256)?)?;
    let config = parse(blob(&image.config_sha256)?)?;
    let layers = manifest["layers"].as_array().ok_or("missing OCI layers")?;
    let ids = config["rootfs"]["diff_ids"]
        .as_array()
        .ok_or("missing layer IDs")?;
    if manifest["config"]["digest"] != image.config_sha256
        || config["os"] != "linux"
        || image.platform
            != format!(
                "linux/{}",
                config["architecture"]
                    .as_str()
                    .ok_or("missing architecture")?
            )
        || config["config"]["Labels"]["org.osv-concierge.input"] != image.input_sha256
        || ids.len() != layers.len()
        || (base.is_none()
            && ids.last().and_then(|v| v.as_str()) != Some(&image.application_layer_sha256))
        || layers.last().and_then(|d| d["digest"].as_str()) != Some(&image.application_layer_sha256)
    {
        return Err("OCI configuration or layer mismatch".into());
    }
    let layer = blob(&image.application_layer_sha256)?;
    let mut tree = if let Some(base) = base {
        if ids.len() <= base.len()
            || !ids
                .iter()
                .zip(base)
                .all(|(a, b)| a.as_str() == Some(b.as_str()))
        {
            return Err("final layers do not extend the pinned base".into());
        }
        Some(super::tree::Tree::new(
            config["config"]["WorkingDir"]
                .as_str()
                .ok_or("Dockerfile requires WORKDIR")?,
        )?)
    } else {
        None
    };
    for (d, diff) in layers.iter().zip(ids) {
        let id = d["digest"].as_str().ok_or("invalid layer digest")?;
        let data = if id == image.application_layer_sha256 {
            layer
        } else {
            blob(id)?
        };
        if d["size"].as_u64() != Some(data.len() as u64) {
            return Err("OCI layer size mismatch".into());
        }
        if let Some(tree) = tree.as_mut() {
            tree.apply(
                data,
                d["mediaType"].as_str().ok_or("missing layer type")?,
                diff.as_str().ok_or("missing diff ID")?,
            )?;
        }
    }
    if let Some(tree) = tree {
        return tree.verify(expected);
    }
    let mut snapshot = BTreeMap::new();
    let mut modules = BTreeMap::new();
    for (path, (mode, bytes)) in entries(layer, 12288)? {
        let path = path
            .strip_prefix("opt/concierge/")
            .ok_or("unexpected application path")?;
        if Path::new(path).starts_with("vendor/npm") {
            return Err("offline cache in application".into());
        }
        if path.starts_with("node_modules/") {
            modules.insert(path.to_owned(), bytes.to_vec());
        } else {
            snapshot.insert(
                path.into(),
                Input {
                    bytes: bytes.to_vec(),
                    mode,
                },
            );
        }
    }
    if !snapshot.contains_key(Path::new("package-lock.json")) {
        return Err("missing image lockfile".into());
    }
    let snapshot = Snapshot(snapshot);
    let mut source = snapshot
        .test_archive(snapshot.lockfile())
        .map_err(|e| e.to_string())?;
    let input = archive_digest(&mut source).map_err(|e| e.to_string())?;
    expected.verify(snapshot.lockfile(), &input, &modules)
}
