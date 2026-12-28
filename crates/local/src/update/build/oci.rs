//! A single Linux manifest on an immutable local OCI base. Never extract a layer on the host.
use super::super::bundle::append;
use concierge_core::digest::{digest, valid_digest};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek},
    path::Path,
};

type Blobs = BTreeMap<String, Vec<u8>>;
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_CONFIG: &str = "application/vnd.docker.container.image.v1+json";
const DOCKER_LAYER: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const LAYER: &str = "application/vnd.oci.image.layer.v1.tar";

pub(super) struct Base {
    manifest_id: String,
    media_type: &'static str,
    blobs: Blobs,
    layers: Vec<Value>,
    diff_ids: Vec<Value>,
    arch: String,
}

pub(super) struct Built {
    pub file: File,
    pub manifest: String,
    pub config: String,
    pub layer: String,
    pub platform: String,
}

fn blob<'a>(blobs: &'a Blobs, d: &Value) -> Result<&'a [u8], String> {
    let id = d["digest"].as_str().ok_or("missing OCI digest")?;
    let bytes = blobs.get(id).ok_or("missing OCI blob")?;
    if d["size"].as_u64() != Some(bytes.len() as u64) {
        return Err("OCI size mismatch".into());
    }
    Ok(bytes)
}

pub(super) fn parse(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 1024 * 1024 {
        return Err("oversize OCI metadata".into());
    }
    serde_json::from_slice(bytes).map_err(|_| "invalid OCI metadata".into())
}

fn import(file: File) -> Result<Blobs, std::io::Error> {
    let bad = || std::io::Error::other("invalid or oversized OCI base archive");
    if file.metadata()?.len() > 256 * 1024 * 1024 {
        return Err(bad());
    }
    let mut blobs = Blobs::new();
    let mut remaining = 256 * 1024 * 1024u64;
    for entry in tar::Archive::new(file).entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path()?;
        let Some(hex) = path.to_str().and_then(|p| p.strip_prefix("blobs/sha256/")) else {
            continue;
        };
        let id = format!("sha256:{hex}");
        if blobs.len() >= 256 || !valid_digest(&id) {
            return Err(bad());
        }
        remaining = remaining.checked_sub(entry.size()).ok_or_else(bad)?;
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut bytes)?;
        if digest(&bytes) != id || blobs.insert(id, bytes).is_some() {
            return Err(bad());
        }
    }
    Ok(blobs)
}

impl Base {
    pub fn read(file: File, pin: &str) -> Result<Self, String> {
        Self::load(file, pin, false)
    }
    pub fn project(file: File, pin: &str) -> Result<Self, String> {
        Self::load(file, pin, true)
    }
    fn load(file: File, pin: &str, project: bool) -> Result<Self, String> {
        let blobs = import(file).map_err(|e| e.to_string())?;
        let root = parse(blobs.get(pin).ok_or("pinned OCI base absent from export")?)?;
        let mut manifest_id = pin.to_string();
        let manifest = if root["mediaType"] == INDEX {
            let descriptors = root["manifests"]
                .as_array()
                .ok_or("missing OCI manifests")?;
            let mut images = descriptors
                .iter()
                .filter(|d| d["platform"]["os"] == "linux" && d["mediaType"] == MANIFEST);
            let selected = images.next().ok_or("no Linux OCI base")?;
            if images.next().is_some() {
                return Err("ambiguous Linux OCI base".into());
            }
            manifest_id = selected["digest"]
                .as_str()
                .ok_or("missing base digest")?
                .into();
            parse(blob(&blobs, selected)?)?
        } else {
            root
        };
        let media_type = match (
            manifest["mediaType"].as_str(),
            manifest["config"]["mediaType"].as_str(),
        ) {
            (Some(MANIFEST), Some(CONFIG)) => MANIFEST,
            (Some(DOCKER_MANIFEST), Some(DOCKER_CONFIG)) if project => DOCKER_MANIFEST,
            _ => return Err("expected supported local image manifest".into()),
        };
        if manifest["schemaVersion"] != 2 {
            return Err("unsupported image schema".into());
        }
        let config = parse(blob(&blobs, &manifest["config"])?)?;
        let layers = manifest["layers"].as_array().ok_or("missing OCI layers")?;
        let diff_ids = config["rootfs"]["diff_ids"]
            .as_array()
            .ok_or("missing OCI diff IDs")?;
        let arch = config["architecture"]
            .as_str()
            .ok_or("missing OCI architecture")?;
        if !matches!(arch, "arm64" | "amd64")
            || config["os"] != "linux"
            || layers.len() != diff_ids.len()
            || layers.is_empty()
        {
            return Err("unsupported base configuration".into());
        }
        for (layer, diff) in layers.iter().zip(diff_ids) {
            blob(&blobs, layer)?;
            if !diff.as_str().is_some_and(valid_digest)
                || !(matches!(
                    layer["mediaType"].as_str(),
                    Some(LAYER | "application/vnd.oci.image.layer.v1.tar+gzip")
                ) || (project && layer["mediaType"] == DOCKER_LAYER))
            {
                return Err("invalid base layer".into());
            }
        }
        if !config["config"]["OnBuild"].is_null() && config["config"]["OnBuild"] != json!([]) {
            return Err("ONBUILD base not supported".into());
        }
        Ok(Self {
            manifest_id,
            media_type,
            blobs,
            layers: layers.clone(),
            diff_ids: diff_ids.clone(),
            arch: arch.into(),
        })
    }

    pub fn diff_ids(&self) -> Vec<String> {
        self.diff_ids
            .iter()
            .map(|id| id.as_str().expect("validated diff id").to_string())
            .collect()
    }
    // Export only validated blob names. BuildKit receives no registry credentials.
    pub fn layout(&self, root: &Path) -> std::io::Result<String> {
        std::fs::create_dir_all(root.join("blobs/sha256"))?;
        for (id, bytes) in &self.blobs {
            std::fs::write(root.join("blobs/sha256").join(&id[7..]), bytes)?;
        }
        std::fs::write(
            root.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )?;
        let desc = descriptor(
            self.media_type,
            &self.manifest_id,
            self.blobs[&self.manifest_id].len(),
        );
        std::fs::write(
            root.join("index.json"),
            json!({"schemaVersion":2,"mediaType":INDEX,"manifests":[desc]}).to_string(),
        )?;
        Ok(format!(
            "oci-layout://{}@{}",
            root.display(),
            self.manifest_id
        ))
    }

    pub fn build(&self, layer: &[u8], input: &str) -> Result<Built, String> {
        self.pack(layer,json!({"User":"10001:10001","WorkingDir":"/opt/concierge",
                "Env":["PATH=/usr/local/bin:/usr/bin:/bin"],"Cmd":["npm","start","--ignore-scripts","--offline"],
                "Labels":{"org.osv-concierge.input":input}}))
    }
    pub fn scratch(arch: &str, layer: &[u8], config: Value) -> Result<Built, String> {
        Self {
            arch: arch.into(),
            manifest_id: String::new(),
            media_type: MANIFEST,
            blobs: Blobs::new(),
            layers: Vec::new(),
            diff_ids: Vec::new(),
        }
        .pack(layer, config)
    }
    fn pack(&self, layer: &[u8], runtime: Value) -> Result<Built, String> {
        let mut ids = self.diff_ids.clone();
        let layer_id = digest(layer);
        ids.push(json!(layer_id));
        let mut layers = self.layers.clone();
        layers.push(descriptor(LAYER, &layer_id, layer.len()));
        let config = json!({
            "architecture":self.arch,"os":"linux","rootfs":{"type":"layers","diff_ids":ids},
            "config":runtime
        })
        .to_string();
        let config_id = digest(config.as_bytes());
        let manifest = json!({"schemaVersion":2,"mediaType":MANIFEST,"layers":layers,
            "config":descriptor(CONFIG,&config_id,config.len())})
        .to_string();
        let id = digest(manifest.as_bytes());
        let index = json!({"schemaVersion":2,"mediaType":INDEX,
            "manifests":[descriptor(MANIFEST,&id,manifest.len())]})
        .to_string();
        let mut blobs = BTreeMap::new();
        for d in &self.layers {
            blobs.insert(
                d["digest"].as_str().ok_or("invalid layer")?,
                blob(&self.blobs, d)?,
            );
        }
        blobs.insert(&layer_id, layer);
        blobs.insert(&config_id, config.as_bytes());
        blobs.insert(&id, manifest.as_bytes());
        let file = archive(index.as_bytes(), blobs).map_err(|e| e.to_string())?;
        Ok(Built {
            file,
            manifest: id,
            config: config_id,
            layer: layer_id,
            platform: format!("linux/{}", self.arch),
        })
    }
}

fn descriptor(kind: &str, digest: &str, size: usize) -> Value {
    json!({"mediaType":kind,"digest":digest,"size":size})
}

fn archive(index: &[u8], blobs: BTreeMap<&str, &[u8]>) -> std::io::Result<File> {
    let mut tar = tar::Builder::new(tempfile::tempfile()?);
    append(
        &mut tar,
        Path::new("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
        0o644,
    )?;
    append(&mut tar, Path::new("index.json"), index, 0o644)?;
    for (key, bytes) in blobs {
        append(
            &mut tar,
            Path::new(&format!("blobs/sha256/{}", &key[7..])),
            bytes,
            0o644,
        )?;
    }
    let mut file = tar.into_inner()?;
    file.rewind()?;
    Ok(file)
}
