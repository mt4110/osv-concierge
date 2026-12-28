//! Only the generated files and the narrow runtime allowlist may enter this
//! single-layer image. Reconstruct its exact OCI bytes on offline verification.
use super::{
    super::{oci, verify},
    files::{Files, fingerprint},
    runtime,
};
use crate::{
    files::Input,
    update::bundle::{append, archive_digest},
};
use concierge_core::{
    digest::digest,
    release::{Evidence, Kind},
};
use serde_json::json;
use std::path::Path;

pub fn create(e: &Evidence, artifacts: &Files, runtime: &Files) -> Result<oci::Built, String> {
    if e.files != artifacts.len() || fingerprint(artifacts) != e.artifact_sha256 {
        return Err("generated files mismatch".into());
    }
    let entry = match e.kind {
        Kind::Next => {
            if !artifacts.contains_key("server.js")
                || !artifacts.contains_key(".next/BUILD_ID")
                || !artifacts.keys().any(|p| p.starts_with(".next/static/"))
                || !artifacts.keys().all(|p| {
                    matches!(p.as_str(), "server.js" | "package.json")
                        || [".next/", "node_modules/", "public/"]
                            .iter()
                            .any(|prefix| p.starts_with(prefix))
                })
            {
                return Err("unexpected or incomplete Next.js standalone output".into());
            }
            let expected = runtime::names(&e.architecture);
            if expected.len() != runtime.len() || expected.iter().any(|p| !runtime.contains_key(p))
            {
                return Err("runtime file set mismatch".into());
            }
            json!(["/usr/local/bin/node", "/app/server.js"])
        }
        Kind::Rust => {
            if !runtime.is_empty()
                || artifacts.len() != 1
                || !artifacts
                    .get(&e.binary)
                    .is_some_and(|v| v.mode == 0o755 && v.bytes.starts_with(b"\x7fELF"))
            {
                return Err("unexpected Rust payload".into());
            }
            json!([format!("/app/{}", e.binary)])
        }
    };
    let mut tar = tar::Builder::new(Vec::new());
    for (prefix, files) in [("", runtime), ("app/", artifacts)] {
        for (name, input) in files {
            if !super::super::layer::safe(name) {
                return Err("unsafe payload path".into());
            }
            append(
                &mut tar,
                Path::new(&format!("{prefix}{name}")),
                &input.bytes,
                input.mode,
            )
            .map_err(|e| e.to_string())?;
        }
    }
    let layer = tar.into_inner().map_err(|e| e.to_string())?;
    if layer.len() > 320 * 1024 * 1024 {
        return Err("oversized release layer".into());
    }
    let mut config = json!({"User":"10001:10001","WorkingDir":"/app","Entrypoint":entry,
        "Labels":{"org.osv-concierge.source":e.source_sha256,"org.osv-concierge.artifact":e.artifact_sha256}});
    if e.kind == Kind::Next {
        config["Env"] = json!([
            "NODE_ENV=production",
            "HOSTNAME=0.0.0.0",
            "PORT=3000",
            "NEXT_TELEMETRY_DISABLED=1"
        ])
    }
    oci::Base::scratch(&e.architecture, &layer, config)
}

pub fn check(
    e: &Evidence,
    bytes: &[u8],
    profile: Option<&concierge_core::update::runtime::Profile>,
) -> Result<(), String> {
    if digest(bytes) != e.archive_sha256 {
        return Err("release archive digest mismatch".into());
    }
    let files = verify::entries(bytes, 5)?;
    let (_, layer) = files
        .get(&format!("blobs/sha256/{}", &e.layer_sha256[7..]))
        .ok_or("missing release layer")?;
    if digest(layer) != e.layer_sha256 {
        return Err("release layer mismatch".into());
    }
    let mut payload = Files::new();
    let mut runtime = Files::new();
    for (name, (mode, bytes)) in verify::entries(layer, 50008)? {
        let f = Input {
            mode,
            bytes: bytes.to_vec(),
        };
        if let Some(path) = name.strip_prefix("app/") {
            payload.insert(path.into(), f);
        } else {
            runtime.insert(name, f);
        }
    }
    if let Some(profile) = profile {
        super::probe::verify_payload(profile, e, &payload)?;
    }
    let mut rebuilt = create(e, &payload, &runtime)?;
    if rebuilt.config != e.config_sha256
        || rebuilt.manifest != e.manifest_sha256
        || rebuilt.layer != e.layer_sha256
        || archive_digest(&mut rebuilt.file).map_err(|e| e.to_string())? != e.archive_sha256
    {
        return Err("release OCI reconstruction mismatch".into());
    }
    Ok(())
}
