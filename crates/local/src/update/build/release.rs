//! Standalone releases carry their own evidence schema. No invented OSV report.
mod catalog;
mod graph;
pub mod ledger;
mod remediation;
mod rescan;
mod review;
pub use catalog::plan_remediation;
pub use remediation::{build_remediation, trace_remediation, verify_remediation};
pub use rescan::{Rescan, rescan_remediation};
pub(crate) use review::worktree_candidates;
pub use review::{ReviewOptions, review_next_update, review_project, review_rust_update};
mod files;
mod host;
mod image;
mod npm;
mod probe;
mod runtime;

use super::{Bundle, MAX_ARCHIVE, archive_digest, signature, store};
use crate::{files::read_file, update::runner::Docker};
use concierge_core::{
    digest::digest,
    ecs,
    release::{Evidence, Kind, valid_binary},
};
use serde_json::{Value, json};
use std::{
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Release<'a> {
    pub kind: Kind,
    pub dir: &'a Path,
    pub service: &'a str,
    pub out: &'a Path,
    pub key: &'a Path,
    pub socket: &'a str,
    pub runtime: Option<&'a str>,
    pub binary: &'a str,
}

fn verify_image(
    b: &Bundle,
    name: &str,
    e: &Evidence,
    profile: Option<&concierge_core::update::runtime::Profile>,
) -> Result<(), String> {
    let raw = read_file(&b.0, name, MAX_ARCHIVE, "oversized release archive")
        .map_err(|e| e.to_string())?;
    image::check(e, &raw.bytes, profile)
}

fn prepare<'a>(spec: &Release<'a>) -> Result<(Docker<'a>, &'static str), String> {
    ecs::validate_target(spec.service)?;
    check_destination(spec.dir, spec.out)?;
    let docker = match (spec.kind, spec.runtime) {
        (Kind::Next, Some(id)) if spec.binary == "server.js" => Docker::new(id, spec.socket)?,
        (Kind::Rust, None) if valid_binary(spec.binary) => Docker::local("", spec.socket)?,
        _ => return Err("invalid release recipe".into()),
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => return Err("unsupported host CPU".into()),
    };
    Ok((docker, arch))
}
fn check_destination(dir: &Path, out: &Path) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if out.try_exists().map_err(io)?
        || parent
            .canonicalize()
            .map_err(io)?
            .starts_with(dir.canonicalize().map_err(io)?)
    {
        return Err("new output outside source required".into());
    }
    Ok(())
}
fn output(path: &Path) -> Result<Bundle, String> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|e| e.to_string())?;
    Bundle::open(path).map_err(|e| e.to_string())
}
pub fn build_release(spec: Release<'_>) -> Result<Value, String> {
    let io = |e: std::io::Error| e.to_string();
    let (docker, arch) = prepare(&spec)?;
    let key = signature::load(spec.key, spec.dir)?;
    let signer = digest(key.verifying_key().as_bytes());
    let source = files::Source::read(spec.dir, spec.kind)?;
    let build = host::build(&spec, &source, arch)?;
    let dir = output(spec.out)?;
    let proof = Packager {
        spec: &spec,
        arch,
        docker: &docker,
        signer: &signer,
        dir: &dir,
    }
    .package("image.tar", &source, build)?;
    let bytes = serde_json::to_vec(&proof).map_err(|e| e.to_string())?;
    let pin = digest(&bytes);
    let parsed = Evidence::open(&bytes, &pin, &signer)?;
    verify_image(&dir, "image.tar", &parsed, None)?;
    signature::issue(&dir, &key, &bytes)?;
    store(&dir, "proof.json", bytes.as_slice()).map_err(io)?;
    Ok(json!({"proof_sha256":pin,"release":proof}))
}
struct Packager<'a> {
    spec: &'a Release<'a>,
    arch: &'a str,
    docker: &'a Docker<'a>,
    signer: &'a str,
    dir: &'a Bundle,
}
impl Packager<'_> {
    fn package(
        &self,
        filename: &str,
        source: &files::Source,
        build: host::Output,
    ) -> Result<Evidence, String> {
        let Self {
            spec,
            arch,
            docker,
            signer,
            dir,
        } = *self;
        let io = |e: std::io::Error| e.to_string();
        let runtime = if spec.kind == Kind::Next {
            runtime::node(docker, arch)?
        } else {
            files::Files::new()
        };
        let mut proof = Evidence {
            schema: 2,
            kind: spec.kind,
            procedure: spec.kind.procedure().into(),
            service: spec.service.into(),
            built_at: 0,
            signer_sha256: signer.into(),
            architecture: arch.into(),
            binary: spec.binary.into(),
            source_sha256: source.hash.clone(),
            lock_sha256: source.lock.clone(),
            dependencies_sha256: build.deps,
            tools_sha256: build.tools,
            validation_sha256: build.validation,
            build_sha256: build.build,
            runtime_image: spec.runtime.map(String::from),
            artifact_sha256: files::fingerprint(&build.files),
            files: build.files.len(),
            layer_sha256: String::new(),
            config_sha256: String::new(),
            manifest_sha256: String::new(),
            archive_sha256: String::new(),
            smoke_sha256: String::new(),
        };
        let mut built = image::create(&proof, &build.files, &runtime)?;

        drop(runtime);
        proof.layer_sha256 = built.layer;
        proof.config_sha256 = built.config;
        proof.manifest_sha256 = built.manifest;
        proof.archive_sha256 = archive_digest(&mut built.file).map_err(io)?;
        store(dir, filename, &built.file).map_err(io)?;
        use std::io::Seek;
        built.file.rewind().map_err(io)?;
        docker.load_manifest(built.file, &proof.manifest_sha256)?;
        if source.runtime_targets.is_empty() {
            proof.smoke_sha256 = runtime::smoke(docker, &proof.manifest_sha256, spec.kind, None)?;
        } else {
            let profile = probe::collect(docker, &mut proof, source, &build.files)?;
            let slot = filename
                .strip_suffix(".tar")
                .ok_or("invalid release slot")?;
            store(dir, &format!("{slot}.runtime.json"), profile.as_slice()).map_err(io)?;
        }
        proof.built_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        Ok(proof)
    }
}

fn verified(dir: &Path, pin: &str, key: &Path) -> Result<Evidence, String> {
    if key
        .canonicalize()
        .map_err(|_| "invalid public key")?
        .starts_with(dir.canonicalize().map_err(|_| "invalid release")?)
    {
        return Err("trusted key required outside proof".into());
    }
    let b = Bundle::open(dir).map_err(|e| e.to_string())?;
    let bytes = b.read("proof.json").map_err(|e| e.to_string())?;
    let signer = signature::authenticate(&b, key, &bytes)?;
    let e = Evidence::open(&bytes, pin, &signer)?;
    verify_image(&b, "image.tar", &e, None)?;
    Ok(e)
}
pub fn verify_release(
    dir: &Path,
    pin: &str,
    key: &Path,
    source: Option<&Path>,
) -> Result<Value, String> {
    let e = verified(dir, pin, key)?;
    if let Some(path) = source {
        let snap = files::Source::read(path, e.kind)?;
        if snap.hash != e.source_sha256
            || snap.lock != e.lock_sha256
            || snap.deps(path, e.kind, None)? != e.dependencies_sha256
        {
            return Err("release source or dependencies changed".into());
        }
    }
    Ok(
        json!({"proof_sha256":pin,"signature":"verified","source_checked":source.is_some(),"release":e}),
    )
}
pub fn trace_release(
    dir: &Path,
    pin: &str,
    key: &Path,
    capture: &[u8],
    as_of: u64,
    max_age: u64,
) -> Result<(Value, u8), String> {
    let e = verified(dir, pin, key)?;
    let trace = e.trace(capture, as_of, max_age)?;
    let code = match trace.status {
        "matched" => 0,
        "different" => 3,
        _ => 4,
    };
    Ok((
        json!({"proof_sha256":pin,"signature":"verified","release":e,"deployment":trace}),
        code,
    ))
}
