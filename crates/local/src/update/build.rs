//! Local build and offline verification are separate capabilities. Trace never starts Docker.
mod dockerfile;
mod release;
mod signature;
pub(crate) use release::worktree_candidates;
pub use release::{
    Release, Rescan, ReviewOptions, build_release, build_remediation, ledger, plan_remediation,
    rescan_remediation, review_next_update, review_project, review_rust_update, trace_release,
    trace_remediation, verify_release, verify_remediation,
};
mod tree;
pub use dockerfile::Project;
pub use signature::keygen;
pub(crate) use signature::load as load_signing_key;
mod layer;
mod oci;
mod verify;

use super::{LocalRunner, archive_digest, bundle::Bundle, with_inputs};
use crate::files::read_file;
use concierge_core::{
    digest::digest,
    update::proof::{self, Image, Job, Trace},
};
use rustix::fs::{self, Mode, OFlags};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_ARCHIVE: u64 = 384 * 1024 * 1024;

fn store(dir: &Bundle, name: &str, mut bytes: impl Read) -> io::Result<()> {
    let fd = fs::openat(
        &dir.0,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?;
    let mut file = File::from(fd);
    io::copy(&mut bytes, &mut file)?;
    file.sync_all()
}

enum Builder {
    Internal(oci::Base),
    Project(dockerfile::Builder),
}

fn package(
    runner: &LocalRunner<'_>,
    base: &Builder,
    job: Job<'_>,
    out: &Bundle,
    name: &str,
) -> Result<Image, String> {
    let mut input = runner
        .snapshot
        .test_archive(job.lockfile)
        .map_err(|e| e.to_string())?;
    let input_sha256 = archive_digest(&mut input).map_err(|e| e.to_string())?;
    if input_sha256 != job.input_sha256 {
        return Err("test snapshot changed".into());
    }
    let mut source = runner
        .snapshot
        .source_archive(job.lockfile, false)
        .map_err(|e| e.to_string())?;
    let source_sha256 = archive_digest(&mut source).map_err(|e| e.to_string())?;
    let modules = runner.docker.install(input, job.package, job.version)?;
    let mut installed_sha256 = None;
    let mut built = match base {
        Builder::Internal(base) => {
            let layer = layer::assemble(runner.snapshot, &job, &modules)?;
            base.build(&layer, &input_sha256)?
        }
        Builder::Project(builder) => {
            let files = layer::installed(&modules).map_err(|e| e.to_string())?;
            job.check_installed(&files)?;
            installed_sha256 = Some(layer::fingerprint(&files));
            builder.build(runner, job.lockfile, &input_sha256, name)?
        }
    };
    let archive_sha256 = archive_digest(&mut built.file).map_err(|e| e.to_string())?;
    store(out, name, &built.file).map_err(|e| e.to_string())?;
    use std::io::Seek;
    built.file.rewind().map_err(|e| e.to_string())?;
    let test = runner.docker.test_image(built.file, &built.manifest)?;
    if test.failure.is_some() || test.code != Some(0) {
        return Err("built image test failed".into());
    }
    Ok(Image {
        manifest_sha256: built.manifest,
        config_sha256: built.config,
        application_layer_sha256: built.layer,
        archive_sha256,
        input_sha256,
        source_sha256,
        installed_sha256,
        package_lock_sha256: digest(job.lockfile),
        platform: built.platform,
        test_exit: 0,
        test_stdout_sha256: digest(&test.stdout),
        test_stderr_sha256: digest(&test.stderr),
    })
}

pub fn build_proof(
    dir: &Path,
    image: &str,
    service: &str,
    out: &Path,
    socket: &str,
    sign_key: Option<&Path>,
    project: Option<Project<'_>>,
) -> Result<Value, String> {
    concierge_core::ecs::validate_target(service)?;
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if out.try_exists().map_err(|e| e.to_string())?
        || parent
            .canonicalize()
            .map_err(|e| e.to_string())?
            .starts_with(dir.canonicalize().map_err(|e| e.to_string())?)
    {
        return Err("expected a new output directory outside the input bundle".into());
    }
    let key = sign_key.map(|p| signature::load(p, dir)).transpose()?;
    let signer = key.as_ref().map(|k| digest(k.verifying_key().as_bytes()));
    let builder = project
        .as_ref()
        .map(|p| dockerfile::Builder::new(p, socket))
        .transpose()?;
    with_inputs(dir, image, socket, |prepared, runner, db| {
        let inputs = prepared.for_build(runner, db)?;
        let base = match builder {
            Some(project) => Builder::Project(project),
            None => Builder::Internal(oci::Base::read(runner.docker.save()?, image)?),
        };
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(out)
            .map_err(|e| e.to_string())?;
        let output = Bundle::open(out).map_err(|e| e.to_string())?;
        let recipe = if let Builder::Project(project) = &base {
            store(&output, "Dockerfile", project.bytes.as_slice()).map_err(|e| e.to_string())?;
            Some(project.recipe.clone())
        } else {
            None
        };
        let proof = inputs.build(
            service,
            signer.clone(),
            recipe,
            |name, job| {
                package(runner, &base, job, &output, name).map_err(|e| format!("{name}: {e}"))
            },
            || {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .map_err(|e| e.to_string())
            },
        )?;

        validate_files(&proof, &output)?;
        let bytes = proof.encode()?;
        let (baseline, candidate) = proof.manifests();
        if let Some(key) = key {
            signature::issue(&output, &key, &bytes)?;
        }
        store(&output, "proof.json", bytes.as_slice()).map_err(|e| e.to_string())?;
        Ok(
            json!({"proof_sha256":digest(&bytes),"signer_sha256":signer,"recipe":proof.recipe(),"baseline_manifest":baseline,"candidate_manifest":candidate,"built_at":proof.built_at()}),
        )
    })
}

fn open(
    dir: &Path,
    pin: &str,
    key: Option<&Path>,
) -> Result<(Bundle, proof::Proof, Option<String>), String> {
    let bundle = Bundle::open(dir).map_err(|e| e.to_string())?;
    if let Some(key) = key
        && key
            .canonicalize()
            .map_err(|_| "cannot locate public key")?
            .starts_with(dir.canonicalize().map_err(|_| "cannot locate proof")?)
    {
        return Err("trusted public key must be outside the proof directory".into());
    }
    let bytes = bundle.read("proof.json").map_err(|e| e.to_string())?;
    let signer = key
        .map(|path| signature::authenticate(&bundle, path, &bytes))
        .transpose()?;
    let proof = proof::Proof::open(&bytes, pin, signer.as_deref())?;
    Ok((bundle, proof, signer))
}

fn check_recipe<'a>(
    proof: &'a proof::Proof,
    bundle: &Bundle,
) -> Result<Option<&'a [String]>, String> {
    if let Some(recipe) = proof.recipe() {
        let bytes = read_file(&bundle.0, "Dockerfile", 128 * 1024, "oversized Dockerfile")
            .map_err(|e| e.to_string())?
            .bytes;
        dockerfile::check(recipe, &bytes)?;
        return Ok(Some(&recipe.base_diff_ids));
    }
    Ok(None)
}

fn validate_files(proof: &proof::Proof, bundle: &Bundle) -> Result<(), String> {
    let project = check_recipe(proof, bundle)?;
    proof.verify_archives(|name, expected| verify_file(bundle, name, expected, project))
}

pub fn verify_proof(dir: &Path, pin: &str, key: &Path) -> Result<Value, String> {
    let (bundle, proof, signer) = open(dir, pin, Some(key))?;
    validate_files(&proof, &bundle)?;
    let (baseline, candidate) = proof.manifests();
    Ok(
        json!({"proof_sha256":pin,"signer_sha256":signer,"signature":"verified","baseline_manifest":baseline,"candidate_manifest":candidate,"built_at":proof.built_at(),"recipe":proof.recipe()}),
    )
}

pub fn trace_ecs(
    dir: &Path,
    pin: &str,
    capture: &[u8],
    as_of: u64,
    max_age: u64,
    key: Option<&Path>,
) -> Result<Trace, String> {
    let (bundle, proof, _) = open(dir, pin, key)?;
    let base = check_recipe(&proof, &bundle)?.map(<[String]>::to_vec);
    proof.replay(pin, capture, as_of, max_age, |name, expected| {
        verify_file(&bundle, name, expected, base.as_deref())
    })
}

fn verify_file(
    bundle: &Bundle,
    name: &str,
    expected: proof::Expected<'_>,
    project: Option<&[String]>,
) -> Result<(), String> {
    let raw = read_file(&bundle.0, name, MAX_ARCHIVE, "oversized OCI archive")
        .map_err(|e| e.to_string())?;
    verify::archive(&raw.bytes, expected, project)
}
