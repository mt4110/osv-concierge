//! Collect one profile from the exact final image. A temporary anonymous tmpfs
//! volume is kept alive by a separate unprivileged container until extraction.
mod elf;
mod llvm;
mod v8;
use super::{
    files::{Files, Source},
    remediation::lock_name,
    runtime,
};
use crate::update::runner::{Docker, capture, limited};
use concierge_core::{
    digest::digest,
    release::{Evidence, Kind},
    update::{
        graph,
        runtime::{Counts, Package, Profile, method},
    },
};
use std::{collections::BTreeMap, time::Duration};

const VOLUME: &str = r#"type=volume,destination=/probe,volume-opt=type=tmpfs,volume-opt=device=tmpfs,"volume-opt=o=size=64m,mode=1777,noexec,nodev,nosuid""#;

fn run(docker: &Docker<'_>, e: &mut Evidence) -> Result<Vec<u8>, String> {
    let mut start = runtime::command(docker, "none");
    start.args([
        "--detach",
        "--mount",
        VOLUME,
        "--entrypoint=/bin/sleep",
        docker.image,
        "100",
    ]);
    let keeper = capture(start, None, Duration::from_secs(12))?;
    let id = std::str::from_utf8(&keeper.stdout)
        .map_err(|_| "invalid holder id")?
        .trim();
    if keeper.code != Some(0)
        || keeper.failure.is_some()
        || id.len() != 64
        || !id.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("cannot create isolated profile volume".into());
    }
    let result = (|| {
        let mut mounts = docker.command();
        mounts.args([
            "inspect",
            "--format",
            "{{range .Mounts}}{{.Destination}};{{end}}",
            id,
        ]);
        let m = capture(mounts, None, Duration::from_secs(8))?;
        if m.code != Some(0) || m.failure.is_some() || m.stdout != b"/probe;\n" {
            return Err("unexpected profile mounts".into());
        }
        e.smoke_sha256 = runtime::smoke(docker, &e.manifest_sha256, e.kind, Some(id))?;
        let mut read = docker.command();
        // Read only the main process's regular file. No container-supplied paths
        // are copied onto the host. Unexpected extra profiles are not merged.
        let script = match e.kind {
            Kind::Next => {
                r#"set -- /probe/coverage-1-*-0.json; [[ $# = 1 && -f "$1" && ! -L "$1" ]] && exec cat -- "$1""#
            }
            Kind::Rust => {
                r#"[[ -f /probe/run.profraw && ! -L /probe/run.profraw ]] && exec cat /probe/run.profraw"#
            }
        };
        read.args(["exec", id, "/bin/bash", "-c", script]);
        let profile = limited(read, None, Duration::from_secs(20), 64 * 1024 * 1024)?;
        if profile.failure.is_some() || profile.code != Some(0) || profile.stdout.is_empty() {
            return Err("missing or oversized runtime profile".into());
        }
        Ok(profile.stdout)
    })();
    let mut stop = docker.command();
    stop.args(["kill", id]);
    let stopped = capture(stop, None, Duration::from_secs(10))?;
    if stopped.code != Some(0) || stopped.failure.is_some() {
        return Err("profile holder did not stop".into());
    }
    result
}

pub(super) fn collect(
    docker: &Docker<'_>,
    e: &mut Evidence,
    source: &Source,
    files: &Files,
) -> Result<Vec<u8>, String> {
    let installed = graph::installed(
        &source.files[lock_name(e.kind)].bytes,
        e.kind,
        &source.runtime_targets,
    )?;
    let mut packages = installed
        .into_iter()
        .map(|(n, (version, path, _))| {
            (
                n,
                Package {
                    version,
                    path,
                    files: BTreeMap::new(),
                },
            )
        })
        .collect();
    let raw = run(docker, e)?;
    let tools_sha256 = match e.kind {
        Kind::Next => {
            v8::measure(&raw, &mut packages, files)?;
            e.runtime_image.clone().ok_or("missing Node image")?
        }
        Kind::Rust => llvm::measure(&raw, &mut packages, &files[&e.binary].bytes)?,
    };
    let profile = Profile {
        method: method(e.kind).into(),
        manifest_sha256: e.manifest_sha256.clone(),
        artifact_sha256: e.artifact_sha256.clone(),
        smoke_sha256: e.smoke_sha256.clone(),
        raw_sha256: digest(&raw),
        tools_sha256,
        packages,
    };
    serde_json::to_vec(&profile).map_err(|e| e.to_string())
}

pub(super) fn verify_payload(p: &Profile, e: &Evidence, files: &Files) -> Result<(), String> {
    if e.kind == Kind::Next {
        if Some(&p.tools_sha256) != e.runtime_image.as_ref() {
            return Err("Node profiler mismatch".into());
        }
        for (name, pkg) in &p.packages {
            let expected = v8::payload(name, pkg, files)?;
            if expected.len() != pkg.files.len()
                || expected.iter().any(|(path, hash)| {
                    pkg.files.get(path).and_then(|f| f.sha256.as_ref()) != Some(hash)
                })
            {
                return Err("runtime files differ from OCI payload".into());
            }
        }
    } else {
        let binary = files.get(&e.binary).ok_or("missing measured ELF")?;
        elf::verify(&binary.bytes, &e.architecture)?;
    }
    Ok(())
}
