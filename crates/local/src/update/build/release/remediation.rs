//! Offline scan, selection, fresh builds and signature. Verification needs no runner.
use super::{
    Bundle, Docker, Evidence, Kind, Packager, Release,
    catalog::{self, Catalog},
    files, host, npm, output, prepare, signature, store, verify_image,
};
use crate::update::bundle::scanner_input;
use concierge_core::{
    digest::digest,
    replay::Status,
    update::{
        Capture, Runner, automatic,
        proof::Job,
        remediation::{self, Builder, Proof, Verified, input_id},
    },
};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

pub(super) fn lock_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Next => "package-lock.json",
        Kind::Rust => "Cargo.lock",
    }
}
struct Comparison<'a> {
    spec: Release<'a>,
    docker: Docker<'a>,
    arch: &'a str,
    signer: &'a str,
    inputs: &'a Bundle,
    source: &'a files::Source,
    common: Arc<OnceLock<String>>,
    out: Option<Bundle>,
    targets: Vec<String>,
    runtime: bool,
    graph_scope: Option<std::collections::BTreeMap<String, String>>,
}
impl Comparison<'_> {
    fn snapshot(
        &self,
        bytes: &[u8],
        package: &str,
        version: &str,
    ) -> Result<files::Source, String> {
        let mut files = self.source.files.clone();
        let name = lock_name(self.spec.kind);
        files.get_mut(name).ok_or("missing lockfile")?.bytes = bytes.to_vec();
        let mut overlays = Vec::new();
        let mut required_crates = Vec::new();
        if let Some(scope) = &self.graph_scope {
            let present = concierge_core::update::graph::installed(
                bytes,
                self.spec.kind,
                &scope.keys().cloned().collect::<Vec<_>>(),
            )?;
            for (name, original) in scope {
                if let Some((version, path, _)) = present.get(name) {
                    if self.spec.kind == Kind::Rust {
                        required_crates.push(format!("{name} v{version}"));
                    } else {
                        let dir = catalog::npm_dir(self.inputs, Some(name))?;
                        overlays.push(npm::Overlay::graph(
                            &dir,
                            bytes,
                            name,
                            version,
                            path,
                            self.common.clone(),
                        )?);
                    }
                } else if self.spec.kind == Kind::Next {
                    overlays.push(npm::Overlay::absent(original, self.common.clone())?);
                }
            }
        } else {
            let versions = if self.targets.is_empty() {
                automatic::Versions::from([(package.into(), version.into())])
            } else {
                automatic::versions(bytes, self.spec.kind, &self.targets)?
            };

            for (package, version) in versions {
                match self.spec.kind {
                    Kind::Next => {
                        let dir = catalog::npm_dir(
                            self.inputs,
                            (!self.targets.is_empty()).then_some(package.as_str()),
                        )?;
                        overlays.push(npm::Overlay::read(
                            &dir,
                            &files["package.json"].bytes,
                            bytes,
                            &package,
                            &version,
                            self.common.clone(),
                        )?);
                    }
                    Kind::Rust => required_crates.push(format!("{package} v{version}")),
                }
            }
        }
        Ok(files::Source {
            hash: files::fingerprint(&files),
            lock: digest(bytes),
            files,
            overlays,
            required_crates,
            runtime_targets: if self.runtime {
                self.targets.clone()
            } else {
                vec![]
            },
        })
    }
}
impl Runner for Comparison<'_> {
    fn image(&self) -> &str {
        self.docker.image
    }
    fn versions(&self) -> Result<String, String> {
        self.docker.versions()
    }
    fn scan(&mut self, db: &[u8], lock: &[u8]) -> Result<Capture, String> {
        self.docker
            .scan(scanner_input(lock, db, self.spec.kind == Kind::Rust).map_err(|e| e.to_string())?)
    }
    fn test(
        &mut self,
        lock: &[u8],
        package: &str,
        version: &str,
    ) -> Result<(String, Capture), String> {
        let validate = || -> Result<_, String> {
            let source = self.snapshot(lock, package, version)?;
            let v = host::validate(&self.spec, &source, self.arch)?;
            Ok((input_id(&source.hash, &v.deps, &v.tools), v.log))
        };
        match validate() {
            Ok((id, log)) => Ok((
                id,
                Capture {
                    code: Some(0),
                    stdout: log.into_bytes(),
                    stderr: vec![],
                    failure: None,
                },
            )),
            Err(err) if digest(lock) == self.source.lock => {
                Err(format!("baseline validation: {err}"))
            }
            Err(err) => Ok((
                digest(lock),
                Capture {
                    code: Some(22),
                    stdout: vec![],
                    stderr: err.into_bytes(),
                    failure: None,
                },
            )),
        }
    }
}
impl Builder for Comparison<'_> {
    fn build(&mut self, slot: &str, job: Job<'_>) -> Result<Evidence, String> {
        let source = self.snapshot(job.lockfile, job.package, job.version)?;
        let build = host::build(&self.spec, &source, self.arch)?;
        if input_id(&source.hash, &build.deps, &build.tools) != job.input_sha256 {
            return Err("input changed after selection".into());
        }
        if self.out.is_none() {
            self.out = Some(output(self.spec.out)?)
        }
        let dir = self.out.as_ref().ok_or("missing output")?;
        store(dir, &format!("{slot}.lock"), job.lockfile).map_err(|e| e.to_string())?;
        Packager {
            spec: &self.spec,
            arch: self.arch,
            signer: self.signer,
            docker: &self.docker,
            dir,
        }
        .package(&format!("{slot}.tar"), &source, build)
    }
    fn save_scan(&self, slot: &str, bytes: &[u8]) -> Result<(), String> {
        store(
            self.out.as_ref().ok_or("missing output")?,
            &format!("{slot}.osv.json"),
            bytes,
        )
        .map_err(|e| e.to_string())
    }
}

fn check(dir: &Bundle, bytes: &[u8], pin: &str, signer: &str) -> Result<Verified, String> {
    let verified = Proof::open(bytes, pin, signer, |name| {
        dir.read(name).map_err(|e| e.to_string())
    })?;
    verify_image(
        dir,
        "baseline.tar",
        &verified.proof.baseline,
        verified.profiles.as_ref().map(|p| &p[0]),
    )?;
    verify_image(
        dir,
        "candidate.tar",
        &verified.proof.candidate,
        verified.profiles.as_ref().map(|p| &p[1]),
    )?;
    Ok(verified)
}
fn summary(p: &Proof, pin: &str) -> Value {
    let mut result = json!({"schema":p.schema,"proof_sha256":pin,"signer_sha256":p.candidate.signer_sha256,
    "service":p.candidate.service,"kind":p.candidate.kind,"built_at":p.candidate.built_at,
    "baseline_manifest":p.baseline.manifest_sha256,"candidate_manifest":p.candidate.manifest_sha256,
    "validation":p.validation});
    if let Some(pair) = &p.runtime {
        result["runtime"] = json!(pair);
    }
    if let Some(g) = &p.generation {
        result["generation"] = json!(g);
        result["recommended_versions"] = json!(g.recommended_versions(&p.validation))
    }
    result
}
pub fn build_remediation(spec: Release<'_>, image: &str) -> Result<Value, String> {
    let (docker, arch) = prepare(&spec)?;
    let docker = match spec.kind {
        Kind::Next if docker.image == image => docker,
        Kind::Rust => Docker::new(image, spec.socket)?,
        _ => return Err("expected a single pinned runner".into()),
    };
    let key = signature::load(spec.key, spec.dir)?;
    let signer = digest(key.verifying_key().as_bytes());
    let inputs = Bundle::open(spec.dir).map_err(|e| e.to_string())?;
    let plan = inputs.read("plan.json").map_err(|e| e.to_string())?;
    let auto = automatic::enabled(&plan)?;
    let db = catalog::database(&inputs, spec.kind)?;
    let path = spec.dir.join("source");
    let source = files::Source::read(&path, spec.kind)?;
    let base = &source.files[lock_name(spec.kind)].bytes;
    let mut comparison = Comparison {
        spec: Release { dir: &path, ..spec },
        docker,
        arch,
        inputs: &inputs,
        source: &source,
        signer: &signer,
        common: Arc::default(),
        out: None,
        targets: Vec::new(),
        runtime: automatic::runtime_mode(&plan)?,
        graph_scope: None,
    };
    let mut proof = if auto {
        let mut resolver = Catalog {
            source: &source,
            inputs: &inputs,
            kind: spec.kind,
            dir: &path,
            docker: &comparison.docker,
        };
        let generated = if automatic::graph_mode(&plan)? {
            concierge_core::update::graph::generate(spec.kind, base, &db, &mut resolver)?
        } else {
            automatic::generate(spec.kind, base, &db, &mut resolver)?
        };
        if generated.locks().next().is_none() {
            return Err("no clean combination; inspect plan-remediation output".into());
        }
        if let Some(graph) = &generated.generation.graph {
            let names = graph.scope();
            let mut paths = std::collections::BTreeMap::new();
            for bytes in
                std::iter::once(base.as_slice()).chain(generated.locks().map(|(_, bytes)| bytes))
            {
                for (name, (_, path, _)) in
                    concierge_core::update::graph::installed(bytes, spec.kind, &names)?
                {
                    if paths.insert(name, path.clone()).is_some_and(|p| p != path) {
                        return Err("graph candidates disagree on install paths".into());
                    }
                }
            }
            comparison.graph_scope = Some(paths);
        }
        comparison.targets = generated.generation.baseline.keys().cloned().collect();
        remediation::build_generated(spec.kind, generated, &db, &mut comparison)?
    } else {
        remediation::build(
            spec.kind,
            &plan,
            base,
            |name| inputs.read(name).map_err(|e| e.to_string()),
            &db,
            &mut comparison,
        )?
    };
    let dir = comparison.out.ok_or("missing output")?;
    if comparison.runtime {
        proof.attach_runtime(|name| dir.read(name).map_err(|e| e.to_string()))?;
    }
    let bytes = proof.encode()?;
    let pin = digest(&bytes);
    check(&dir, &bytes, &pin, &signer)?;
    signature::issue(&dir, &key, &bytes)?;
    store(&dir, "proof.json", bytes.as_slice()).map_err(|e| e.to_string())?;
    Ok(summary(&proof, &pin))
}

pub(super) fn verified(dir: &Path, pin: &str, key: &Path) -> Result<Verified, String> {
    if key
        .canonicalize()
        .map_err(|_| "invalid public key")?
        .starts_with(dir.canonicalize().map_err(|_| "invalid proof")?)
    {
        return Err("trusted key required outside proof".into());
    }
    let dir = Bundle::open(dir).map_err(|e| e.to_string())?;
    let bytes = dir.read("proof.json").map_err(|e| e.to_string())?;
    let signer = signature::authenticate(&dir, key, &bytes)?;
    check(&dir, &bytes, pin, &signer)
}
pub fn verify_remediation(dir: &Path, pin: &str, key: &Path) -> Result<Value, String> {
    let v = verified(dir, pin, key)?;
    Ok(json!({"signature":"verified","proof_sha256":pin,"remediation":v.proof}))
}
pub fn trace_remediation(
    dir: &Path,
    pin: &str,
    key: &Path,
    capture: &[u8],
    as_of: u64,
    max_age: u64,
) -> Result<(Value, Status), String> {
    let v = verified(dir, pin, key)?;
    let mut report = summary(&v.proof, pin);
    let matches = v
        .proof
        .runtime
        .as_ref()
        .map(|pair| {
            pair.matches(
                &v.proof.candidate.service,
                capture,
                v.proof.candidate.built_at,
            )
        })
        .transpose()?;
    let ecs = v.trace(capture, as_of, max_age)?;
    report["signature"] = json!("verified");
    report["capture_sha256"] = json!(digest(capture));
    report["as_of"] = json!(as_of);
    report["max_age"] = json!(max_age);
    report["deployment"] = json!(ecs);
    if let Some(history) = matches {
        report["deployment"]["runtime_matches"] = json!(history);
    }
    if let Some(findings) = report.pointer("/generation/findings").cloned() {
        report["deployment"]
            .as_object_mut()
            .ok_or("invalid deployment")?
            .remove("advisory");
        report["deployment"]["advisories"] = findings;
    }
    Ok((report, ecs.replay.status))
}
