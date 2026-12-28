//! Review a lockfile update before release packaging.
mod cargo;
mod daily;
pub use daily::{ReviewOptions, review_project};
mod npm;
use super::{Bundle, Kind, catalog, files, host};
use crate::update::{
    bundle::{append, archive, archive_digest},
    profile::engine::Engine,
    runner::{
        npm_review::{self, NpmReview},
        review_sandbox::LOOPBACK_READY,
        rust_review::{self, RustReview},
    },
    scanner::{self, Scanner},
};
use concierge_core::{
    digest::digest,
    update::{Capture, Failure, Runner, remediation},
};
use serde_json::{Value, json};
use std::{cell::OnceCell, collections::BTreeMap, path::Path};

/// Candidate discovery only. Lock and manifest come from the same frozen snapshot.
pub(crate) fn worktree_candidates(
    kind: Kind,
    manifest: &[u8],
    lock: &[u8],
    target: &concierge_core::update::daily::Target,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    match kind {
        Kind::Rust => cargo::candidates(lock, &target.name, &target.current),
        Kind::Next => {
            let cache = daily::cache_path(None)?;
            npm::candidates(&cache, manifest, lock, &target.name, &target.current)
        }
    }
}

pub fn review_rust_update(
    dir: &Path,
    socket: Option<&str>,
    start: Option<&str>,
    test: Option<&str>,
    test_image: Option<&str>,
) -> Result<(Value, bool), String> {
    if test.is_some_and(|name| {
        name.is_empty()
            || name.starts_with('-')
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    }) {
        return Err("expected a named Cargo integration test".into());
    }
    let backend = match test_image {
        Some(image) => Backend::Rust {
            image,
            sandbox: OnceCell::new(),
        },
        None if start.is_none() => Backend::Host,
        None => return Err("--start requires --test-image".into()),
    };
    review(
        dir,
        Kind::Rust,
        Engine::parse(socket, start)?,
        test,
        backend,
    )
}

pub fn review_next_update(
    dir: &Path,
    socket: Option<&str>,
    start: Option<&str>,
    test: Option<&str>,
    test_image: &str,
    cache: &Path,
) -> Result<(Value, bool), String> {
    let script = test.unwrap_or("test");
    validate_script(script)?;
    let backend = Backend::Npm {
        image: test_image,
        cache,
        sandbox: OnceCell::new(),
    };
    review(
        dir,
        Kind::Next,
        Engine::parse(socket, start)?,
        Some(script),
        backend,
    )
}

fn validate_script(script: &str) -> Result<(), String> {
    if script.is_empty()
        || script.len() > 128
        || script.starts_with('-')
        || !script
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b":-._".contains(&c))
    {
        return Err("expected the name of an npm script".into());
    }
    Ok(())
}

// Keep one pinned test environment per review, but don't open Docker or any
// package cache until the baseline scan confirms the requested advisory.
enum Backend<'a> {
    Host,
    Rust {
        image: &'a str,
        sandbox: OnceCell<Result<RustReview<'a>, String>>,
    },
    Npm {
        image: &'a str,
        cache: &'a Path,
        sandbox: OnceCell<Result<NpmReview<'a>, String>>,
    },
}

fn review(
    dir: &Path,
    kind: Kind,
    engine: Engine<'_>,
    test: Option<&str>,
    backend: Backend<'_>,
) -> Result<(Value, bool), String> {
    let inputs = Bundle::open(dir).map_err(|e| e.to_string())?;
    let plan = inputs.read("plan.json").map_err(|e| e.to_string())?;
    let db = catalog::database(&inputs, kind)?;
    let project = dir.join("source");
    let source = files::Source::read(&project, kind)?;
    let runner = WorkspaceRunner {
        engine,
        backend,
        kind,
        project: &project,
        source: &source,
        test,
        tests: Vec::new(),
        scanner: &mut Scanner::open(&project)?,
        scans: BTreeMap::new(),
    };
    evaluate(runner, &plan, &db, |name| {
        inputs.read(name).map_err(|e| e.to_string())
    })
}

fn evaluate(
    mut runner: WorkspaceRunner<'_, '_>,
    plan: &[u8],
    db: &[u8],
    read: impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<(Value, bool), String> {
    let kind = runner.kind;
    let source = runner.source;
    let mut report = remediation::review(
        kind,
        plan,
        &source.files[runner.lock_name()].bytes,
        read,
        db,
        &mut runner,
    )?;
    runner.scanner.verify_executable()?;
    let changed = report.validation.recommended.is_some()
        && !files::Source::read(runner.project, kind)
            .is_ok_and(|current| current.hash == source.hash);
    if changed {
        report.validation.recommended = None;
    }
    let recommended = report.validation.recommended.is_some();
    Ok((
        json!({
            "schema": 1,
            "kind": kind,
            "test_scope": runner.scope(),
            "test_environment": match &runner.backend {
                Backend::Rust {image, ..} => json!({"kind": "docker_loopback", "image": image, "libtest_threads": 1}),
                Backend::Npm {image, ..} => json!({"kind": "docker_loopback", "image": image}),
                Backend::Host => json!({"kind": "host_sandbox"}),
            },
            "source_sha256": source.hash,
            "decision": if recommended { "recommend" } else { "hold" },
            "reason": if recommended {
                "target_advisory_cleared_no_new_findings_both_tests_passed"
            } else if changed {
                "source_changed"
            } else {
                "no_eligible_candidate"
            },
            "validation": report.validation,
            "findings": report.findings,
            "test_diagnostics": runner.tests,
        }),
        recommended,
    ))
}

struct WorkspaceRunner<'a, 'image> {
    engine: Engine<'a>,
    backend: Backend<'image>,
    kind: Kind,
    project: &'a Path,
    source: &'a files::Source,
    test: Option<&'a str>,
    tests: Vec<Value>,
    scanner: &'a mut Scanner,
    scans: BTreeMap<String, Capture>,
}

impl WorkspaceRunner<'_, '_> {
    fn lock_name(&self) -> &'static str {
        match self.kind {
            Kind::Next => "package-lock.json",
            Kind::Rust => "Cargo.lock",
        }
    }

    fn scope(&self) -> String {
        if let Backend::Npm { .. } = self.backend {
            let script = self.test.expect("npm script selected");
            return format!(
                "npm ci --offline --ignore-scripts --no-audit --no-fund --include=dev && npm run --offline --ignore-scripts --no-audit --no-fund {script}"
            );
        }
        let environment = if matches!(self.backend, Backend::Rust { .. }) {
            " --jobs 1 --no-fail-fast"
        } else {
            ""
        };
        let targets = match self.test {
            Some(name) => format!("--test {name}"),
            None => "--all-targets".into(),
        };
        format!("cargo test --workspace --frozen{environment} {targets}")
    }
}

impl Runner for WorkspaceRunner<'_, '_> {
    fn public_scan_kind(&self) -> Option<Kind> {
        Some(self.kind)
    }

    fn image(&self) -> &str {
        match &self.backend {
            Backend::Rust { image, .. } | Backend::Npm { image, .. } => image,
            Backend::Host => "host_sandbox",
        }
    }

    fn versions(&self) -> Result<String, String> {
        Ok(self.scanner.version.clone())
    }

    fn scan(&mut self, database: &[u8], lock: &[u8]) -> Result<Capture, String> {
        let input = format!("{}:{}", digest(database), digest(lock));
        if let Some(scan) = self.scans.remove(&input) {
            return Ok(scan);
        }
        self.scanner
            .scan(
                self.kind,
                scanner::lock_name(self.kind),
                lock,
                database,
                false,
            )
            .map(|(raw, _)| raw)
    }

    fn test(
        &mut self,
        lock: &[u8],
        package: &str,
        version: &str,
    ) -> Result<(String, Capture), String> {
        let mut files = self.source.files.clone();
        files
            .get_mut(self.lock_name())
            .ok_or("missing lockfile")?
            .bytes = lock.to_vec();
        let snapshot = files::Source {
            hash: files::fingerprint(&files),
            lock: digest(lock),
            files,
            overlays: Vec::new(),
            required_crates: Vec::new(),
            runtime_targets: Vec::new(),
        };
        let archive = |name, probe, npm: Option<&NpmReview<'_>>| {
            archive(|tar| {
                append(tar, Path::new(name), probe, 0o644)?;
                for (path, input) in &snapshot.files {
                    append(
                        tar,
                        &Path::new("project").join(path),
                        &input.bytes,
                        input.mode,
                    )?;
                }
                if let Some(sandbox) = npm {
                    sandbox.append_cache(tar, lock)?;
                } else {
                    cargo::export::append_cache(tar, lock)?;
                }
                Ok(())
            })
            .map_err(|e| e.to_string())
        };
        let (input, capture) = match &self.backend {
            Backend::Rust { image, sandbox } => {
                let sandbox = sandbox
                    .get_or_init(|| RustReview::new(image, &self.engine.resolve(image)?))
                    .as_ref()
                    .map_err(Clone::clone)?;
                let mut contents = archive("net-probe.rs", rust_review::LOOPBACK_PROBE, None)?;
                let exported = archive_digest(&mut contents).map_err(|e| e.to_string())?;
                (
                    remediation::input_id(
                        &snapshot.hash,
                        &exported,
                        &sandbox.recipe(&self.scope()),
                    ),
                    sandbox.test(contents, self.test)?,
                )
            }
            Backend::Npm {
                image,
                cache,
                sandbox,
            } => {
                let sandbox = sandbox
                    .get_or_init(|| NpmReview::new(image, &self.engine.resolve(image)?, cache))
                    .as_ref()
                    .map_err(Clone::clone)?;
                let mut contents =
                    archive("net-probe.cjs", npm_review::LOOPBACK_PROBE, Some(sandbox))?;
                let exported = archive_digest(&mut contents).map_err(|e| e.to_string())?;
                (
                    remediation::input_id(
                        &snapshot.hash,
                        &exported,
                        &sandbox.recipe(&self.scope()),
                    ),
                    sandbox.test(
                        contents,
                        self.test.expect("npm script selected"),
                        package,
                        version,
                    )?,
                )
            }
            Backend::Host => host::review_rust(self.project, &snapshot, self.test)?,
        };
        let stdout = String::from_utf8_lossy(&capture.stdout);
        let stderr = String::from_utf8_lossy(&capture.stderr);
        let loopback = stdout.lines().next() == Some(LOOPBACK_READY);
        let isolated = !matches!(self.backend, Backend::Host);
        if isolated && capture.code == Some(0) && !loopback {
            return Err("Docker test did not verify loopback isolation".into());
        }
        let reason = match (capture.failure, capture.code) {
            (Some(Failure::Timeout), _) => "timeout",
            (Some(Failure::OutputLimit), _) => "output_limit",
            (None, Some(0)) => "passed",
            (None, Some(24)) if isolated => "isolation_setup_failed",
            (None, Some(125)) if isolated => "docker_test_start_failed",
            (None, Some(25)) if self.kind == Kind::Next => "npm_script_missing",
            (None, Some(20)) if self.kind == Kind::Next && stderr.contains("ENOTCACHED") => {
                "missing_offline_dependency"
            }
            (None, Some(20)) if self.kind == Kind::Next => "npm_install_failed",
            (None, Some(21)) if self.kind == Kind::Next => "installed_version_mismatch",
            (None, Some(22))
                if self.kind == Kind::Next
                    && stdout.contains("Downloading swc package ")
                    && stderr.contains("downloadNativeNextSwc") =>
            {
                "next_swc_unavailable_offline"
            }
            (None, Some(22)) if self.kind == Kind::Next => "npm_script_failed",
            _ if stderr.contains("failed to download ")
                && (stderr.contains("--offline was specified")
                    || stderr.contains("--frozen was specified")) =>
            {
                "missing_offline_dependency"
            }
            _ if self.kind == Kind::Rust
                && (capture.code == Some(137) || stderr.contains("signal: 9, SIGKILL")) =>
            {
                "cargo_process_killed"
            }
            _ if stdout.contains("test result: FAILED") => "tests_failed",
            _ if self.kind == Kind::Next => "npm_test_command_failed",
            _ => "cargo_test_command_failed",
        };
        let failed_tests: Vec<_> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("test ")?.strip_suffix(" ... FAILED"))
            .filter(|name| {
                name.len() <= 160
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_:.-".contains(&c))
            })
            .take(12)
            .collect();
        self.tests.push(json!({
            "lock_sha256": snapshot.lock,
            "reason": reason,
            "failed_tests": failed_tests,
            "counts": (self.kind == Kind::Rust).then(|| test_counts(&stdout)),
            "loopback_verified": isolated.then_some(loopback),
            "install_passed": (self.kind == Kind::Next).then(||
                stdout.lines().any(|line| line == "concierge: npm ci passed")),
        }));
        Ok((input, capture))
    }
}

fn test_counts(stdout: &str) -> Value {
    let mut counts = [0u64; 6];
    for line in stdout.lines() {
        let Some(summary) = line.strip_prefix("test result: ") else {
            continue;
        };
        let mut fields = summary.split_whitespace().skip(1).step_by(2);
        let values = std::array::from_fn::<_, 5, _>(|_| fields.next()?.parse::<u64>().ok());
        if values.iter().all(Option::is_some) {
            counts[0] += 1;
            for (total, value) in counts[1..].iter_mut().zip(values.into_iter().flatten()) {
                *total = total.saturating_add(value);
            }
        }
    }
    json!({
        "groups": counts[0],
        "passed": counts[1],
        "failed": counts[2],
        "ignored": counts[3],
        "measured": counts[4],
        "filtered_out": counts[5],
    })
}
