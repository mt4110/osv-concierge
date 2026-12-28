//! Bind a single local snapshot and Docker image to the comparison workflow.
mod build;
pub(crate) use build::load_signing_key;
pub(crate) use build::worktree_candidates;
pub use build::{
    Project, Release, Rescan, ReviewOptions, build_proof, build_release, build_remediation, keygen,
    ledger, plan_remediation, rescan_remediation, review_next_update, review_project,
    review_rust_update, trace_ecs, trace_release, trace_remediation, verify_proof, verify_release,
    verify_remediation,
};
#[path = "update/native/archive.rs"]
mod archive;
mod bundle;
pub mod check;
pub mod fleet;
#[cfg(test)]
mod native;
pub mod profile;
mod runner;
pub(crate) mod scanner;

use bundle::{Bundle, DATABASE_LIMIT, Snapshot, archive_digest, scan_archive};
use concierge_core::{
    MAX_INPUT,
    digest::digest,
    release::Kind,
    update::{Capture, Prepared, ResultReport, Runner, ValidatedPlan},
};
use runner::Docker;
use serde_json::{Value, json};
use std::path::Path;

pub fn scan_lockfile(kind: Kind, lock: &Path, database: &Path) -> Result<(Value, bool), String> {
    let read = |path: &Path, limit| {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("invalid input path")?;
        let dir = Bundle::open(parent).map_err(|e| e.to_string())?;
        Ok::<_, String>(
            crate::files::read_file(&dir.0, name, limit, "input exceeds size limit")
                .map_err(|e| e.to_string())?
                .bytes,
        )
    };
    let project = lock
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let lock = read(lock, MAX_INPUT)?;
    let database = read(database, DATABASE_LIMIT)?;
    let mut scanner = scanner::Scanner::open(project)?;
    let (_, scan) = scanner.scan(kind, scanner::lock_name(kind), &lock, &database, false)?;
    let affected = !scan.findings.is_empty();
    Ok((
        json!({"schema":2,"kind":kind,"scanner":scanner.version,
        "lock_sha256":digest(&lock),"database_sha256":digest(&database),
        "packages":scan.packages,
        "findings":scan.findings,"osv":scan.report}),
        affected,
    ))
}

pub fn validate(dir: &Path, image: &str, socket: &str) -> Result<ResultReport, String> {
    with_inputs(dir, image, socket, |prepared, runner, database| {
        prepared.evaluate(runner, database)
    })
}

fn with_inputs<T>(
    dir: &Path,
    image: &str,
    socket: &str,
    use_inputs: impl FnOnce(Prepared<'_>, &mut LocalRunner<'_>, &[u8]) -> Result<T, String>,
) -> Result<T, String> {
    let bundle = Bundle::open(dir).map_err(|e| format!("bundle: {e}"))?;
    let plan = ValidatedPlan::parse(&bundle.read("plan.json").map_err(|e| format!("plan: {e}"))?)?;
    let snapshot = bundle
        .snapshot()
        .map_err(|e| format!("source snapshot: {e}"))?;
    let prepared = plan.prepare(snapshot.lockfile(), |name| {
        bundle.read(name).map_err(|e| e.to_string())
    })?;
    let database = bundle
        .database()
        .map_err(|e| format!("OSV npm database: {e}"))?;
    let mut runner = LocalRunner {
        docker: Docker::new(image, socket)?,
        snapshot: &snapshot,
    };
    use_inputs(prepared, &mut runner, &database)
}

struct LocalRunner<'a> {
    docker: Docker<'a>,
    snapshot: &'a Snapshot,
}

impl Runner for LocalRunner<'_> {
    fn image(&self) -> &str {
        self.docker.image
    }
    fn versions(&self) -> Result<String, String> {
        self.docker.versions()
    }
    fn scan(&mut self, database: &[u8], lockfile: &[u8]) -> Result<Capture, String> {
        let archive = scan_archive(lockfile, database).map_err(|e| format!("scan archive: {e}"))?;
        self.docker.scan(archive)
    }
    fn test(
        &mut self,
        lockfile: &[u8],
        package: &str,
        version: &str,
    ) -> Result<(String, Capture), String> {
        let mut archive = self
            .snapshot
            .test_archive(lockfile)
            .map_err(|e| format!("test archive: {e}"))?;
        let input_sha256 = archive_digest(&mut archive).map_err(|e| e.to_string())?;
        let output = self.docker.test(archive, package, version)?;
        Ok((input_sha256, output))
    }
}
