//! Independent offline checks bound to one frozen Docker archive.
mod application;
mod archive;
mod configuration;
mod layers;
mod report;
mod secret_batch;

use super::{
    Tool,
    admission::Admission,
    isolate, snapshot as input, trivy_db as database, trivy_os,
    trust::{self, Issue, Verified},
};
use concierge_core::guard::image::{
    self, Application, Checks, Identity, Inventory, Report, Scan, Secrets,
};
use serde_json::Value;
use std::path::Path;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Issue>;
const MAX_IMAGE: u64 = 512 * 1024 * 1024;

pub fn inspect(path: &Path, feed: Option<(&Path, &str)>) -> Report {
    let mut evidence = Evidence::default();
    let checks = scan(path, feed, &mut evidence).unwrap_or_else(|issue| Checks {
        os: blocked(issue),
        app: blocked(issue),
        configuration: blocked(issue),
        metadata: blocked(issue),
        final_state: blocked(issue),
        historical: blocked(issue),
    });
    image::assess(
        evidence.sha,
        evidence.image,
        evidence.db.map(|db| db.metadata),
        checks,
    )
}

fn blocked<T>(issue: Issue) -> Scan<T> {
    match issue {
        Issue::Missing(reason) => Scan::Missing(reason),
        Issue::Error(reason) => Scan::Failed(reason),
    }
}

fn assessed<T>(result: Result<(T, Option<&'static str>)>) -> Scan<T> {
    match result {
        Ok((report, gap)) => Scan::Scanned(report, gap),
        Err(issue) => blocked(issue),
    }
}

#[derive(Default)]
struct Evidence {
    sha: [u8; 32],
    image: Option<Identity>,
    db: Option<database::Bound>,
}

fn scan(path: &Path, feed: Option<(&Path, &str)>, e: &mut Evidence) -> Result<Checks> {
    if !crate::guard::SUPPORTED {
        return Err(Issue::Missing("platform_unverified"));
    }
    // This mode scans one file, with no project traversal or local settings.
    let root = std::path::absolute(path).map_err(|_| Issue::Error("image_archive_invalid"))?;
    let input = input::temp(&root)?;
    let snapshot = input::Frozen::create(
        path,
        input.path().join("image.tar"),
        MAX_IMAGE,
        "image_archive_invalid",
    )?;
    e.sha = snapshot.sha;
    let saved = archive::identify(&snapshot)?;
    let admitted = Admission::read(&root);
    let context = Context {
        root: &root,
        input: input.path(),
        snapshot: &snapshot,
        saved: &saved,
    };
    let configuration = assessed(configuration::inspect(&saved.config));
    let (os, app) = context
        .dependencies(admitted.as_ref(), feed, &mut e.db)
        .unwrap_or_else(|issue| (blocked(issue), blocked(issue)));
    let (metadata, final_state, historical) = context
        .secrets(admitted.as_ref())
        .unwrap_or_else(|issue| (blocked(issue), blocked(issue), blocked(issue)));
    snapshot.recheck()?;
    // Secret inspection may outlive the Trivy DB or its approval. Only
    // downgrade checks that actually produced a report.
    let (os, app) = match (&e.db, &admitted) {
        (Some(db), Ok(admission)) => {
            let result = db.finish(&root, admission);
            (finalize(os, result), finalize(app, result))
        }
        _ => (os, app),
    };
    e.image = Some(saved.identity);
    Ok(Checks {
        os,
        app,
        configuration,
        metadata,
        final_state,
        historical,
    })
}

fn finalize<T>(scan: Scan<T>, status: Result<Option<&'static str>>) -> Scan<T> {
    match (scan, status) {
        (Scan::Scanned(_, _), Err(issue)) => blocked(issue),
        (scan, Ok(Some(gap))) => scan.with_gap(gap),
        (scan, _) => scan,
    }
}

struct Context<'a> {
    root: &'a Path,
    input: &'a Path,
    snapshot: &'a input::Frozen,
    saved: &'a archive::Saved,
}

impl Context<'_> {
    fn dependencies(
        &self,
        admitted: std::result::Result<&Admission, &Issue>,
        feed: Option<(&Path, &str)>,
        evidence: &mut Option<database::Bound>,
    ) -> Result<(Scan<Inventory>, Scan<Application>)> {
        if self.saved.layers.is_empty() {
            return Ok((
                Scan::Missing("image_package_inventory_missing"),
                Scan::Missing("image_application_inventory_missing"),
            ));
        }
        let (db_file, pin) = feed.ok_or(Issue::Missing("image_db_missing"))?;
        let admitted = admitted.map_err(|issue| *issue)?;
        let record = admitted
            .record()
            .ok_or(Issue::Missing("approval_required"))?;
        record.check(Tool::Docker, trust::now()?)?;
        *evidence = Some(database::Bound::open(self.input, db_file, pin)?);
        let cache = self.input.join("cache");
        let exe = Verified::prepare(self.root, Tool::Docker, true)?;
        let exe_path = exe.path();
        let trivy = Trivy {
            root: self.root,
            exe: &exe_path,
            input: self.input,
            subject: self
                .snapshot
                .copy
                .to_str()
                .ok_or(Issue::Error("image_archive_invalid"))?,
            cache: cache.to_str().ok_or(Issue::Error("image_db_invalid"))?,
            saved: self.saved,
        };
        let verify_approval = || admitted.recheck(&Admission::read(self.root), Tool::Docker);
        verify_approval()?;
        let os = trivy.run("os", |value, log| {
            trivy_os::parse_os(value, log, trivy.subject)
        });
        // Re-evaluate admission between the runs. A scanner or parser failure in
        // one scope is separate from a changed input or revoked tool.
        let app = match verify_approval() {
            Ok(()) => trivy.run("library", application::parse),
            Err(issue @ Issue::Missing("approval_expired")) => blocked(issue),
            Err(issue) => return Err(issue),
        };
        exe.recheck(self.root, true)?;
        Ok((os, app))
    }

    fn secrets(
        &self,
        admitted: std::result::Result<&Admission, &Issue>,
    ) -> Result<(Scan<Secrets>, Scan<Secrets>, Scan<Secrets>)> {
        let admitted = admitted.map_err(|issue| *issue)?;
        let record = admitted
            .record()
            .ok_or(Issue::Missing("approval_required"))?;
        if admitted.replaces_secret() {
            return Err(Issue::Missing("image_secret_scanner_unsupported"));
        }
        record.check(Tool::Secret, trust::now()?)?;
        let exe = Verified::prepare(self.root, Tool::Secret, true)?;
        let path = exe.path();
        let approval = || admitted.recheck(&Admission::read(self.root), Tool::Secret);
        approval()?;
        let metadata = assessed(configuration::secrets(self.root, &path, &self.saved.config));
        let (final_state, historical) = match approval()
            .and_then(|()| layers::inspect(self.root, &path, self.snapshot, self.saved, approval))
        {
            Ok((current, old)) => (assessed(Ok(current)), assessed(Ok(old))),
            Err(issue) => (blocked(issue), blocked(issue)),
        };
        exe.recheck(self.root, true)?;
        match approval() {
            Ok(()) => Ok((metadata, final_state, historical)),
            Err(Issue::Missing("approval_expired")) => Ok((
                metadata.with_gap("approval_expired"),
                final_state.with_gap("approval_expired"),
                historical.with_gap("approval_expired"),
            )),
            Err(issue) => Err(issue),
        }
    }
}

struct Trivy<'a> {
    root: &'a Path,
    exe: &'a Path,
    input: &'a Path,
    subject: &'a str,
    cache: &'a str,
    saved: &'a archive::Saved,
}
impl Trivy<'_> {
    fn run<T>(
        &self,
        kind: &'static str,
        parse: impl FnOnce(&Value, &[u8]) -> Result<(T, Option<&'static str>)>,
    ) -> Scan<T> {
        let scan = || {
            let scratch = input::temp(self.root)?;
            let runner = if kind == "library" {
                isolate::run_image_application
            } else {
                isolate::run
            };
            let output = runner(
                self.exe,
                &[
                    "image",
                    "--input",
                    self.subject,
                    "--cache-dir",
                    self.cache,
                    "--cache-backend",
                    "memory",
                    "--offline-scan",
                    "--skip-db-update",
                    "--skip-java-db-update",
                    "--skip-check-update",
                    "--skip-vex-repo-update",
                    "--skip-version-check",
                    "--disable-telemetry",
                    "--scanners",
                    "vuln",
                    "--pkg-types",
                    kind,
                    "--parallel",
                    "1",
                    "--list-all-pkgs",
                    "--format",
                    "json",
                    "--ignorefile",
                    "",
                    "--no-progress",
                    "--timeout",
                    "18s",
                ],
                self.input,
                scratch.path(),
            )
            .map_err(|error| match error {
                isolate::Failure::Unavailable => Issue::Missing("isolation_unavailable"),
                isolate::Failure::Error => Issue::Error("scanner_error"),
            })?;
            let stdout = Zeroizing::new(output.stdout);
            let stderr = Zeroizing::new(output.stderr);
            if !output.status.success() {
                return Err(Issue::Error("scanner_error"));
            }
            let value = report::envelope(&stdout, self.subject, self.saved)?;
            parse(&value, &stderr)
        };
        match scan() {
            Ok((inventory, gap)) => Scan::Scanned(inventory, gap),
            Err(issue) => blocked(issue),
        }
    }
}
