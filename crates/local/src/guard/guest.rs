//! Offline analysis of a previously sealed guest inventory.
mod capture;
mod dpkg;

pub use capture::seal;

use super::{
    Issue, Tool,
    admission::Admission,
    isolate,
    snapshot::Frozen,
    trivy_db, trivy_os,
    trust::{self, Verified},
    write_input,
};
use concierge_core::{
    guard::{
        Outcome,
        guest::{self, Checks, Identity, Report},
        image::{Inventory, Scan},
    },
    read_json,
};
use std::path::Path;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Issue>;
const BAD_REPORT: Issue = Issue::Error("guest_report_invalid");

pub fn inspect(path: &Path, guest_id: &str, signer: &str, feed: Option<(&Path, &str)>) -> Report {
    let mut evidence = Evidence::default();
    let checks =
        collect(path, guest_id, signer, feed, &mut evidence).unwrap_or_else(|issue| Checks {
            identity: outcome(issue),
            freshness: Outcome::Missing("guest_identity_required"),
            packages: Scan::Missing("guest_identity_required"),
        });
    guest::assess(
        evidence.sha,
        evidence.digest,
        evidence.identity,
        evidence.database.map(|db| db.metadata),
        checks,
    )
}

#[derive(Default)]
struct Evidence {
    sha: [u8; 32],
    digest: Option<String>,
    identity: Option<Identity>,
    database: Option<trivy_db::Bound>,
}

fn collect(
    path: &Path,
    guest_id: &str,
    signer: &str,
    feed: Option<(&Path, &str)>,
    evidence: &mut Evidence,
) -> Result<Checks> {
    let root = std::path::absolute(path).map_err(|_| Issue::Error("guest_capture_invalid"))?;
    let input = trust::temp(&root)?;
    let frozen = Frozen::guest(
        path,
        input.path().join("capture.json"),
        capture::CAPTURE_LIMIT,
    )?;
    evidence.sha = frozen.sha;
    evidence.digest = Some(frozen.digest());
    let capture = capture::read(frozen.read()?, guest_id, signer)?;
    let now = trust::now()?;
    let initial = capture.identity.freshness(now);
    let packages = if matches!(initial, Outcome::Missing("guest_capture_clock_error")) {
        Scan::Missing("guest_capture_clock_error")
    } else {
        scan(&root, input.path(), &capture, feed, &mut evidence.database).unwrap_or_else(|issue| {
            match issue {
                Issue::Missing(code) => Scan::Missing(code),
                Issue::Error(code) => Scan::Failed(code),
            }
        })
    };
    frozen.recheck()?;
    let end = trust::now()?;
    if end < now {
        return Err(Issue::Error("clock_error"));
    }
    let freshness = capture.identity.freshness(end);
    evidence.identity = Some(capture.identity);
    Ok(Checks {
        identity: Outcome::Checked(Vec::new()),
        freshness,
        packages,
    })
}

fn outcome(issue: Issue) -> Outcome {
    match issue {
        Issue::Missing(reason) => Outcome::Missing(reason),
        Issue::Error(reason) => Outcome::Failed(reason),
    }
}

fn scan(
    root: &Path,
    input: &Path,
    capture: &capture::Capture,
    feed: Option<(&Path, &str)>,
    database: &mut Option<trivy_db::Bound>,
) -> Result<Scan<Inventory>> {
    let ledger = dpkg::Ledger::read(&capture.files.status)?;
    if !crate::guard::SUPPORTED {
        return Err(Issue::Missing("platform_unverified"));
    }
    let (db_path, pin) = feed.ok_or(Issue::Missing("image_db_missing"))?;
    let approval = Admission::read(root)?;
    let record = approval
        .record()
        .ok_or(Issue::Missing("approval_required"))?;
    record.check(Tool::Docker, trust::now()?)?;
    let db = database.insert(trivy_db::Bound::open(input, db_path, pin)?);
    let cache = input.join("cache");
    // Reconstruct only the three admitted files. Trivy has no VM disk,
    // hypervisor socket, credentials, operating services, or guest connection.
    let subject = input.join("rootfs");
    let etc = subject.join("etc");
    let dpkg = subject.join("var/lib/dpkg");
    std::fs::create_dir_all(&etc)
        .and_then(|()| std::fs::create_dir_all(&dpkg))
        .and_then(|()| write_input(&etc, "os-release", &capture.files.os_release))
        .and_then(|()| write_input(&etc, "debian_version", &capture.files.debian_version))
        .and_then(|()| write_input(&dpkg, "status", &capture.files.status))
        .map_err(|_| Issue::Error("temp_write_failed"))?;
    let exe = Verified::prepare(root, Tool::Docker, true)?;
    let scratch = trust::temp(root)?;
    let approval_check = || approval.recheck(&Admission::read(root), Tool::Docker);
    approval_check()?;
    let target = subject.to_str().ok_or(BAD_REPORT)?;
    let output = isolate::run(
        &exe.path(),
        &[
            "rootfs",
            "--cache-dir",
            cache.to_str().ok_or(BAD_REPORT)?,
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
            "os",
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
            target,
        ],
        input,
        scratch.path(),
    )
    .map_err(|e| match e {
        isolate::Failure::Unavailable => Issue::Missing("isolation_unavailable"),
        isolate::Failure::Error => Issue::Error("scanner_error"),
    })?;
    let stdout = Zeroizing::new(output.stdout);
    let stderr = Zeroizing::new(output.stderr);
    if !output.status.success() {
        return Err(Issue::Error("scanner_error"));
    }
    let (inventory, os_gap) = report(&stdout, &stderr, target, &capture.identity, &ledger)?;
    exe.recheck(root, true)?;
    let gap = db.finish(root, &approval)?;
    Ok(Scan::Scanned(inventory, gap.or(os_gap)))
}

fn report(
    stdout: &[u8],
    stderr: &[u8],
    target: &str,
    identity: &Identity,
    ledger: &dpkg::Ledger<'_>,
) -> Result<(Inventory, Option<&'static str>)> {
    let json = read_json(stdout).map_err(|_| BAD_REPORT)?;
    if json["SchemaVersion"] != 2
        || json["ArtifactType"] != "filesystem"
        || json["Trivy"]["Version"] != "0.77.0"
        || json["ArtifactName"] != target
        || json["Metadata"]["OS"]["Family"] != "debian"
        || json["Metadata"]["OS"]["Name"] != identity.debian_release
    {
        return Err(BAD_REPORT);
    }
    let rows = json["Results"][0]["Packages"]
        .as_array()
        .ok_or(BAD_REPORT)?;
    if !ledger.agrees(rows) {
        return Err(Issue::Missing("guest_inventory_incomplete"));
    }
    let (inventory, gap) = trivy_os::parse_os(&json, stderr, target).map_err(|issue| {
        if issue == trivy_os::BAD {
            BAD_REPORT
        } else {
            issue
        }
    })?;
    Ok((
        inventory,
        gap.or(ledger.unsettled().then_some("guest_inventory_unsettled")),
    ))
}
