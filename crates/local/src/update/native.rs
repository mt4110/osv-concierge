//! The daily scanner has no process capability. The only inputs are a lock and an OSV ZIP.
use super::archive;
use concierge_core::{
    osv::{Matcher, Package, Report},
    release::Kind,
    update::{Capture, LockInventory, LockScan},
};

use std::collections::BTreeSet;

pub(super) fn report(
    kind: Kind,
    db: &[u8],
    packages: &BTreeSet<Package>,
    control: bool,
) -> Result<Report, String> {
    let mut matcher = Matcher::new(kind, packages, control)?;
    archive::visit(db, |id, bytes| {
        matcher.push(id, bytes).map_err(|e| format!("{id}: {e}"))
    })?;
    Ok(matcher.finish()?)
}

pub(super) fn as_capture(scan: &LockScan) -> Result<Capture, String> {
    let empty = scan.findings.is_empty();
    let stdout = serde_json::to_vec(&scan.report).map_err(|_| "OSV 結果を出力できません。")?;
    Ok(Capture {
        stdout,
        stderr: Vec::new(),
        code: Some(if empty { 0 } else { 1 }),
        failure: None,
    })
}

pub(super) fn scan(
    kind: Kind,
    db: &[u8],
    inventory: &LockInventory,
    control: bool,
) -> Result<LockScan, String> {
    inventory.verify_report(report(kind, db, inventory.coordinates(), control)?)
}
