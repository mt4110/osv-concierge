//! Default commit policy. One package produces at most one notice.
use crate::npm_lock::{Change, PackageChange};
use alloc::vec::Vec;

pub(crate) fn classify(package: &PackageChange) -> (bool, Vec<&'static str>) {
    let mut reasons = Vec::new();
    let mut block = false;
    if package.change == Change::Modified {
        if let Some(resolved) = package.resolved {
            let replaced = matches!(resolved, Change::Modified | Change::Removed);
            block |= package.same_version && replaced;
            reasons.push(match (resolved, package.same_version) {
                (Change::Added, _) => "resolved source added",
                (Change::Modified, true) => "resolved source changed without a version change",
                (Change::Removed, true) => "resolved source removed without a version change",
                (Change::Modified, false) => "resolved source changed",
                (Change::Removed, false) => "resolved source removed",
            });
        }
        if let Some(integrity) = package.integrity {
            block |= integrity == Change::Removed
                || (package.same_version && integrity == Change::Modified);
            reasons.push(match (integrity, package.same_version) {
                (Change::Added, _) => "integrity added",
                (Change::Modified, true) => "integrity changed without a version change",
                (Change::Modified, false) => "integrity changed",
                (Change::Removed, _) => "integrity removed",
            });
        }
    }
    if package
        .has_install_script
        .as_ref()
        .is_some_and(|script| script.after)
    {
        block |= package.same_version;
        reasons.push(if package.same_version {
            "install script added without a version change"
        } else {
            "install script added"
        });
    }
    (block, reasons)
}
