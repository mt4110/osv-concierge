//! Local guard composition. Git controls the staged input only.
mod admission;
pub mod artifact;
mod chain;
mod engines;
pub mod guest;
pub mod image;
mod isolate;
mod lifecycle;
pub mod nixos;
mod pack;
mod probe;
mod record;
mod session;
pub mod setup;
mod snapshot;
mod staged;
mod store;
pub mod supply;
mod trivy_db;
mod trivy_os;
mod trust;
mod utc;
mod workers;
pub mod worktree;

pub use staged::staged;
pub(crate) const LINUX: bool = cfg!(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu"
));
pub(crate) const SUPPORTED: bool = cfg!(all(target_os = "macos", target_arch = "aarch64")) || LINUX;
/// The same OSV lifecycle applies to guard, check and review.
pub(crate) fn osv_allowed() -> Result<(), &'static str> {
    if !crate::guard::SUPPORTED {
        return Ok(());
    }
    let check = || {
        let now = trust::now()?;
        if let Some(active) = store::active(None, now, false)? {
            active.record.detector(lifecycle::Detector::Osv, now)?;
        }
        Ok(())
    };
    check().map_err(|issue| match issue {
        Issue::Missing(reason) | Issue::Error(reason) => reason,
    })
}

pub(crate) fn stopped_osv(reason: &str) -> Option<&'static str> {
    match reason {
        "tool_support_ended" => Some("tool_support_ended"),
        "tool_retired" => Some("tool_retired"),
        "key_revoked" => Some("key_revoked"),
        _ => None,
    }
}
use std::{fs, io::Write, path::Path};
use trust::Issue;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Tool {
    Secret,
    Docker,
}
const TOOLS: [Tool; 2] = [Tool::Secret, Tool::Docker];

const STANDARD: &[u8] = b"minVersion = \"8.30.1\"\n\n[extend]\nuseDefault = true\n";
const FIXTURE: &[u8] = br#"minVersion = "8.30.1"

[extend]
useDefault = true

[[rules]]
id = "concierge-test-secret"
description = "Local fixture marker"
regex = '''\bCONCIERGE_TEST_SECRET_[A-Z0-9]{16}\b'''
"#;
const MAX_SECONDS: u64 = 90;

fn write_input(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(dir.join(name))?
        .write_all(bytes)
}
