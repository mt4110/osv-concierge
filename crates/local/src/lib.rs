//! Operating-system adapters. No argument parsing, user output or exit codes.
#[cfg(unix)]
mod evidence;
#[cfg(unix)]
mod files;
pub mod git;
#[cfg(unix)]
pub mod guard;
#[cfg(unix)]
mod update;

#[cfg(unix)]
pub use evidence::assemble;
#[cfg(unix)]
pub use update::{
    Project, Release, Rescan, ReviewOptions, build_proof, build_release, build_remediation, check,
    fleet, keygen, ledger, plan_remediation, profile, rescan_remediation, review_next_update,
    review_project, review_rust_update, scan_lockfile, trace_ecs, trace_release, trace_remediation,
    validate, verify_proof, verify_release, verify_remediation,
};
