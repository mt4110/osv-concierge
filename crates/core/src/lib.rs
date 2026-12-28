//! Deterministic decisions and workflows. Callers supply bytes and execution capabilities.
#![no_std]

extern crate alloc;

pub mod assemble;
pub mod check;
pub mod digest;
pub mod ecs;
pub mod guard;
mod npm_lock;
pub mod osv;
pub mod release;
pub mod replay;
pub mod staged;
mod strict_json;
pub mod update;

/// Per-input byte budget shared by the CLI, Git blobs and update plans.
pub const MAX_INPUT: u64 = 16 * 1024 * 1024;

/// Parse untrusted registry or manifest JSON with the same duplicate-key rules as lockfiles.
pub fn read_json(bytes: &[u8]) -> Result<serde_json::Value, alloc::string::String> {
    strict_json::decode(bytes)
}
