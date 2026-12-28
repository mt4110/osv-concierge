//! Local, append-only signed feeds. Caller holds both latest digests outside
//! the two stores. Directory enumeration alone cannot detect suffix removal.
mod database;
mod journal;
pub mod watch;
pub use database::{Database, issue_database, update_database};
pub use journal::{Journal, append, verify_history};

use super::{Bundle, Kind, output, read_file, signature, store};
use crate::update::bundle::{DATABASE_LIMIT, open_dir};
use concierge_core::{
    MAX_INPUT,
    digest::digest,
    update::rescan::{
        Checkpoint, History, Status,
        archive::Stream,
        ledger::{FIRST, Feed, Release, Segment},
    },
};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rustix::fs::{self, Dir, Mode};
use serde_json::{Value, json};
use std::path::Path;

const DB: &[u8] = b"osv-concierge/database/v1\0";
const LOG: &[u8] = b"osv-concierge/rescan-history/v1\0";
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn sign(key: &SigningKey, domain: &[u8], bytes: &[u8]) -> Result<[u8; 64], String> {
    let msg = [domain, bytes].concat();
    let sig = key.sign(&msg);
    key.verifying_key()
        .verify_strict(&msg, &sig)
        .map_err(|_| "signature self-check failed")?;
    Ok(sig.to_bytes())
}
fn outside(path: &Path, root: &Path) -> Result<(), String> {
    if path
        .canonicalize()
        .map_err(err)?
        .starts_with(root.canonicalize().map_err(err)?)
    {
        return Err("trusted key or output must be outside inputs".into());
    }
    Ok(())
}

struct Chain {
    root: Bundle,
    count: u64,
}
impl Chain {
    fn open(path: &Path) -> Result<Self, String> {
        Self::from_bundle(Bundle::open(path).map_err(err)?)
    }
    fn from_bundle(root: Bundle) -> Result<Self, String> {
        let mut count = 0;
        for entry in Dir::read_from(&root.0).map_err(err)? {
            let entry = entry.map_err(err)?;
            let name = entry.file_name().to_str().map_err(err)?;
            if !matches!(name, "." | "..") {
                if name.len() != 12 || !name.bytes().all(|c| c.is_ascii_digit()) {
                    return Err("unexpected entry in ledger directory".into());
                }
                count += 1;
            }
        }
        Ok(Self { root, count })
    }
    fn entry(&self, n: u64) -> Result<Bundle, String> {
        open_dir(&self.root.0, &format!("{n:012}"))
            .map(Bundle)
            .map_err(|_| format!("missing or invalid ledger entry {n}"))
    }
    // CREATE EXCLUSIVE reserves the only possible successor for concurrent writers.
    // An incomplete directory blocks future operations until explicitly recovered.
    fn reserve(&self) -> Result<Bundle, String> {
        let n = self.count + 1;
        fs::mkdirat(&self.root.0, format!("{n:012}"), Mode::RWXU).map_err(err)?;
        self.entry(n)
    }
    fn sync(&self, dir: &Bundle) -> Result<(), String> {
        fs::fsync(&dir.0).map_err(err)?;
        fs::fsync(&self.root.0).map_err(err)
    }
}
fn pin(actual: &str, expected: &str) -> Result<(), String> {
    if actual != expected {
        return Err("external head mismatch: rollback, deletion or fork".into());
    }
    Ok(())
}

// Validate everything and sign in memory before selecting the publication path.
struct Prepared {
    chain: Chain,
    files: std::collections::BTreeMap<String, Vec<u8>>,
    summary: Value,
}
impl Prepared {
    fn write(&self, dir: &Bundle) -> Result<(), String> {
        for (name, bytes) in &self.files {
            store(dir, name, bytes.as_slice()).map_err(err)?;
        }
        Ok(())
    }
    fn commit(self) -> Result<Value, String> {
        let dir = self.chain.reserve()?;
        self.write(&dir)?;
        self.chain.sync(&dir)?;
        Ok(self.summary)
    }
}
