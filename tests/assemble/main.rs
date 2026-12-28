#![cfg(unix)]

mod cases;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

const EXAMPLE: &str = "examples/rollback-evidence";
const LIMIT: u64 = 16 * 1024 * 1024;

struct Bundle(PathBuf);

impl Bundle {
    fn new() -> Self {
        static DIRECTORY_ID: AtomicU64 = AtomicU64::new(0);
        let path = loop {
            let id = DIRECTORY_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("concierge-test-{}-{id}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => break path,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        };
        for entry in fs::read_dir(EXAMPLE).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), path.join(entry.file_name())).unwrap();
        }
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn edit(&self, name: &str, update: impl FnOnce(&mut Value)) {
        let mut value: Value = serde_json::from_slice(&fs::read(self.file(name)).unwrap()).unwrap();
        update(&mut value);
        fs::write(self.file(name), serde_json::to_vec(&value).unwrap()).unwrap();
    }

    fn replace_evidence(&self, name: &str, bytes: &[u8], reference: &str) {
        fs::write(self.file(name), bytes).unwrap();
        self.edit("manifest.json", |manifest| {
            let digest: String = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            manifest.pointer_mut(reference).unwrap()["sha256"] = json!(digest);
        });
    }

    fn edit_evidence(&self, name: &str, reference: &str, update: impl FnOnce(&mut Value)) {
        let mut value: Value = serde_json::from_slice(&fs::read(self.file(name)).unwrap()).unwrap();
        update(&mut value);
        self.replace_evidence(name, &serde_json::to_vec(&value).unwrap(), reference);
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

use std::os::unix::fs::DirBuilderExt;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
}
fn assemble(path: impl AsRef<Path>) -> Output {
    cli().arg("assemble").arg(path.as_ref()).output().unwrap()
}
fn replay(bytes: &[u8]) -> Output {
    let mut child = cli()
        .args(["replay", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}
fn rejected(bundle: &Bundle, reason: &str) {
    let out = assemble(&bundle.0);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains(reason), "{stderr}");
    assert!(!stderr.contains("token-not-for-output"), "{stderr}");
}
