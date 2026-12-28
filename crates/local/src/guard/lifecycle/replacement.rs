//! Catalog entry and storage for the native Betterleaks adapter.
use super::{Detector, INVALID, REVIEW_WINDOW, Result};
use crate::guard::{Issue, engines, store, trust};
use rustix::{fd::OwnedFd, fs::Mode};
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

pub(in crate::guard) const NAME: &str = "betterleaks";
const HASH: &str = "sha256:1da6e503b2355f256c781cbaf74ddc9afb92413acf8c6123710b77b7af324474";
fn object() -> String {
    format!("{NAME}-{}", &HASH[7..])
}
pub(in crate::guard) const SIZE: u64 = 26_934_402;
pub(in crate::guard) const POLICY: &str = "betterleaks-2.0.3-native-v1";
const PUBLISHED: u64 = 1_797_446_004;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::guard) struct Replacement {
    pub checked: u64,
    support_end: Option<u64>,
}

impl Replacement {
    pub fn new(checked: u64, support_end: Option<u64>) -> Result<Self> {
        // The replacement catalog contains only the Darwin binary.
        if crate::guard::LINUX
            || checked < PUBLISHED
            || checked.checked_add(REVIEW_WINDOW).is_none()
            || support_end.is_some_and(|end| end <= checked)
        {
            return Err(INVALID);
        }
        Ok(Self {
            checked,
            support_end,
        })
    }
    pub fn keeps_support_limit(self, old: Self) -> bool {
        old.support_end
            .is_none_or(|old| self.support_end.is_some_and(|end| end <= old))
    }
    pub fn deadline(self) -> u64 {
        let review = self.checked + REVIEW_WINDOW;
        review.min(self.support_end.unwrap_or(review))
    }
    pub fn check(self, now: u64) -> Result<()> {
        if now < self.checked {
            return Err(Issue::Error("clock_error"));
        }
        if self.support_end.is_some_and(|end| now >= end) {
            return Err(Issue::Missing("tool_support_ended"));
        }
        if now >= self.deadline() {
            return Err(Issue::Missing("approval_expired"));
        }
        Ok(())
    }
    pub fn parse(value: &Value, issued: u64) -> Result<Self> {
        let checked = value["checked_at"].as_u64().ok_or(INVALID)?;
        if checked > issued {
            return Err(INVALID);
        }
        Self::new(checked, value["support_end"].as_u64())
    }
    pub fn payload(self) -> Value {
        json!({"name":NAME,"version":"2.0.3","replaces":Detector::Gitleaks.name(),"license":"MIT",
            "source":"https://github.com/betterleaks/betterleaks/releases/download/v2.0.3/betterleaks_2.0.3_darwin_arm64.tar.gz",
            "archive_sha256":"sha256:66b4ee570aeb0a8183503c89f39c5f619a526756ddc07ceaf67e7903754b7fce",
            "sha256":HASH,"size":SIZE,"policy":POLICY,
            "config_hash":engines::betterleaks::CONFIG,"checked_at":self.checked,"support_end":self.support_end,
            "expires_at":self.deadline()})
    }
}

fn verify(dir: &OwnedFd, name: &str, out: &mut impl Write) -> Result<()> {
    trust::verify_binary(dir, name, SIZE, HASH, out)
}
pub(in crate::guard) struct Betterleaks {
    _temp: tempfile::TempDir,
    pub path: PathBuf,
}
impl Betterleaks {
    pub fn supplied(dir: &OwnedFd) -> Result<bool> {
        store::dir::exists(dir, NAME)
    }
    pub fn input(dir: &OwnedFd) -> Result<()> {
        verify(dir, NAME, &mut io::sink())
    }
    pub fn installed(dir: &OwnedFd) -> Result<()> {
        verify(dir, &object(), &mut io::sink())
    }
    pub fn issue(dir: &OwnedFd, out: &Path) -> Result<()> {
        let mut file = Self::file(&out.join(NAME))?;
        verify(dir, NAME, &mut file)?;
        file.sync_all().map_err(store::dir::io)
    }
    fn file(path: &Path) -> Result<std::fs::File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o500)
            .open(path)
            .map_err(store::dir::io)
    }
    fn copy(root: &Path, dir: &OwnedFd, name: &str) -> Result<Self> {
        let temp = trust::temp(root)?;
        let path = temp.path().join(NAME);
        verify(dir, name, &mut Self::file(&path)?)?;
        Ok(Self { _temp: temp, path })
    }
    pub fn prepare(root: &Path) -> Result<Self> {
        Self::copy(root, &store::installed(Some(root))?, &object())
    }
    pub fn install(
        root: &Path,
        dir: &OwnedFd,
        store_dir: &OwnedFd,
        check: impl Fn() -> Result<()>,
    ) -> Result<()> {
        let copy = Self::copy(root, dir, NAME)?;
        engines::betterleaks::probe(root, &copy.path, check)?;
        if Self::installed(store_dir).is_err() {
            store::dir::replace(store_dir, &object(), Mode::RWXU, |out| {
                verify(dir, NAME, out)
            })?;
        }
        Self::installed(store_dir)
    }
}
