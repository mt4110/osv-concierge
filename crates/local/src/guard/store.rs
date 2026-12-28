//! A signed head in the tool store and an independent pin in the state directory.
//! The pin rename is the only commit point. Recovery never guesses the newest file.
pub(super) mod dir;
use super::{
    Tool,
    record::Record,
    trust::{
        self, Issue,
        Issue::{Error, Missing},
    },
};
use concierge_core::{
    digest::{digest, valid_digest},
    read_json,
};
use dir::{INVALID, exists, lock, os, private, read, save};
use rustix::{
    fd::OwnedFd,
    fs::{self, Mode},
};
use serde_json::json;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Issue>;
const DATA: &[&str] = &[".config", "osv-concierge", "guard", "managed"];
const PIN: &[&str] = &[".local", "state", "osv-concierge", "guard"];
const ROLLBACK: Issue = Error("approval_rollback");

pub(super) fn installed(root: Option<&Path>) -> Result<OwnedFd> {
    private(root, DATA, false)?.ok_or(ROLLBACK)
}
pub(super) fn object(tool: Tool) -> Result<String> {
    Ok(format!("{}-{}", tool.name(), &tool.pin()?[7..]))
}
pub(super) fn bundle(path: &Path) -> Result<OwnedFd> {
    fs::open(path, dir::DIR, Mode::empty()).map_err(|e| {
        if e == rustix::io::Errno::NOENT {
            Missing("bundle_missing")
        } else {
            Error("invalid_bundle")
        }
    })
}
pub(super) fn envelope(dir: &OwnedFd) -> Result<Vec<u8>> {
    crate::files::read_file(dir, "record.json", 8192, "size")
        .map(|v| v.bytes)
        .map_err(|_| Error("invalid_bundle"))
}
pub(super) fn input(dir: &OwnedFd, tool: Tool) -> Result<()> {
    if !exists(dir, tool.name())? {
        return Err(Error("bundle_incomplete"));
    }
    trust::verify_into(dir, tool.name(), tool, &mut std::io::sink())
}
pub(super) fn installed_ok(dir: &OwnedFd, tool: Tool) -> Result<()> {
    trust::verify_into(dir, &object(tool)?, tool, &mut std::io::sink())
}

pub(super) struct Active {
    pub record: Record,
    pub worktree: Option<String>,
    pub source: PathBuf,
    pub seen: u64,
}

impl Active {
    fn pin(&self) -> Result<Vec<u8>> {
        let path = self.source.to_str().ok_or(INVALID)?;
        if path.len() > 2048 || !self.source.is_absolute() || path.chars().any(char::is_control) {
            return Err(INVALID);
        }
        let mut head = json!({"schema":1,"generation":self.record.seq,"id":self.record.id,
            "seen":self.seen,"source":path});
        // Keep the exact encoding of existing G3 heads when no pack is present.
        if let Some(id) = &self.worktree {
            head["worktree"] = json!(id);
        }
        serde_json::to_vec(&head).map_err(|_| INVALID)
    }
}

fn read_pair(data: &OwnedFd, pin: &OwnedFd, now: u64, finish: bool) -> Result<Option<Active>> {
    let current = read(data, "current.json")?;
    let Some(head) = read(pin, "head.json")? else {
        return if current.is_some() {
            Err(ROLLBACK)
        } else {
            Ok(None)
        };
    };
    let h = read_json(&head).map_err(|_| ROLLBACK)?;
    let id = h["id"]
        .as_str()
        .filter(|v| valid_digest(v))
        .ok_or(ROLLBACK)?;
    let seen = h["seen"].as_u64().ok_or(ROLLBACK)?;
    if now < seen {
        return Err(Error("clock_error"));
    }
    let source = PathBuf::from(h["source"].as_str().ok_or(ROLLBACK)?);
    let pending = current.as_ref().is_none_or(|c| digest(c) != id);
    let record = if pending {
        // A process may have stopped just after switching the independent pin.
        let next = read(data, "pending.json")?.ok_or(ROLLBACK)?;
        if digest(&next) != id {
            return Err(ROLLBACK);
        }
        let next = Record::decode(&next, now)?;
        if let Some(bytes) = current {
            let old = Record::decode(&bytes, now)?;
            let links = if old.seq.checked_add(1) == Some(next.seq) {
                Vec::new()
            } else {
                crate::files::read_file(data, "links.json", super::chain::MAX_BYTES as u64, "size")
                    .map_err(|_| ROLLBACK)?
                    .bytes
            };
            super::chain::verify(&links, &old, &next, now)?;
        } else if next.action() != "all" {
            return Err(ROLLBACK);
        }
        next
    } else {
        Record::decode(&current.ok_or(ROLLBACK)?, now)?
    };
    if seen < record.issued {
        return Err(ROLLBACK);
    }
    let active = Active {
        record,
        worktree: h
            .get("worktree")
            .map(|value| {
                value
                    .as_str()
                    .filter(|s| valid_digest(s))
                    .map(str::to_owned)
                    .ok_or(ROLLBACK)
            })
            .transpose()?,
        source,
        seen,
    };
    if active.pin()? != head {
        return Err(ROLLBACK);
    }
    if finish && pending {
        publish(data)?;
    }
    Ok(Some(active))
}

fn publish(dir: &OwnedFd) -> Result<()> {
    fs::renameat(dir, "pending.json", dir, "current.json").map_err(os)?;
    fs::fsync(dir).map_err(os)
}

pub(super) fn active(root: Option<&Path>, now: u64, observe: bool) -> Result<Option<Active>> {
    let data = private(root, DATA, false)?;
    let pin = private(root, PIN, false)?;
    let (data, pin) = match (data, pin) {
        (None, None) => return Ok(None),
        (Some(dir), None) if !exists(&dir, "current.json")? => return Ok(None),
        (None, Some(pin)) if !exists(&pin, "head.json")? => return Ok(None),
        (Some(data), Some(pin)) => (data, pin),
        _ => return Err(ROLLBACK),
    };
    let _lock = lock(&pin)?;
    let mut selected = read_pair(&data, &pin, now, false)?;
    if observe
        && let Some(a) = &mut selected
        && now > a.seen
    {
        a.seen = now;
        save(&pin, "head.json", &a.pin()?)?;
    }
    Ok(selected)
}

pub(super) struct Writer {
    pub data: OwnedFd,
    pin: OwnedFd,
    _lock: dir::Lock,
}
impl Writer {
    pub fn begin() -> Result<Self> {
        let data = private(None, DATA, true)?.ok_or(INVALID)?;
        let writer = lock(&data)?;
        let pin = private(None, PIN, true)?.ok_or(INVALID)?;
        Ok(Self {
            data,
            pin,
            _lock: writer,
        })
    }

    pub fn space(&self, bytes: u64) -> Result<()> {
        for (dir, needed) in [(&self.data, bytes), (&self.pin, 0)] {
            let stat = fs::fstatvfs(dir).map_err(os)?;
            let size = if stat.f_frsize == 0 {
                stat.f_bsize
            } else {
                stat.f_frsize
            };
            if stat.f_bavail.saturating_mul(size) < needed.saturating_add(65536) {
                return Err(Error("guard_no_space"));
            }
        }
        Ok(())
    }

    pub fn install(&self, dir: &OwnedFd, tool: Tool) -> Result<()> {
        // The admitted hash is part of the name. Only an identical verified
        // object can repair a damaged or missing copy of an earlier generation.
        if installed_ok(&self.data, tool).is_ok() {
            return Ok(());
        }
        dir::replace(&self.data, &object(tool)?, Mode::RWXU, |out| {
            trust::verify_into(dir, tool.name(), tool, out)
        })?;
        installed_ok(&self.data, tool)
    }

    pub fn commit(
        &self,
        old: Option<&Record>,
        next: &Active,
        bytes: &[u8],
        links: &[u8],
    ) -> Result<()> {
        self.switch(old, next, bytes, links, |_| Ok(()))
    }
    fn switch(
        &self,
        old: Option<&Record>,
        next: &Active,
        bytes: &[u8],
        links: &[u8],
        checkpoint: impl Fn(bool) -> Result<()>,
    ) -> Result<()> {
        let _lock = lock(&self.pin)?;
        let previous = read_pair(&self.data, &self.pin, next.seen, true)?;
        if previous.as_ref().map(|a| &a.record) != old || digest(bytes) != next.record.id {
            return Err(Error("approval_changed"));
        }
        if let Some(old) = old {
            if old.id != next.record.id {
                super::chain::verify(links, old, &next.record, next.seen)?
            }
        } else if next.record.action() != "all" {
            return Err(ROLLBACK);
        }
        let pin = next.pin()?;
        if !links.is_empty() {
            save(&self.data, "links.json", links)?;
        }
        save(&self.data, "pending.json", bytes)?;
        checkpoint(false)?;
        save(&self.pin, "head.json", &pin)?;
        checkpoint(true)?;
        publish(&self.data).map_err(|_| Error("guard_switch_pending"))
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests;
