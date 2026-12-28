//! A separate signature binds the supplemental pins to one accepted G3 record.
//! A subsequent partial G3 renewal cannot advance this receipt's expiry.
use super::*;
use crate::guard::{
    record::Record,
    store::{Active, dir},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use concierge_core::{
    digest::{digest, valid_digest},
    read_json,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rustix::fs::Mode;
use serde_json::{Value, json};

const DOMAIN: &[u8] = b"osv-concierge/guard-worktree/v1\0";
const RELEASE: u64 = 1_797_431_679;

fn payload(parent: &str, issued: u64) -> Result<Value> {
    if !valid_digest(parent) || issued < RELEASE {
        return Err(INVALID);
    }
    let expires = issued.checked_add(PERIOD).ok_or(INVALID)?;
    let code = Detector::Code;
    let workflow = Detector::Workflow;
    let linux = crate::guard::LINUX;
    Ok(json!({
        "schema":1,"platform":if linux {"linux-x86_64"}else{"macos-aarch64"},"parent":parent,
        "checked_at":issued,"expires_at":expires,"maintenance":"reviewed-stable",
        "opengrep":{"version":"2.2.0","license":"LGPL-2.1","published_at":RELEASE,
            "source":if linux {"https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86"}else{"https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_osx_arm64"},
            "asset_created_at":if linux {1797430890}else{1797430891},"bytes":code.size(),"sha256":code.hash(),
            "rules":{"license":"MIT","policy":"opengrep-local-v1","sha256":digest(engines::code::RULES)}},
        "zizmor":{"version":"1.33.1","license":"MIT","published_at":1795387017,
            "source":if linux {"https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz"}else{"https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-aarch64-apple-darwin.tar.gz"},
            "asset_created_at":1795386205,
            "asset_sha256":if linux {"sha256:3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43"}else{"sha256:68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011"},
            "bytes":workflow.size(),"sha256":workflow.hash(),
            "rules":{"embedded":true,"policy":"zizmor-local-v1","sha256":digest(engines::workflow::POLICY.as_bytes())}}
    }))
}

fn message(body: &Value) -> Vec<u8> {
    [DOMAIN, body.to_string().as_bytes()].concat()
}
fn encode(body: &Value, signature: Signature) -> Vec<u8> {
    json!({"payload":body,"signature":STANDARD.encode(signature.to_bytes())})
        .to_string()
        .into_bytes()
}

pub(in crate::guard) fn issue(
    key: &SigningKey,
    record: &Record,
    input: &OwnedFd,
    out: &Path,
) -> Result<()> {
    if record.action() != "all"
        || (!dir::exists(input, "opengrep")? && !dir::exists(input, "zizmor")?)
    {
        return Ok(());
    }
    let body = payload(&record.id, record.issued)?;
    let create = |name: &str, mode| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(out.join(name))
            .map_err(|_| INVALID)
    };
    for tool in BOTH {
        if record.detector(tool.lifecycle(), record.issued).is_err() {
            continue;
        }
        let mut file = create(tool.name(), 0o500)?;
        tool.verify(input, tool.name(), &mut file)?;
        file.sync_all().map_err(|_| INVALID)?;
    }
    let mut file = create(MANIFEST, 0o400)?;
    file.write_all(&encode(&body, key.sign(&message(&body))))
        .and_then(|_| file.sync_all())
        .map_err(|_| INVALID)
}

#[derive(Eq, PartialEq)]
pub(in crate::guard) struct Receipt {
    bytes: Vec<u8>,
    pub id: String,
    deadline: u64,
}

fn filename(id: &str) -> String {
    format!("worktree-{}.json", &id[7..])
}

impl Receipt {
    fn decode(bytes: Vec<u8>, record: &Record, incoming: bool) -> Result<Self> {
        if record.key_revoked() {
            return Err(Missing("key_revoked"));
        }
        let envelope = read_json(&bytes).map_err(|_| INVALID)?;
        let body = &envelope["payload"];
        let parent = body["parent"].as_str().ok_or(INVALID)?;
        let checked = body["checked_at"].as_u64().ok_or(INVALID)?;
        if checked > record.issued
            || (incoming
                && (record.action() != "all" || parent != record.id || checked != record.issued))
            || *body != payload(parent, checked)?
        {
            return Err(INVALID);
        }
        let signature = STANDARD
            .decode(envelope["signature"].as_str().ok_or(INVALID)?)
            .map_err(|_| INVALID)?;
        let signature = Signature::from_slice(&signature).map_err(|_| INVALID)?;
        if encode(body, signature) != bytes {
            return Err(INVALID);
        }
        VerifyingKey::from_bytes(&record.key)
            .map_err(|_| INVALID)?
            .verify_strict(&message(body), &signature)
            .map_err(|_| Error("approval_signature"))?;
        Ok(Self {
            id: digest(&bytes),
            deadline: checked + PERIOD,
            bytes,
        })
    }

    pub fn check(&self, now: u64) -> Result<()> {
        if now < self.deadline - PERIOD {
            return Err(Error("clock_error"));
        }
        if now >= self.deadline {
            return Err(Missing("approval_expired"));
        }
        Ok(())
    }
    pub fn describe(
        &self,
        report: &mut Value,
        record: &Record,
        now: u64,
        supplied: bool,
        installed: Option<&OwnedFd>,
    ) -> Result<bool> {
        let mut ready = true;
        for tool in BOTH {
            let deadline = record
                .lifecycle
                .cutoff(tool.lifecycle())
                .unwrap_or(u64::MAX)
                .min(self.deadline);
            let status = match record
                .detector(tool.lifecycle(), now)
                .and_then(|()| self.check(now))
                .and_then(|()| match installed {
                    Some(dir) => tool.verify(dir, &tool.object(), &mut std::io::sink()),
                    None => Ok(()),
                }) {
                Ok(()) => "ready",
                Err(Missing(reason)) => {
                    ready = false;
                    reason
                }
                Err(e) => return Err(e),
            };
            report["tools"].as_array_mut().ok_or(INVALID)?.push(json!({
                "name":tool.name(),"status":status,"expires_at":deadline,"bytes":tool.size(),
                "remaining_seconds":deadline.saturating_sub(now),"maintenance":"reviewed-stable"
            }));
            if supplied && matches!(status, "ready") {
                report["supplied"]
                    .as_array_mut()
                    .ok_or(INVALID)?
                    .push(json!(tool.name()));
                report["input_bytes"] =
                    json!(report["input_bytes"].as_u64().unwrap_or(0) + tool.size());
                if let Some(bytes) = report["temporary_bytes"].as_u64() {
                    report["temporary_bytes"] = json!(bytes.max(tool.size()));
                }
            }
        }
        Ok(ready)
    }

    pub fn required(&self, record: &Record, now: u64) -> u64 {
        BOTH.into_iter()
            .filter(|t| {
                if record.detector(t.lifecycle(), now).is_err() {
                    return false;
                }
                store::installed(None)
                    .and_then(|dir| t.verify(&dir, &t.object(), &mut std::io::sink()))
                    .is_err()
            })
            .map(Detector::size)
            .sum()
    }

    pub fn install(
        &self,
        root: &Path,
        input: &OwnedFd,
        data: &OwnedFd,
        record: &Record,
    ) -> Result<()> {
        for tool in BOTH {
            if record.detector(tool.lifecycle(), trust::now()?).is_err() {
                continue;
            }
            let copy = tool.copy(root, input, tool.name())?;
            let deadline = record
                .lifecycle
                .cutoff(tool.lifecycle())
                .unwrap_or(u64::MAX)
                .min(self.deadline);
            tool.probe(&copy.path, deadline)?;
            drop(copy);
            let name = tool.object();
            if tool.verify(data, &name, &mut std::io::sink()).is_err() {
                dir::replace(data, &name, Mode::RWXU, |out| {
                    tool.verify(input, tool.name(), out)
                })?;
            }
            tool.verify(data, &name, &mut std::io::sink())?;
        }
        dir::save(data, &filename(&self.id), &self.bytes)
    }
}

pub(in crate::guard) fn candidate(
    input: &OwnedFd,
    record: &Record,
    now: u64,
) -> Result<Option<Receipt>> {
    let Some(bytes) = dir::read(input, MANIFEST)? else {
        if dir::exists(input, "opengrep")? || dir::exists(input, "zizmor")? {
            return Err(INVALID);
        }
        return Ok(None);
    };
    let pack = Receipt::decode(bytes, record, true)?;
    pack.check(now)?;
    for tool in BOTH {
        if record.detector(tool.lifecycle(), now).is_ok() {
            tool.verify(input, tool.name(), &mut std::io::sink())?;
        }
    }
    Ok(Some(pack))
}

pub(in crate::guard) fn installed(active: &Active, data: &OwnedFd) -> Result<Option<Receipt>> {
    let Some(id) = active.worktree.as_deref() else {
        return Ok(None);
    };
    let bytes = dir::read(data, &filename(id))?.ok_or(INVALID)?;
    if digest(&bytes) != id {
        return Err(INVALID);
    }
    Receipt::decode(bytes, &active.record, false).map(Some)
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests;
