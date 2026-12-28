//! Keep verified executables private to a run. Recheck the selected pins at
//! completion so a concurrent revocation or repair cannot turn a gap green.
use super::{receipt::Receipt, *};
use crate::guard::admission::Admission;
use concierge_core::guard::{Action, Finding, Key, Outcome};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub(in crate::guard) struct Session<'a> {
    root: &'a Path,
    approval: Result<Option<Receipt>>,
    code: OnceLock<Result<Executable>>,
    workflow: OnceLock<Result<Executable>>,
    record: Option<super::super::record::Record>,
}
fn problem(issue: Issue) -> Outcome {
    match issue {
        Error(r) => Outcome::Failed(r),
        Missing(r) => Outcome::Missing(r),
    }
}

impl<'a> Session<'a> {
    pub fn new(root: &'a Path, admission: &Result<Admission>, needed: bool) -> Self {
        // Take the same head as the staged adapters. Never consult the tool
        // store for code or workflows unless the plan actually requires it.
        let approval = match admission {
            Ok(Admission::Managed(active)) if needed && active.worktree.is_some() => {
                store::installed(Some(root)).and_then(|data| installed(active, &data))
            }
            Err(e @ (Error(_) | Missing("platform_unverified"))) => Err(*e),
            _ => Ok(None),
        };
        Self {
            root,
            record: admission.as_ref().ok().and_then(Admission::record).cloned(),
            approval,
            code: OnceLock::new(),
            workflow: OnceLock::new(),
        }
    }
    fn read(&self, tool: Detector) -> Result<Option<Receipt>> {
        if !crate::guard::SUPPORTED {
            return Err(Missing("platform_unverified"));
        }
        let Some(active) = store::active(Some(self.root), trust::now()?, true)? else {
            return Ok(None);
        };
        active.record.detector(tool.lifecycle(), trust::now()?)?;
        installed(&active, &store::installed(Some(self.root))?)
    }
    fn state(&self, tool: Detector) -> &OnceLock<Result<Executable>> {
        match tool {
            Detector::Code => &self.code,
            Detector::Workflow => &self.workflow,
        }
    }
    fn admit(&self, tool: Detector) -> Result<&Path> {
        if let Some(record) = &self.record {
            record.detector(tool.lifecycle(), trust::now()?)?;
        }
        let approved = self
            .approval
            .as_ref()
            .map_err(|e| *e)?
            .as_ref()
            .ok_or(Missing(match tool {
                Detector::Code => "opengrep_unavailable",
                Detector::Workflow => "zizmor_unavailable",
            }))?;
        approved.check(trust::now()?)?;
        let copy = self
            .state(tool)
            .get_or_init(|| {
                tool.copy(
                    self.root,
                    &store::installed(Some(self.root))?,
                    &tool.object(),
                )
            })
            .as_ref()
            .map_err(|e| *e)?;
        approved.check(trust::now()?)?;
        if let Some(record) = &self.record {
            record.detector(tool.lifecycle(), trust::now()?)?;
        }
        Ok(&copy.path)
    }
    pub fn scan(&self, key: &Key, path: &[u8], bytes: &[u8]) -> Outcome {
        let tool = match (key.check, key.policy) {
            (Check::Code, "opengrep-local-v1") => Detector::Code,
            (Check::Workflow, "zizmor-local-v1") => Detector::Workflow,
            _ => return Outcome::Failed("invalid_task"),
        };
        if <[u8; 32]>::from(Sha256::digest(bytes)) != key.input {
            return Outcome::Failed("invalid_task");
        }
        let exe = match self.admit(tool) {
            Ok(path) => path,
            Err(e) => return problem(e),
        };
        let hits = match tool.scan(exe, path, bytes) {
            Ok(h) => h,
            Err(engines::Failure::Incomplete) => return Outcome::Missing("incomplete_scan"),
            Err(engines::Failure::Unavailable) => return Outcome::Missing("isolation_unavailable"),
            Err(engines::Failure::Error) => return Outcome::Failed("scanner_error"),
        };
        let findings = hits
            .into_iter()
            .map(|h| Finding {
                rule: h.rule,
                action: Action::Review,
                line: Some(h.line),
                copied_at: None,
            })
            .collect();
        if tool == Detector::Workflow && engines::workflow::needs_online(bytes) {
            Outcome::Incomplete(findings, "workflow_online_audits_unavailable")
        } else {
            Outcome::Checked(findings)
        }
    }

    pub fn recheck_tools(&self, results: &mut [(Key, Outcome)]) {
        for tool in BOTH {
            if !matches!(self.state(tool).get(), Some(Ok(_))) {
                continue;
            }
            let ok = store::installed(Some(self.root))
                .and_then(|dir| tool.verify(&dir, &tool.object(), &mut std::io::sink()));
            if ok.is_err() {
                for (_, out) in results.iter_mut().filter(|(k, _)| k.check == tool.check()) {
                    *out = Outcome::Failed("tool_changed");
                }
            }
        }
    }
    pub fn recheck_approval(&self, results: &mut [(Key, Outcome)]) {
        let Ok(Some(original)) = &self.approval else {
            return;
        };
        for tool in BOTH {
            if self.state(tool).get().is_none() {
                continue;
            }
            let check = self.read(tool).and_then(|current| {
                if current.as_ref() != Some(original) {
                    return Err(Error("approval_changed"));
                }
                original.check(trust::now()?)
            });
            if let Err(issue) = check {
                for (key, out) in results.iter_mut() {
                    if key.check == tool.check() && !matches!(out, Outcome::Failed(_)) {
                        *out = match (issue, &mut *out) {
                            (
                                Missing("approval_expired"),
                                Outcome::Checked(f) | Outcome::Incomplete(f, _),
                            ) => Outcome::Expired(std::mem::take(f)),
                            _ => problem(issue),
                        }
                    }
                }
            }
        }
    }
}
