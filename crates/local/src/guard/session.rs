//! Run admitted scanners on frozen bytes. The caller owns input discovery.
use super::{
    FIXTURE, MAX_SECONDS, STANDARD, Tool,
    admission::Admission,
    engines,
    lifecycle::Betterleaks,
    trust::{self, Issue, Verified},
    write_input,
};
use concierge_core::guard::{Check, Finding, Key, Outcome};
use std::{
    path::Path,
    sync::OnceLock,
    time::{Duration, Instant},
};

fn from_issue(issue: Issue) -> Outcome {
    match issue {
        Issue::Missing(reason) => Outcome::Missing(reason),
        Issue::Error(reason) => Outcome::Failed(reason),
    }
}

pub(super) struct Session<'a> {
    root: &'a Path,
    approved: Result<Admission, Issue>,
    secret: OnceLock<Result<Verified, Issue>>,
    docker: OnceLock<Result<Verified, Issue>>,
    replacement: OnceLock<Result<Betterleaks, Issue>>,
    start: Instant,
}
impl<'a> Session<'a> {
    pub(super) fn new(root: &'a Path, approved: Result<Admission, Issue>, start: Instant) -> Self {
        Self {
            root,
            approved,
            secret: OnceLock::new(),
            docker: OnceLock::new(),
            replacement: OnceLock::new(),
            start,
        }
    }
    pub(super) fn scan(&self, tool: Tool, bytes: &[u8], key: &Key, copy: Option<u32>) -> Outcome {
        let approved = match &self.approved {
            Ok(a) => a,
            Err(e) => return from_issue(*e),
        };
        if let Err(e) = approved.check(tool) {
            return from_issue(e);
        };
        if self.start.elapsed() >= Duration::from_secs(MAX_SECONDS) {
            return Outcome::Failed("guard_timeout");
        }
        if tool == Tool::Secret && approved.replaces_secret() {
            if key.policy != super::lifecycle::POLICY
                || <[u8; 32]>::from(sha2::Sha256::digest(bytes)) != key.input
            {
                return Outcome::Failed("evidence_mismatch");
            }
            let exe = match self
                .replacement
                .get_or_init(|| Betterleaks::prepare(self.root))
            {
                Ok(exe) => exe,
                Err(issue) => return from_issue(*issue),
            };
            if let Err(issue) = approved.check(tool) {
                return from_issue(issue);
            }
            return findings(
                tool,
                engines::betterleaks::scan(self.root, &exe.path, bytes),
                copy,
            );
        }
        let state = match tool {
            Tool::Secret => &self.secret,
            Tool::Docker => &self.docker,
        };
        let verified =
            match state.get_or_init(|| Verified::prepare(self.root, tool, approved.managed())) {
                Ok(v) => v,
                Err(e) => return from_issue(*e),
            };
        let input = match trust::temp(self.root) {
            Ok(v) => v,
            Err(e) => return from_issue(e),
        };
        let scratch = match trust::temp(self.root) {
            Ok(v) => v,
            Err(e) => return from_issue(e),
        };
        let write = match tool {
            Tool::Secret => write_input(input.path(), "subject.txt", bytes).and_then(|()| {
                write_input(
                    input.path(),
                    "gitleaks.toml",
                    if approved.fixture() {
                        FIXTURE
                    } else {
                        STANDARD
                    },
                )
            }),
            Tool::Docker => write_input(input.path(), "Dockerfile", bytes),
        };
        if write.is_err() {
            return Outcome::Failed("temp_write_failed");
        }
        if let Err(issue) = approved.check(tool) {
            return from_issue(issue);
        }
        let result = engines::scan(tool, &verified.path(), input.path(), scratch.path(), key);
        let cleaned_input = input.close();
        let cleaned_work = scratch.close();
        if cleaned_input.is_err() || cleaned_work.is_err() {
            return Outcome::Failed("cleanup_failed");
        }
        findings(tool, result, copy)
    }
    pub(super) fn recheck_tools(&self, results: &mut [(Key, Outcome)]) {
        if matches!(self.replacement.get(), Some(Ok(_)))
            && super::store::installed(Some(self.root))
                .and_then(|d| Betterleaks::installed(&d))
                .is_err()
        {
            for (_, outcome) in results.iter_mut().filter(|(k, _)| k.check == Check::Secret) {
                *outcome = Outcome::Failed("tool_changed");
            }
        }
        for (check, state) in [
            (Check::Secret, &self.secret),
            (Check::Dockerfile, &self.docker),
        ] {
            let Some(Ok(tool)) = state.get() else {
                continue;
            };
            if let Err(problem) = tool.recheck(
                self.root,
                self.approved.as_ref().is_ok_and(Admission::managed),
            ) {
                for (_, outcome) in results.iter_mut().filter(|(k, _)| k.check == check) {
                    *outcome = from_issue(problem);
                }
            }
        }
    }

    pub(super) fn recheck_approval(&self, results: &mut [(Key, Outcome)]) {
        if self.secret.get().is_none()
            && self.docker.get().is_none()
            && self.replacement.get().is_none()
        {
            return;
        }
        let Ok(original) = &self.approved else { return };
        let current = Admission::read(self.root);
        for (key, outcome) in results {
            let tool = match key.check {
                Check::Secret => Tool::Secret,
                Check::Dockerfile => Tool::Docker,
                _ => continue,
            };
            if let Err(issue) = original.recheck(&current, tool)
                && !matches!(outcome, Outcome::Failed(_))
            {
                *outcome = match (issue, &mut *outcome) {
                    (Issue::Missing("approval_expired"), Outcome::Checked(hits)) => {
                        Outcome::Expired(std::mem::take(hits))
                    }
                    _ => from_issue(issue),
                };
            }
        }
    }
}

use sha2::Digest;
fn findings(
    tool: Tool,
    result: Result<Vec<engines::Hit>, engines::Failure>,
    copy: Option<u32>,
) -> Outcome {
    match result {
        Ok(hits) => Outcome::Checked(
            hits.into_iter()
                .map(|h| match tool {
                    Tool::Secret => Finding::secret(h.rule, h.line, copy),
                    Tool::Docker => Finding::docker(h.rule, h.line),
                })
                .collect(),
        ),
        Err(engines::Failure::Unavailable) => Outcome::Missing("isolation_unavailable"),
        Err(engines::Failure::Incomplete) => Outcome::Missing("incomplete_scan"),
        Err(engines::Failure::Error) => Outcome::Failed("scanner_error"),
    }
}
