//! Pin one accepted generation for the duration of a scan. A normal update
//! may proceed concurrently, but expiry and revocation take effect immediately.
use super::{
    Tool,
    record::Record,
    store,
    trust::{self, Approval, Issue},
};

pub(super) enum Admission {
    Legacy(Approval),
    Managed(Box<store::Active>),
}

impl Admission {
    pub fn record(&self) -> Option<&Record> {
        match self {
            Self::Managed(active) => Some(&active.record),
            Self::Legacy(_) => None,
        }
    }

    pub fn replaces_secret(&self) -> bool {
        self.record()
            .is_some_and(|record| record.lifecycle.replacement.is_some())
    }
    pub fn read(root: &std::path::Path) -> Result<Self, Issue> {
        match store::active(Some(root), trust::now()?, true)? {
            Some(active) => Ok(Self::Managed(Box::new(active))),
            None => Approval::read(Some(root)).map(Self::Legacy),
        }
    }
    pub fn managed(&self) -> bool {
        matches!(self, Self::Managed(_))
    }
    pub fn fixture(&self) -> bool {
        matches!(self,Self::Legacy(a) if a.fixture)
    }
    pub fn root_context(&self) -> bool {
        matches!(self,Self::Legacy(a) if a.root_context)
    }

    pub fn check(&self, tool: Tool) -> Result<(), Issue> {
        if let Self::Managed(active) = self {
            check(&active.record, tool, trust::now()?)?;
        }
        Ok(())
    }
    pub fn recheck(&self, current: &Result<Self, Issue>, tool: Tool) -> Result<(), Issue> {
        match (self, current) {
            (Self::Legacy(a), Ok(Self::Legacy(b))) if a == b => Ok(()),
            (Self::Legacy(_), Err(Issue::Missing("approval_expired"))) => {
                Err(Issue::Missing("approval_expired"))
            }
            (Self::Managed(first), Ok(Self::Managed(latest)))
                if first.record.key == latest.record.key
                    && (first.record.id == latest.record.id
                        || first.record.seq < latest.record.seq) =>
            {
                let now = trust::now()?;
                check(&latest.record, tool, now)?;
                if tool == Tool::Secret
                    && first.record.lifecycle.replacement.is_some()
                        != latest.record.lifecycle.replacement.is_some()
                {
                    return Err(Issue::Missing("tool_replaced"));
                }
                check(&first.record, tool, now)
            }
            (_, Err(e @ Issue::Error(_))) => Err(*e),
            _ => Err(Issue::Error("approval_changed")),
        }
    }
}

fn check(record: &Record, tool: Tool, now: u64) -> Result<(), Issue> {
    if tool == Tool::Secret && record.lifecycle.replacement.is_some() {
        return record.replacement(now).map(|_| ());
    }
    record.check(tool, now)
}
