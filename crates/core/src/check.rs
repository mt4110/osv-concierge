//! Everyday checks keep working-tree OSV coverage separate from the Git index.
use crate::{
    osv::Finding,
    staged::{Notice, Report},
    update::graph::Origin,
};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use serde::Serialize;

pub mod freshness;
use freshness::Freshness;

#[derive(Serialize)]
pub struct Check {
    pub locks: Vec<Lock>,
    pub staged: Staged,
    pub gaps: Vec<Gap>,
    pub errors: Vec<Problem>,
}

#[derive(Serialize)]
pub struct Lock {
    pub file: &'static str,
    pub lock_sha256: String,
    pub packages: usize,
    pub install_scripts: Option<usize>,
    pub osv: Scan,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Scan {
    NotConfigured,
    Unavailable {
        reason: &'static str,
    },
    Empty,
    Failed,
    Checked {
        database_sha256: String,
        freshness: Freshness,
        scanner: String,
        findings: BTreeSet<Finding>,
        origins: Vec<Origin>,
    },
}

#[derive(Serialize)]
pub struct Problem {
    pub scope: &'static str,
    pub reason: String,
}

#[derive(Serialize)]
pub struct Gap {
    pub file: &'static str,
    pub reason: &'static str,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Staged {
    NotGitRoot,
    Failed,
    Checked {
        lockfiles: usize,
        configuration_changes: usize,
        blocks: usize,
        warnings: usize,
        first_block: Option<Block>,
    },
}

#[derive(Serialize)]
pub struct Block {
    pub package: String,
    pub reasons: Vec<&'static str>,
}

impl From<&Report> for Staged {
    fn from(report: &Report) -> Self {
        let (mut blocks, mut warnings) = (0, 0);
        let mut first_block = None;
        for notice in report.notices() {
            if let Notice::Package {
                block: true,
                package,
                reasons,
                ..
            } = notice
            {
                blocks += 1;
                if first_block.is_none() {
                    let name = package.rsplit_once("node_modules/").map_or("", |(_, n)| n);
                    let package = if name.is_empty()
                        || name.len() > 150
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"@/._-".contains(&b))
                    {
                        String::from("?")
                    } else {
                        String::from(name)
                    };
                    first_block = Some(Block { package, reasons });
                }
            } else {
                warnings += 1;
            }
        }
        Self::Checked {
            lockfiles: report.lockfile_count(),
            configuration_changes: report.configuration_count(),
            blocks,
            warnings,
            first_block,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Clear,
    Review,
    Incomplete,
    Error,
}

impl Check {
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.locks
            .iter()
            .filter_map(|lock| match &lock.osv {
                Scan::Checked { findings, .. } => Some(findings),
                _ => None,
            })
            .flatten()
    }

    pub fn decision(&self) -> Decision {
        if !self.errors.is_empty()
            || matches!(self.staged, Staged::Failed)
            || self.locks.iter().any(|l| matches!(l.osv, Scan::Failed))
        {
            return Decision::Error;
        }
        if self.findings().next().is_some()
            || matches!(self.staged, Staged::Checked { blocks: 1.., .. })
        {
            return Decision::Review;
        }
        if self.locks.is_empty()
            || !self.gaps.is_empty()
            || self.locks.iter().any(|l| {
                !matches!(
                    l.osv,
                    Scan::Checked {
                        freshness: Freshness::Current { .. },
                        ..
                    }
                )
            })
        {
            return Decision::Incomplete;
        }
        Decision::Clear
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::freshness::{DAY, Export};
    #[test]
    fn no_findings_require_current_data_to_clear() {
        let export = Export {
            modified_at: 1,
            fetched_at: 2,
        };
        let inspect = |freshness| {
            Check {
                locks: alloc::vec![Lock {
                    file: "Cargo.lock",
                    lock_sha256: String::new(),
                    packages: 1,
                    install_scripts: None,
                    osv: Scan::Checked {
                        database_sha256: String::new(),
                        scanner: "native".into(),
                        origins: Vec::new(),
                        findings: BTreeSet::new(),
                        freshness,
                    }
                }],
                gaps: Vec::new(),
                errors: Vec::new(),
                staged: Staged::NotGitRoot,
            }
            .decision()
        };
        assert_eq!(inspect(export.at(DAY)), Decision::Clear);
        for f in [Freshness::Unknown, export.at(1), export.at(DAY + 1)] {
            assert_eq!(inspect(f), Decision::Incomplete);
        }
    }
}
