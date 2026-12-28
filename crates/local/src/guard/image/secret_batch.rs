//! A bounded directory of synthetic filenames, readable only by the isolated scanner.
use super::{Issue, Result};
use crate::guard::{STANDARD, engines::secret, isolate, write_input};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) const MAX_FILE: u64 = 1024 * 1024;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_FILES: usize = 4096;
const INVALID: Issue = Issue::Error("image_secret_report_invalid");
const WRITE: Issue = Issue::Error("temp_write_failed");

pub(super) struct Batch {
    dir: tempfile::TempDir,
    data: PathBuf,
    inputs: Vec<Input>,
    bytes: usize,
}

struct Input {
    bytes: usize,
    lines: u32,
}

pub(super) struct Hit {
    pub index: usize,
    pub rule: String,
    pub line: u32,
}

impl Batch {
    pub fn new(root: &Path) -> Result<Self> {
        let dir = super::input::temp(root)?;
        let data = dir.path().join("files");
        std::fs::create_dir(&data).map_err(|_| WRITE)?;
        write_input(dir.path(), "gitleaks.toml", STANDARD).map_err(|_| WRITE)?;
        Ok(Self {
            dir,
            data,
            inputs: Vec::new(),
            bytes: 0,
        })
    }

    pub fn accepts(&self, bytes: u64) -> bool {
        bytes <= MAX_FILE
            && self.inputs.len() < MAX_FILES
            && self.bytes as u64 + bytes <= MAX_BYTES as u64
    }

    pub fn add(&mut self, source: &[u8]) -> Result<Option<usize>> {
        if source.is_empty()
            || !self.accepts(source.len() as u64)
            || source.contains(&0)
            || std::str::from_utf8(source).is_err()
        {
            return Ok(None);
        }
        let index = self.inputs.len();
        write_input(&self.data, &format!("{index}.txt"), source).map_err(|_| WRITE)?;
        self.bytes += source.len();
        self.inputs.push(Input {
            bytes: source.len(),
            lines: source.split_inclusive(|b| *b == b'\n').count() as u32,
        });
        Ok(Some(index))
    }

    pub fn len(&self) -> usize {
        self.inputs.len()
    }

    pub fn scan(&self, root: &Path, exe: &Path) -> Result<Vec<Hit>> {
        if self.inputs.is_empty() {
            return Ok(Vec::new());
        }
        let scratch = super::input::temp(root)?;
        let cfg = self.dir.path().join("gitleaks.toml");
        let dir = self.data.to_str().ok_or(INVALID)?;
        let output = isolate::run(
            exe,
            &[
                "dir",
                "--config",
                cfg.to_str().ok_or(INVALID)?,
                "--no-banner",
                "--no-color",
                "--ignore-gitleaks-allow",
                "--redact=100",
                "--log-level",
                "info",
                "--exit-code",
                "31",
                "--report-format",
                "json",
                "--report-path",
                "-",
                dir,
            ],
            self.dir.path(),
            scratch.path(),
        )
        .map_err(|err| match err {
            isolate::Failure::Unavailable => Issue::Missing("isolation_unavailable"),
            isolate::Failure::Error => Issue::Error("scanner_error"),
        })?;
        let stdout = Zeroizing::new(output.stdout);
        let stderr = Zeroizing::new(output.stderr);
        let report = concierge_core::read_json(&stdout).map_err(|_| INVALID)?;
        let log = std::str::from_utf8(&stderr).map_err(|_| INVALID)?;
        let findings = report.as_array().ok_or(INVALID)?;
        let expected = if findings.is_empty() { 0 } else { 31 };
        if output.status.code() != Some(expected) {
            return Err(INVALID);
        }
        secret::completion(log, self.bytes, findings.len()).map_err(|err| match err {
            crate::guard::engines::Failure::Incomplete => {
                Issue::Missing("image_secret_scan_incomplete")
            }
            _ => INVALID,
        })?;
        let mut seen = std::collections::BTreeMap::<usize, BTreeSet<_>>::new();
        let mut hits = findings
            .iter()
            .map(|item| {
                let path = item["File"].as_str().ok_or(INVALID)?;
                let index: usize = path
                    .strip_prefix(dir)
                    .and_then(|p| p.strip_prefix('/'))
                    .and_then(|p| p.strip_suffix(".txt"))
                    .and_then(|p| p.parse().ok())
                    .ok_or(INVALID)?;
                let input = self.inputs.get(index).ok_or(INVALID)?;
                if path != format!("{dir}/{index}.txt") {
                    return Err(INVALID);
                }
                let hit = secret::parse_hit(
                    item,
                    path,
                    false,
                    input.lines,
                    input.bytes,
                    seen.entry(index).or_default(),
                )
                .map_err(|_| INVALID)?;
                Ok(Hit {
                    index,
                    rule: hit.rule,
                    line: hit.line,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        hits.sort_by(|a, b| (a.index, a.line, &a.rule).cmp(&(b.index, b.line, &b.rule)));
        Ok(hits)
    }
}
