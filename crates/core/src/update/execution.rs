//! Interpret scanner coverage, exit codes and test evidence independently of the runtime.
use super::{Evidence, Lock, TestEvidence, digest, selection};
use crate::{
    osv::{Finding, Inventory, Package, Report},
    release::Kind,
    strict_json,
};
use alloc::{
    collections::BTreeSet,
    string::{String, ToString},
    vec::Vec,
};

/// Resource failures override process status, including a zero exit code.
#[derive(Clone, Copy)]
pub enum Failure {
    Timeout,
    OutputLimit,
}

impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::OutputLimit => "output_limit",
        }
    }
}

pub struct Capture {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub failure: Option<Failure>,
}

/// One pinned runtime and source snapshot per comparison. A scan never receives project code.
pub trait Runner {
    fn public_scan_kind(&self) -> Option<Kind> {
        None
    }
    fn image(&self) -> &str;
    fn versions(&self) -> Result<String, String>;
    fn scan(&mut self, database: &[u8], lockfile: &[u8]) -> Result<Capture, String>;
    /// Return the digest of the actual test input together with its process result.
    fn test(
        &mut self,
        lockfile: &[u8],
        package: &str,
        version: &str,
    ) -> Result<(String, Capture), String>;
}

pub(super) struct Scan {
    pub(super) evidence: Evidence,
    pub(super) report: Option<(Report, Inventory)>,
}

pub(super) fn scan(
    runner: &mut impl Runner,
    database: &[u8],
    bytes: &[u8],
    lock: &Lock,
) -> Result<Scan, String> {
    let output = runner.scan(database, bytes)?;
    if let Some(kind) = runner.public_scan_kind() {
        let scan = LockInventory::read_public(kind, bytes)?.verify_public(&output)?;
        let inventory = scan.report.inventory()?;
        return Ok(Scan {
            evidence: Evidence::from(&output),
            report: Some((scan.report, inventory)),
        });
    }
    Ok(interpret(&output, lock))
}

pub(super) fn interpret(output: &Capture, lock: &Lock) -> Scan {
    let mut evidence = Evidence::from(output);
    let report = check_inventory(output, &lock.inventory);
    if report.is_none() && evidence.failure.is_none() {
        evidence.failure = Some("invalid_or_incomplete_scan".into());
    }
    Scan { evidence, report }
}

fn check_inventory(output: &Capture, expected: &BTreeSet<Package>) -> Option<(Report, Inventory)> {
    if output.failure.is_none() && output.stderr.is_empty() {
        strict_json::decode::<Report>(&output.stdout)
            .ok()
            .and_then(|report| {
                let inventory = report.inventory().ok()?;
                if &inventory.packages != expected
                    || output.code != Some(if inventory.findings.is_empty() { 0 } else { 1 })
                {
                    return None;
                }
                Some((report, inventory))
            })
    } else {
        None
    }
}

pub struct LockScan {
    pub report: Report,
    pub packages: usize,
    pub findings: BTreeSet<Finding>,
}

pub fn verify_lock_scan(kind: Kind, lock: &[u8], output: &Capture) -> Result<LockScan, String> {
    LockInventory::read(kind, lock)?.verify(output)
}

/// Parse the exact bytes once, before deciding whether a scanner is available.
pub struct LockInventory {
    expected: BTreeSet<Package>,
    local: BTreeSet<Package>,
    pub install_scripts: Option<usize>,
}

impl LockInventory {
    pub fn read(kind: Kind, lock: &[u8]) -> Result<Self, String> {
        let (expected, install_scripts) = selection::inventory(lock, kind)?;
        Ok(Self {
            expected,
            local: BTreeSet::new(),
            install_scripts,
        })
    }

    pub fn read_public(kind: Kind, lock: &[u8]) -> Result<Self, String> {
        if kind == Kind::Next {
            return Self::read(kind, lock);
        }
        let (expected, local) = selection::cargo_sources(lock)?;
        Ok(Self {
            expected,
            local,
            install_scripts: None,
        })
    }

    /// Validate the raw status first, then remove only coordinates known to be local.
    pub fn verify_public(&self, output: &Capture) -> Result<LockScan, String> {
        const BAD: &str = "OSV-Scanner の出力が不完全、またはロックと一致しません。";
        if output.failure.is_some() || !output.stderr.is_empty() {
            return Err(BAD.into());
        }
        let report: Report = strict_json::decode(&output.stdout).map_err(|_| BAD)?;
        let raw = report.inventory().map_err(|_| BAD)?;
        if output.code != Some(i32::from(!raw.findings.is_empty()))
            || !self.expected.is_subset(&raw.packages)
            || raw
                .packages
                .difference(&self.expected)
                .any(|p| !self.local.contains(p))
        {
            return Err(BAD.into());
        }
        self.verify_report(report.subset(&self.expected))
    }

    pub fn packages(&self) -> usize {
        self.expected.len()
    }

    pub fn coordinates(&self) -> &BTreeSet<Package> {
        &self.expected
    }

    pub fn from_batch(&self, report: &Report) -> Result<LockScan, String> {
        self.verify_report(report.subset(&self.expected))
    }

    pub fn verify_report(&self, report: Report) -> Result<LockScan, String> {
        let inventory = report.inventory()?;
        if inventory.packages != self.expected {
            return Err("OSV の検査対象が lockfile と一致しません。".into());
        }
        Ok(LockScan {
            report,
            packages: self.expected.len(),
            findings: inventory.findings,
        })
    }

    pub fn verify(&self, output: &Capture) -> Result<LockScan, String> {
        let (report, inventory) = check_inventory(output, &self.expected)
            .ok_or("invalid or incomplete OSV scan; check the runner and offline database")?;
        Ok(LockScan {
            report,
            packages: self.expected.len(),
            findings: inventory.findings,
        })
    }
}

pub(super) fn test(
    runner: &mut impl Runner,
    bytes: &[u8],
    package: &str,
    lock: &Lock,
) -> Result<TestEvidence, String> {
    let (input_sha256, output) = runner.test(bytes, package, &lock.version.to_string())?;
    let status = output
        .failure
        .map(Failure::label)
        .unwrap_or(match output.code {
            Some(0) => "passed",
            Some(20) => "install_failed",
            Some(21) => "installed_version_mismatch",
            Some(22) => "failed",
            _ => "runner_error",
        });
    Ok(TestEvidence {
        input_sha256,
        status: status.into(),
        output: Evidence::from(&output),
    })
}

impl From<&Capture> for Evidence {
    fn from(output: &Capture) -> Self {
        Self {
            exit_code: output.code,
            failure: output.failure.map(|f| f.label().into()),
            stdout_sha256: digest(&output.stdout),
            stderr_sha256: digest(&output.stderr),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_report_rejects_missing_wrong_and_inconsistent_packages() {
        let lock = alloc::format!(
            "version = 4\n[[package]]\nname = \"time\"\nversion = \"0.1.44\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
            "0".repeat(64)
        );
        let inventory = LockInventory::read_public(Kind::Rust, lock.as_bytes()).unwrap();
        let valid = br#"{"results":[{"packages":[{"package":{"ecosystem":"crates.io","name":"time","version":"0.1.44"}}]}]}"#;
        for (data, code) in [
            (valid.as_slice(), 1),
            (br#"{"results":[]}"#.as_slice(), 0),
            (br#"{"results":[{"packages":[{"package":{"ecosystem":"crates.io","name":"other","version":"0.1.44"}}]}]}"#.as_slice(), 0),
            (br#"{"results":[],"results":[]}"#.as_slice(), 0),
            (b"{".as_slice(), 0),
        ] {
            let capture = Capture { code: Some(code), stdout: data.to_vec(), stderr: Vec::new(), failure: None };
            assert!(inventory.verify_public(&capture).is_err());
        }
        let capture = Capture {
            code: Some(0),
            stdout: valid.to_vec(),
            stderr: Vec::new(),
            failure: None,
        };
        assert_eq!(inventory.verify_public(&capture).unwrap().packages, 1);
    }

    #[test]
    fn standalone_scan_requires_full_inventory_and_consistent_exit() {
        let lock = b"version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\
                     [[package]]\nname = \"b\"\nversion = \"1.0.0\"\n";
        let mut scan = Capture {
            code: Some(0),
            failure: None,
            stdout: br#"{"results":[{"packages":[{"package":{"ecosystem":"crates.io","name":"a","version":"1.0.0"}}]}]}"#.to_vec(),
            stderr: Vec::new(),
        };
        assert!(verify_lock_scan(Kind::Rust, lock, &scan).is_err());
        scan.stdout = br#"{"results":[{"packages":[
            {"package":{"ecosystem":"crates.io","name":"a","version":"1.0.0"}},
            {"package":{"ecosystem":"crates.io","name":"b","version":"1.0.0"}}
        ]}]}"#
            .to_vec();
        assert_eq!(
            verify_lock_scan(Kind::Rust, lock, &scan).unwrap().packages,
            2
        );
        scan.code = Some(1);
        assert!(verify_lock_scan(Kind::Rust, lock, &scan).is_err());
    }
}
