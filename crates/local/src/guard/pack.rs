//! Optional signed worktree tools. The v1 staged receipt stays byte-compatible.
//! The independently committed head pins the supplemental receipt by digest.
mod receipt;
mod runtime;
pub(super) use receipt::{candidate, installed, issue};
pub(super) use runtime::Session;

use super::{
    engines, store,
    trust::{
        self, Issue,
        Issue::{Error, Missing},
    },
};
use concierge_core::guard::Check;
use rustix::fd::OwnedFd;
use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Issue>;
const INVALID: Issue = Error("worktree_pack_invalid");
const PROBE: Issue = Error("guard_probe_failed");
const PERIOD: u64 = 30 * 86400;
const BOTH: [Detector; 2] = [Detector::Code, Detector::Workflow];
const MANIFEST: &str = "worktree.json";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Detector {
    Code,
    Workflow,
}

impl Detector {
    fn name(self) -> &'static str {
        match self {
            Self::Code => "opengrep",
            Self::Workflow => "zizmor",
        }
    }
    fn check(self) -> Check {
        match self {
            Self::Code => Check::Code,
            Self::Workflow => Check::Workflow,
        }
    }
    fn lifecycle(self) -> super::lifecycle::Detector {
        match self {
            Self::Code => super::lifecycle::Detector::Opengrep,
            Self::Workflow => super::lifecycle::Detector::Zizmor,
        }
    }
    fn size(self) -> u64 {
        match self {
            Self::Code if super::LINUX => 162_012_064,
            Self::Workflow if super::LINUX => 39_867_440,
            Self::Code => 176_067_752,
            Self::Workflow => 35_976_496,
        }
    }
    fn hash(self) -> &'static str {
        match self {
            Self::Code if super::LINUX => {
                "sha256:c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"
            }
            Self::Workflow if super::LINUX => {
                "sha256:14970ef52920b926a53cd858ca98dced1c85c5b06415cc8a9298a641a41cb772"
            }
            Self::Code => "sha256:d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618",
            Self::Workflow => {
                "sha256:04a7c30003b740ec295fe81cbd1b2f0c6fa02839f10fa715ad64c70e930ae471"
            }
        }
    }
    fn object(self) -> String {
        format!("{}-{}", self.name(), &self.hash()[7..])
    }
    fn verify(self, dir: &OwnedFd, name: &str, sink: &mut impl Write) -> Result<()> {
        trust::verify_binary(dir, name, self.size(), self.hash(), sink)
    }
    fn copy(self, root: &Path, dir: &OwnedFd, name: &str) -> Result<Executable> {
        let temp = trust::temp(root)?;
        let path = temp.path().join(self.name());
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o500)
            .open(&path)
            .map_err(|_| Error("temp_write_failed"))?;
        self.verify(dir, name, &mut out)?;
        Ok(Executable { _dir: temp, path })
    }
    fn scan(
        self,
        exe: &Path,
        path: &[u8],
        bytes: &[u8],
    ) -> std::result::Result<Vec<engines::Hit>, engines::Failure> {
        match self {
            Self::Code => engines::code::scan(exe, path, bytes),
            Self::Workflow => engines::workflow::scan(exe, path, bytes),
        }
    }
    fn probe(self, exe: &Path, deadline: u64) -> Result<()> {
        const WORKFLOW: &[u8] = b".github/workflows/probe.yml";
        const OPEN: &[u8] = b"on: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: printf ok\n";
        const LIMITED: &[u8] = b"on: push\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: printf ok\n";
        let cases: &[(&[u8], &[u8], Option<&str>)] = match self {
            Self::Code => &[
                (b"probe.js", b"eval(\"1+1\");\n", Some("concierge-js-eval")),
                (b"probe.js", b"const result = 1 + 1;\n", None),
                (
                    b"probe.rs",
                    br#"fn main() { let _ = std::process::Command::new("/bin/sh"); }"#,
                    Some("concierge-rust-shell-command"),
                ),
                (
                    b"probe.rs",
                    br#"fn main() { let _ = std::process::Command::new("printf"); }"#,
                    None,
                ),
                (
                    b"probe.rs",
                    b"fn check(c: Client) { c.danger_accept_invalid_certs(true); }",
                    Some("concierge-rust-accept-invalid-tls-certs"),
                ),
                (
                    b"probe.rs",
                    b"fn check(c: Client) { c.danger_accept_invalid_certs(false); }",
                    None,
                ),
            ],
            Self::Workflow => &[
                (WORKFLOW, OPEN, Some("excessive-permissions")),
                (WORKFLOW, LIMITED, None),
            ],
        };
        for &(path, input, expected) in cases {
            if trust::now()? >= deadline {
                return Err(Missing("approval_expired"));
            }
            let hits = self.scan(exe, path, input).map_err(|err| match err {
                engines::Failure::Unavailable => Missing("isolation_unavailable"),
                _ => PROBE,
            })?;
            match expected {
                Some(rule)
                    if hits.len() == 1
                        && hits[0].rule == rule
                        && hits[0].line == if self == Self::Code { 1 } else { 2 } => {}
                None if hits.is_empty() => {}
                _ => return Err(PROBE),
            }
        }
        Ok(())
    }
}

struct Executable {
    _dir: tempfile::TempDir,
    path: PathBuf,
}
