//! No PATH lookup, project settings, network, or implicit tool upgrades.
//! Digests are of the executable extracted from the corresponding upstream
//! release archive. Rules other than our explicit extension are built in.
use super::Tool;
use crate::files::{open_regular, read_file};
use concierge_core::{digest::artifact_id, read_json};
use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, Mode, OFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;

const INVALID: &str = "invalid_guard_approval";
const PERIOD: u64 = 30 * 86400;
pub(super) const RELEASE: &str = "gitleaks-8.30.1+trivy-0.77.0-v1";
const FLAGS: OFlags = OFlags::DIRECTORY
    .union(OFlags::RDONLY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Issue {
    Missing(&'static str),
    Error(&'static str),
}
use Issue::{Error, Missing};
type Result<T> = std::result::Result<T, Issue>;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) struct Approval {
    pub fixture: bool,
    pub root_context: bool,
    at: u64,
}
pub(super) fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error("clock_error"))
}
pub(super) fn trusted(stat: fs::Stat) -> bool {
    stat.st_uid == rustix::process::geteuid().as_raw() && stat.st_mode & 0o022 == 0
}
fn directory(root: Option<&Path>) -> Result<OwnedFd> {
    let missing = Missing("approval_required");
    let home = PathBuf::from(std::env::var_os("HOME").ok_or(missing)?);
    if !home.is_absolute() {
        return Err(Error(INVALID));
    }
    let home = home.canonicalize().map_err(|_| Error(INVALID))?;
    let path = home.join(".config/osv-concierge/guard");
    if root.is_some_and(|root| path.starts_with(root)) {
        return Err(Error("untrusted_guard_location"));
    }
    let mut dir = fs::open(&home, FLAGS, Mode::empty()).map_err(|_| Error(INVALID))?;
    for name in [".config", "osv-concierge", "guard"] {
        if !trusted(fs::fstat(&dir).map_err(|_| Error(INVALID))?) {
            return Err(Error(INVALID));
        }
        dir = fs::openat(&dir, name, FLAGS, Mode::empty()).map_err(|e| {
            if e == rustix::io::Errno::NOENT {
                missing
            } else {
                Error(INVALID)
            }
        })?;
    }
    let stat = fs::fstat(&dir).map_err(|_| Error(INVALID))?;
    if !trusted(stat) || stat.st_mode & 0o077 != 0 {
        return Err(Error(INVALID));
    }
    Ok(dir)
}

pub(super) fn owned(dir: &OwnedFd, name: &str, missing: &'static str) -> Result<()> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if trusted(stat) => Ok(()),
        Err(rustix::io::Errno::NOENT) => Err(Missing(missing)),
        _ => Err(Error(INVALID)),
    }
}

impl Approval {
    pub fn read(root: Option<&Path>) -> Result<Self> {
        let dir = directory(root)?;
        owned(&dir, "approved.json", "approval_required")?;
        let data = read_file(&dir, "approved.json", 2048, INVALID).map_err(|_| Error(INVALID))?;
        Self::decode(&data.bytes, now()?)
    }
    fn decode(data: &[u8], now: u64) -> Result<Self> {
        let bad = Error(INVALID);
        let json = read_json(data).map_err(|_| bad)?;
        let fields = json.as_object().ok_or(bad)?;
        if fields.len() != 4 || json["release"] != RELEASE {
            return Err(bad);
        }
        let at = json["accepted_at"].as_u64().ok_or(bad)?;
        let fixture = match json["rules"].as_str() {
            Some("standard") => false,
            Some("fixture") => true,
            _ => return Err(bad),
        };
        let root_context = json["repository_root_context"].as_bool().ok_or(bad)?;
        let elapsed = now.checked_sub(at).ok_or(Error("clock_error"))?;
        if elapsed >= PERIOD {
            return Err(Missing("approval_expired"));
        }
        Ok(Self {
            fixture,
            root_context,
            at,
        })
    }
}

impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Self::Secret => "gitleaks",
            Self::Docker => "trivy",
        }
    }
    pub(super) fn pin(self) -> Result<&'static str> {
        match (std::env::consts::OS, std::env::consts::ARCH, self) {
            ("macos", "aarch64", Self::Secret) => {
                Ok("sha256:ba52fb1bfabbcde42f032afad3d6e0b19dff8ed105229a16e7caa338bbc0e84f")
            }
            ("macos", "aarch64", Self::Docker) => {
                Ok("sha256:eb265d494ade6a6a90dbd0af98b3443e4c8787bd3e2b6f2c7863d73b253a84b2")
            }
            ("linux", "x86_64", Self::Secret) if super::LINUX => {
                Ok("sha256:88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509")
            }
            ("linux", "x86_64", Self::Docker) if super::LINUX => {
                Ok("sha256:ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37")
            }
            _ => Err(Missing("platform_unverified")),
        }
    }
}

pub(super) fn temp(root: &Path) -> Result<TempDir> {
    let parent = if cfg!(target_os = "macos") {
        Path::new("/private/tmp")
    } else {
        Path::new("/tmp")
    };
    let parent = parent
        .canonicalize()
        .map_err(|_| Error("temp_unavailable"))?;
    if parent.starts_with(root) {
        return Err(Error("unsafe_temp_location"));
    }
    tempfile::Builder::new()
        .prefix("oc-guard-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(|_| Error("temp_unavailable"))
}

pub(super) struct Verified {
    dir: TempDir,
    tool: Tool,
}

impl Verified {
    pub fn prepare(root: &Path, tool: Tool, managed: bool) -> Result<Self> {
        let dir = location(root, managed)?;
        Self::copy(root, tool, &dir, &file_name(tool, managed)?)
    }
    pub(super) fn copy(root: &Path, tool: Tool, source: &OwnedFd, name: &str) -> Result<Self> {
        let dir = temp(root)?;
        let dest = dir.path().join(tool.name());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o500)
            .open(dest)
            .map_err(|_| Error("temp_unavailable"))?;
        verify_into(source, name, tool, &mut file)?;
        Ok(Self { dir, tool })
    }
    pub fn path(&self) -> PathBuf {
        self.dir.path().join(self.tool.name())
    }
    pub fn recheck(&self, root: &Path, managed: bool) -> Result<()> {
        let dir = location(root, managed)?;
        verify_into(
            &dir,
            &file_name(self.tool, managed)?,
            self.tool,
            &mut io::sink(),
        )
        .map_err(|_| Error("tool_changed"))
    }
}

fn location(root: &Path, managed: bool) -> Result<OwnedFd> {
    if managed {
        super::store::installed(Some(root))
    } else {
        directory(Some(root))
    }
}

fn file_name(tool: Tool, managed: bool) -> Result<String> {
    Ok(if managed {
        super::store::object(tool)?
    } else {
        tool.name().to_owned()
    })
}

pub(super) fn verify_into(
    dir: &OwnedFd,
    name: &str,
    tool: Tool,
    output: &mut impl Write,
) -> Result<()> {
    verify_binary(dir, name, tool.size(), tool.pin()?, output)
}

pub(super) fn verify_binary(
    dir: &OwnedFd,
    name: &str,
    size: u64,
    expected: &str,
    output: &mut impl Write,
) -> Result<()> {
    owned(dir, name, "tool_missing")?;
    let bad = Error("tool_integrity");
    let (input, mode) = open_regular(dir, name, size, "size").map_err(|_| bad)?;
    if mode != 0o755 || input.metadata().map_err(|_| bad)?.len() != size {
        return Err(bad);
    }
    let mut input = input.take(size + 1);
    let mut buf = vec![0; 128 * 1024];
    let mut hash = Sha256::new();
    loop {
        let n = input.read(&mut buf).map_err(|_| bad)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        output
            .write_all(&buf[..n])
            .map_err(|_| Error("temp_write_failed"))?;
    }
    if artifact_id(&hash.finalize().into()) != expected {
        return Err(bad);
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn receipt_is_exact_and_expires() {
    let mut json = serde_json::json!({"release":RELEASE,"accepted_at":500,"rules":"standard","repository_root_context":false});
    let decode = |j: &serde_json::Value, now| Approval::decode(j.to_string().as_bytes(), now);
    assert!(decode(&json, 500 + PERIOD - 1).is_ok());
    assert_eq!(
        decode(&json, 500 + PERIOD),
        Err(Missing("approval_expired"))
    );
    assert!(decode(&json, 499).is_err());
    json["allow"] = true.into();
    assert!(decode(&json, 500).is_err());
}
