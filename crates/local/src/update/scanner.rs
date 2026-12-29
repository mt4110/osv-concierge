//! Run the official scanner on only a lock and a pinned offline database.
use super::{archive, runner};
use concierge_core::{
    digest::digest,
    release::Kind,
    update::{Capture, Failure, LockInventory, LockScan},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::OsStr,
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

pub(super) const INSTALL: &str = "公式 OSV-Scanner v2 が必要です。検査フォルダの外に置き、実行権限と PATH を確認してください。https://google.github.io/osv-scanner/installation/ を参照してください。";
const TEMP_ROOT: &str = if crate::guard::LINUX {
    "/tmp"
} else {
    "/private/tmp"
};
const GUARD_EXE: &str = "/opt/homebrew/bin/osv-scanner";
const GUARD_CELLAR: &str = "/opt/homebrew/Cellar/osv-scanner";

pub(crate) const ISOLATION_UNAVAILABLE: &str = "osv_isolation_unavailable";
pub(crate) const SCANNER_UNAVAILABLE: &str = "osv_scanner_unavailable";
type Sandboxed = fn(&Path, &[&str], &Path, &Path) -> Result<Output, &'static str>;

pub(crate) struct Scanner {
    exe: PathBuf,
    fingerprint: String,
    pub(super) version: String,
    work: tempfile::TempDir,
    databases: [Option<(String, bool)>; 2],
    sandbox: Option<Sandboxed>,
}

impl Scanner {
    pub(super) fn open(project: &Path) -> Result<Self, String> {
        crate::guard::osv_allowed()?;
        let project = project
            .canonicalize()
            .map_err(|_| "検査フォルダを確認できません。")?;
        let exe = env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|dir| dir.is_absolute() && !dir.starts_with(&project))
            .filter_map(|dir| dir.join("osv-scanner").canonicalize().ok())
            .find(|exe| !exe.starts_with(&project) && trusted(exe))
            .ok_or(INSTALL)?;
        let work = tempfile::tempdir().map_err(|_| "検査用の一時領域を作れません。")?;
        Self::open_with(exe, None, work)
    }

    /// Fixed platform installation. The version probe shares the lock scan sandbox.
    pub(crate) fn open_isolated(project: &Path, sandbox: Sandboxed) -> Result<Self, String> {
        crate::guard::osv_allowed()?;
        let project = project.canonicalize().map_err(|_| SCANNER_UNAVAILABLE)?;
        let exe = guard_executable().ok_or(SCANNER_UNAVAILABLE)?;
        if exe.starts_with(&project) {
            return Err(SCANNER_UNAVAILABLE.into());
        }
        // A project-controlled TMPDIR must never contain the captured lock or
        // database. Use the same fixed parent as the other guard adapters.
        if !crate::guard::SUPPORTED || Path::new(TEMP_ROOT).starts_with(&project) {
            return Err(ISOLATION_UNAVAILABLE.into());
        }
        Self::open_with(exe, Some(sandbox), isolated_temp()?)
    }

    fn open_with(
        exe: PathBuf,
        sandbox: Option<Sandboxed>,
        work: tempfile::TempDir,
    ) -> Result<Self, String> {
        let fingerprint = fingerprint(&exe)?;
        let mut scanner = Self {
            exe,
            fingerprint,
            version: String::new(),
            work,
            databases: [None, None],
            sandbox,
        };
        write(&scanner.work.path().join("empty.toml"), b"")?;
        let out = scanner.execute(&[OsStr::new("--version")], Duration::from_secs(5))?;
        scanner.verify_executable()?;
        let version = std::str::from_utf8(&out.stdout)
            .ok()
            .and_then(|text| text.lines().next())
            .and_then(|line| line.strip_prefix("osv-scanner version: "))
            .filter(|v| semver::Version::parse(v).is_ok_and(|version| version.major == 2));
        if out.code != Some(0)
            || out.failure.is_some()
            || !out.stderr.is_empty()
            || version.is_none()
        {
            return Err(if sandbox.is_some() {
                SCANNER_UNAVAILABLE
            } else {
                INSTALL
            }
            .into());
        }
        scanner.version = format!("osv-scanner/{}", version.ok_or(INSTALL)?);
        Ok(scanner)
    }

    pub(super) fn verify_executable(&self) -> Result<(), String> {
        crate::guard::osv_allowed()?;
        if (self.sandbox.is_some() && guard_executable().as_ref() != Some(&self.exe))
            || fingerprint(&self.exe)? != self.fingerprint
        {
            return Err("検査中に OSV-Scanner が変更されました。".into());
        }
        Ok(())
    }

    fn execute(&self, args: &[&OsStr], timeout: Duration) -> Result<Capture, String> {
        crate::guard::osv_allowed()?;
        if let Some(sandbox) = self.sandbox {
            let scratch = isolated_temp()?;
            let args = args
                .iter()
                .map(|arg| arg.to_str())
                .collect::<Option<Vec<_>>>()
                .ok_or("osv_input_path")?;
            let output = sandbox(&self.exe, &args, self.work.path(), scratch.path())?;
            return Ok(Capture {
                code: output.status.code(),
                stdout: output.stdout,
                stderr: output.stderr,
                failure: None,
            });
        }
        let mut cmd = self.command();
        cmd.args(args);
        runner::scanner_output(cmd, timeout)
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.exe);
        cmd.env_clear()
            .env("HOME", self.work.path())
            .env("PATH", "/usr/bin:/bin")
            .env(
                "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
                self.work.path().join("db"),
            )
            .current_dir(self.work.path());
        cmd
    }

    fn database(&mut self, kind: Kind, db: &[u8]) -> Result<usize, String> {
        let (i, path) = self.database_path(kind);
        let hash = digest(db);
        if self.databases[i]
            .as_ref()
            .is_none_or(|(old, _)| old != &hash)
        {
            if self.sandbox.is_some() && self.databases[i].is_some() {
                return Err("osv_evidence_changed".into());
            }
            archive::visit(db, |_, _| Ok(()))?;
            fs::create_dir_all(path.parent().expect("database directory"))
                .map_err(|_| "検査用の DB を用意できません。")?;
            if self.sandbox.is_some() {
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o400)
                    .open(&path)
                    .and_then(|mut file| file.write_all(db))
                    .map_err(|_| "osv_database_copy_failed")?;
            } else {
                write(&path, db)?;
            }
            self.databases[i] = Some((hash, false));
        }
        Ok(i)
    }

    fn database_path(&self, kind: Kind) -> (usize, PathBuf) {
        let (index, ecosystem) = match kind {
            Kind::Next => (0, "npm"),
            Kind::Rust => (1, "crates.io"),
        };
        let path = self
            .work
            .path()
            .join("db/osv-scalibr")
            .join(ecosystem)
            .join("all.zip");
        (index, path)
    }

    pub(crate) fn verify_isolated(&self, kind: Kind) -> Result<(), String> {
        self.verify_executable()?;
        let (i, path) = self.database_path(kind);
        let expected = self.databases[i].as_ref().map(|(hash, _)| hash);
        if expected != Some(&fingerprint(&path)?)
            || fingerprint(&self.work.path().join("empty.toml"))? != digest(b"")
        {
            return Err("osv_evidence_changed".into());
        }
        Ok(())
    }

    pub(super) fn probe(&mut self, kind: Kind, db: &[u8]) -> Result<(), String> {
        let i = self.database(kind, db)?;
        self.probe_ready(kind, i)
    }

    fn probe_ready(&mut self, kind: Kind, i: usize) -> Result<(), String> {
        if self.databases[i]
            .as_ref()
            .is_some_and(|(_, checked)| *checked)
        {
            return Ok(());
        }
        let (name, lock, id) = match kind {
            Kind::Next => (
                "package-lock.json",
                json!({"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{
                    "version":"4.17.15","integrity":"sha512-example",
                    "resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
                }}})
                .to_string(),
                "GHSA-35jh-r3h4-6jhm",
            ),
            Kind::Rust => (
                "Cargo.lock",
                format!(
                    "version = 4\n[[package]]\nname = \"time\"\nversion = \"0.1.44\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
                    "0".repeat(64)
                ),
                "RUSTSEC-2020-0071",
            ),
        };
        let output = self.capture(name, lock.as_bytes())?;
        let scan = LockInventory::read_public(kind, lock.as_bytes())?.verify_public(&output)?;
        if !scan.findings.iter().any(|f| f.id == id) {
            return Err(
                "OSV DB の確認用勧告を検出できません。ZIP の種類と内容を確認してください。".into(),
            );
        }
        if let Some((_, checked)) = &mut self.databases[i] {
            *checked = true;
        }
        Ok(())
    }

    pub(crate) fn scan(
        &mut self,
        kind: Kind,
        name: &str,
        lock: &[u8],
        db: &[u8],
        control: bool,
    ) -> Result<(Capture, LockScan), String> {
        let inventory = LockInventory::read_public(kind, lock)?;
        if inventory.packages() == 0 {
            return Err("検査する公開依存がありません。".into());
        }
        let i = self.database(kind, db)?;
        if self.sandbox.is_some() {
            self.verify_isolated(kind)?;
        }
        if control {
            self.probe_ready(kind, i)?;
        }
        let output = self.capture(name, lock)?;
        if self.sandbox.is_some() {
            self.verify_isolated(kind)?;
        }
        let scan = inventory.verify_public(&output)?;
        Ok((output, scan))
    }

    fn capture(&self, name: &str, bytes: &[u8]) -> Result<Capture, String> {
        if !matches!(
            name,
            "package-lock.json" | "npm-shrinkwrap.json" | "Cargo.lock"
        ) {
            return Err("未対応のロックファイル名です。".into());
        }
        self.verify_executable()?;
        let lock = self.work.path().join(name);
        write(&lock, bytes)?;
        let lock = lock
            .canonicalize()
            .map_err(|_| "検査用ロックを確認できません。")?;
        let config = self.work.path().join("empty.toml");
        let config = if self.sandbox.is_some() {
            config.canonicalize().map_err(|_| "osv_evidence_changed")?
        } else {
            config
        };
        let mut args: Vec<_> = [
            "scan",
            "source",
            "--offline",
            "--no-resolve",
            "--all-packages",
            "--verbosity",
            "error",
            "--format",
            "json",
            "--config",
        ]
        .into_iter()
        .map(OsStr::new)
        .collect();
        args.extend([config.as_os_str(), OsStr::new("-L"), lock.as_os_str()]);
        let result = self.execute(&args, Duration::from_secs(120))?;
        self.verify_executable()?;
        if self.sandbox.is_some() && fingerprint(&lock)? != digest(bytes) {
            return Err("osv_evidence_changed".into());
        }
        match result.failure {
            Some(Failure::Timeout) => return Err("OSV-Scanner が制限時間を超えました。".into()),
            Some(Failure::OutputLimit) => {
                return Err("OSV-Scanner の出力が上限を超えました。".into());
            }
            None => {}
        }
        if !matches!(result.code, Some(0 | 1)) || !result.stderr.is_empty() {
            return Err(
                "OSV-Scanner の検査に失敗しました。オフライン DB と検査器の版を確認してください。"
                    .into(),
            );
        }
        let value: Value = serde_json::from_slice(&result.stdout)
            .map_err(|_| "OSV-Scanner の JSON を読めません。")?;
        let sources = value["results"]
            .as_array()
            .ok_or("OSV-Scanner の検査対象がありません。")?;
        if sources.len() != 1
            || sources[0]["source"]["type"] != "lockfile"
            || sources[0]["source"]["path"].as_str().map(Path::new) != Some(lock.as_path())
        {
            return Err("OSV-Scanner の検査対象が指定したロックと一致しません。".into());
        }
        Ok(result)
    }
}

fn isolated_temp() -> Result<tempfile::TempDir, String> {
    tempfile::Builder::new()
        .prefix("oc-osv-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(TEMP_ROOT)
        .map_err(|_| "osv_scratch_failed".into())
}

fn trusted(exe: &Path) -> bool {
    exe.metadata().is_ok_and(|m| {
        m.is_file()
            && m.permissions().mode() & 0o111 != 0
            && m.mode() & 0o022 == 0
            && (m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw())
    })
}

fn guard_executable() -> Option<PathBuf> {
    if crate::guard::LINUX {
        let path = Path::new("/usr/local/bin/osv-scanner");
        let exe = path.canonicalize().ok()?;
        return (exe == path && trusted(&exe) && exe.metadata().ok()?.uid() == 0).then_some(exe);
    }
    let exe = Path::new(GUARD_EXE).canonicalize().ok()?;
    (exe.starts_with(GUARD_CELLAR) && trusted(&exe)).then_some(exe)
}

pub(super) fn lock_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Next => "package-lock.json",
        Kind::Rust => "Cargo.lock",
    }
}

fn write(path: &Path, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|_| "OSV 検査用の一時ファイルを書けません。".into())
}

fn fingerprint(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut file = fs::File::open(path).map_err(|_| INSTALL)?;
    let mut hash = Sha256::new();
    let mut buf = [0; 32 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|_| INSTALL)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(concierge_core::digest::artifact_id(&hash.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rejects_output_for_a_different_lock() {
        let work = tempfile::tempdir().unwrap();
        let exe = work.path().join("fixture");
        write(&exe, b"#!/bin/sh\nprintf '%s\\n' '{\"results\":[{\"source\":{\"path\":\"wrong\",\"type\":\"lockfile\"}}]}'\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        let scanner = Scanner {
            fingerprint: fingerprint(&exe).unwrap(),
            exe,
            version: "fixture".into(),
            work,
            databases: [None, None],
            sandbox: None,
        };
        let error = scanner.capture("Cargo.lock", b"").err().unwrap();
        assert!(error.contains("指定したロックと一致しません"));
    }

    #[test]
    fn detects_timeout_signal_and_oversized_diagnostics() {
        for (script, timeout, expected) in [
            ("exec /bin/sleep 2", 30, "timeout"),
            ("kill -TERM $$", 1000, "signal"),
            ("/usr/bin/head -c 65537 /dev/zero >&2", 1000, "limit"),
        ] {
            let mut cmd = Command::new("/bin/sh");
            cmd.env_clear().args(["-c", script]);
            let capture = runner::scanner_output(cmd, Duration::from_millis(timeout)).unwrap();
            match expected {
                "timeout" => assert!(matches!(capture.failure, Some(Failure::Timeout))),
                "signal" => assert!(capture.failure.is_none() && capture.code.is_none()),
                "limit" => assert!(matches!(capture.failure, Some(Failure::OutputLimit))),
                _ => unreachable!(),
            }
        }
    }
}
