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
    env, fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

pub(super) const INSTALL: &str = "公式 OSV-Scanner v2 が必要です。https://google.github.io/osv-scanner/installation/ を参照してください。";

pub(super) struct Scanner {
    exe: PathBuf,
    fingerprint: String,
    pub(super) version: String,
    work: tempfile::TempDir,
    databases: [Option<(String, bool)>; 2],
}

impl Scanner {
    pub(super) fn open(project: &Path) -> Result<Self, String> {
        let project = project
            .canonicalize()
            .map_err(|_| "検査フォルダを確認できません。")?;
        let exe = env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .filter(|dir| dir.is_absolute() && !dir.starts_with(&project))
            .filter_map(|dir| dir.join("osv-scanner").canonicalize().ok())
            .find(|exe| {
                !exe.starts_with(&project)
                    && exe.metadata().is_ok_and(|m| {
                        m.is_file()
                            && m.permissions().mode() & 0o111 != 0
                            && m.mode() & 0o022 == 0
                            && (m.uid() == 0 || m.uid() == rustix::process::geteuid().as_raw())
                    })
            })
            .ok_or(INSTALL)?;
        let work = tempfile::tempdir().map_err(|_| "検査用の一時領域を作れません。")?;
        let fingerprint = fingerprint(&exe)?;
        let mut scanner = Self {
            exe,
            fingerprint,
            version: String::new(),
            work,
            databases: [None, None],
        };
        write(&scanner.work.path().join("empty.toml"), b"")?;
        let out = runner::scanner_output(
            {
                let mut cmd = scanner.command();
                cmd.arg("--version");
                cmd
            },
            Duration::from_secs(5),
        )?;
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
            return Err(INSTALL.into());
        }
        scanner.version = format!("osv-scanner/{}", version.ok_or(INSTALL)?);
        Ok(scanner)
    }

    pub(super) fn verify_executable(&self) -> Result<(), String> {
        if fingerprint(&self.exe)? != self.fingerprint {
            return Err("検査中に OSV-Scanner が変更されました。".into());
        }
        Ok(())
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
        let (i, ecosystem) = match kind {
            Kind::Next => (0, "npm"),
            Kind::Rust => (1, "crates.io"),
        };
        let hash = digest(db);
        if self.databases[i]
            .as_ref()
            .is_none_or(|(old, _)| old != &hash)
        {
            archive::visit(db, |_, _| Ok(()))?;
            let dir = self.work.path().join("db/osv-scalibr").join(ecosystem);
            fs::create_dir_all(&dir).map_err(|_| "検査用の DB を用意できません。")?;
            write(&dir.join("all.zip"), db)?;
            self.databases[i] = Some((hash, false));
        }
        Ok(i)
    }

    pub(super) fn probe(&mut self, kind: Kind, db: &[u8]) -> Result<(), String> {
        let i = self.database(kind, db)?;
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

    pub(super) fn scan(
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
        if control {
            self.probe(kind, db)?;
        } else {
            self.database(kind, db)?;
        }
        let output = self.capture(name, lock)?;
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
        let mut cmd = self.command();
        cmd.args([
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
        ])
        .arg(self.work.path().join("empty.toml"))
        .arg("-L")
        .arg(&lock);
        let result = runner::scanner_output(cmd, Duration::from_secs(120))?;
        self.verify_executable()?;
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
            cmd.args(["-c", script]);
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
