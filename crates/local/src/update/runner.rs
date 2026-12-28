//! Run fixed scanner and test commands in fresh, local, unprivileged containers.
pub(super) mod npm_review;
pub(super) mod review_sandbox;
pub(super) mod rust_review;

use concierge_core::{
    MAX_INPUT,
    digest::valid_digest,
    update::{Capture, Failure},
};
use std::{
    env,
    fs::File,
    io::{self, Read},
    os::unix::fs::FileTypeExt,
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const SCAN: &str = r#"
cd /work
tar -xf -
: > /work/osv-scanner.toml
lock=/work/package-lock.json
if [ -f /work/Cargo.lock ]; then lock=/work/Cargo.lock; fi
exec osv-scanner scan source --offline --no-resolve --all-packages --verbosity error \
  --format json --config /work/osv-scanner.toml -L "$lock"
"#;
const INSTALL: &str = r#"
cd /work
tar -xf -
mkdir /work/.concierge-home /work/.concierge-cache
for tarball in /work/vendor/npm/*.tgz; do
  [ -f "$tarball" ] || continue
  npm cache add --offline --ignore-scripts --no-audit --no-fund "$tarball" || exit 20
done
npm ci --offline --ignore-scripts --no-audit --no-fund --include=dev || exit 20
node -e '
const fs = require("node:fs");
const [name, version] = process.argv.slice(1);
const pkg = JSON.parse(fs.readFileSync("node_modules/" + name + "/package.json"));
if (pkg.name !== name || pkg.version !== version) process.exit(1);
' "$1" "$2" || exit 21
"#;
const TEST: &str = r#"
npm test --offline --ignore-scripts --no-audit --no-fund || exit 22
"#;
const VERSIONS: &str = "osv-scanner --version; node --version; npm --version";

pub(super) struct Docker<'a> {
    pub(super) image: &'a str,
    host: String,
    config: tempfile::TempDir,
}

impl<'a> Docker<'a> {
    pub(super) fn local(image: &'a str, socket: &str) -> Result<Self, String> {
        if !Path::new(socket).is_absolute()
            || !std::fs::metadata(socket).is_ok_and(|m| m.file_type().is_socket())
        {
            return Err("runner requires an existing local Docker Unix socket".into());
        }
        Ok(Self {
            image,
            host: format!("unix://{socket}"),
            config: tempfile::Builder::new()
                .prefix("concierge-runner-")
                .tempdir()
                .map_err(|e| e.to_string())?,
        })
    }
    pub(super) fn new(image: &'a str, socket: &str) -> Result<Self, String> {
        if !valid_digest(image) {
            return Err("runner image must be a local sha256 image ID".into());
        }
        let docker = Self::local(image, socket)?;
        let mut inspect = docker.command();
        inspect.args([
            "image",
            "inspect",
            "--format",
            "{{json .Config.Volumes}}",
            image,
        ]);
        let result = capture(inspect, None, Duration::from_secs(10))?;
        if result.code != Some(0) || result.failure.is_some() {
            return Err("cannot inspect the pinned local runner image".into());
        }
        if !matches!(result.stdout.as_slice(), b"null\n" | b"{}\n") {
            return Err("runner image must not declare volumes".into());
        }
        Ok(docker)
    }

    pub(super) fn versions(&self) -> Result<String, String> {
        let capture = self.run("versions", VERSIONS, None, &[])?;
        if capture.code != Some(0) || capture.failure.is_some() || capture.stdout.len() > 4096 {
            return Err("cannot read the runner tool versions".into());
        }
        let versions =
            String::from_utf8(capture.stdout).map_err(|_| "invalid tool version output")?;
        if !versions.starts_with("osv-scanner version: 2.") {
            return Err("runner requires OSV-Scanner v2".into());
        }
        Ok(versions.trim().to_owned())
    }

    pub(super) fn scan(&self, archive: File) -> Result<Capture, String> {
        self.run("scan", SCAN, Some(archive), &[])
    }

    pub(super) fn test(
        &self,
        archive: File,
        package: &str,
        version: &str,
    ) -> Result<Capture, String> {
        self.run(
            "test",
            &format!("{INSTALL}{TEST}"),
            Some(archive),
            &[package, version],
        )
    }

    pub(super) fn install(
        &self,
        archive: File,
        package: &str,
        version: &str,
    ) -> Result<Vec<u8>, String> {
        let script = format!("{{ {INSTALL}\n}} >&2\nexec tar --sort=name -cf - node_modules");
        let out = self.run("install", &script, Some(archive), &[package, version])?;
        if out.code != Some(0) || out.failure.is_some() {
            return Err("isolated dependency export failed".into());
        }
        Ok(out.stdout)
    }

    pub(super) fn save(&self) -> Result<File, String> {
        let path = self.config.path().join("base.tar");
        let mut cmd = self.command();
        cmd.args(["image", "save", "-o"]).arg(&path).arg(self.image);
        let result = capture(cmd, None, Duration::from_secs(90))?;
        if result.code != Some(0) || result.failure.is_some() {
            return Err("cannot export local base image".into());
        }
        File::open(path).map_err(|e| e.to_string())
    }

    pub(super) fn test_image(&self, archive: File, manifest: &str) -> Result<Capture, String> {
        self.load_manifest(archive, manifest)?;
        self.test_manifest(manifest)
    }
    pub(super) fn load_manifest(&self, archive: File, manifest: &str) -> Result<(), String> {
        let mut cmd = self.command();
        cmd.args(["image", "load", "--quiet"]);
        let result = capture(cmd, Some(archive), Duration::from_secs(90))?;
        if result.code != Some(0) || result.failure.is_some() {
            return Err("Docker rejected built OCI image".into());
        }
        let mut inspect = self.command();
        inspect.args([
            "image",
            "inspect",
            "--format",
            "{{.Descriptor.digest}}",
            manifest,
        ]);
        let result = capture(inspect, None, Duration::from_secs(10))?;
        if result.code != Some(0)
            || result.failure.is_some()
            || result.stdout != format!("{manifest}\n").as_bytes()
        {
            return Err("Docker did not retain the exact OCI manifest".into());
        }
        Ok(())
    }

    pub(super) fn test_manifest(&self, manifest: &str) -> Result<Capture, String> {
        let built = Docker::new(
            manifest,
            self.host.strip_prefix("unix://").ok_or("invalid socket")?,
        )?;
        built.run("image-test", TEST, None, &[])
    }

    pub(super) fn buildx(
        &self,
        input: File,
        context: &str,
        label: &str,
        output: &Path,
    ) -> Result<File, String> {
        let mut cmd = self.command();
        if let Some(home) = env::var_os("HOME") {
            let plugins = Path::new(&home).join(".docker/cli-plugins");
            if plugins.is_dir() {
                let config = serde_json::json!({"cliPluginsExtraDirs":[plugins]});
                std::fs::write(self.config.path().join("config.json"), config.to_string())
                    .map_err(|e| e.to_string())?;
            }
        }
        let dest = output
            .to_str()
            .filter(|s| !s.contains([',', '"', '\n']))
            .ok_or("unsupported temporary path")?;
        cmd.env("DOCKER_HOST", &self.host)
            .env("DOCKER_CONFIG", self.config.path())
            .args([
                "buildx",
                "build",
                "--network=none",
                "--pull=false",
                "--no-cache",
                "--provenance=false",
                "--sbom=false",
                "--build-context",
                context,
                "--label",
                &format!("org.osv-concierge.input={label}"),
                "--output",
                &format!("type=oci,dest={dest}"),
                "-",
            ]);
        let result = capture(cmd, Some(input), Duration::from_secs(180))?;
        if result.code != Some(0) || result.failure.is_some() {
            return Err(
                "offline Dockerfile build failed (check Buildx, local base, cache and Dockerfile)"
                    .into(),
            );
        }
        File::open(output).map_err(|e| e.to_string())
    }

    pub(super) fn command(&self) -> Command {
        let mut cmd = Command::new("docker");
        cmd.env_clear()
            .env("PATH", env::var_os("PATH").unwrap_or_default())
            .args(["--config"])
            .arg(self.config.path())
            .args(["--host", &self.host]);
        cmd
    }

    fn run(
        &self,
        phase: &str,
        script: &str,
        archive: Option<File>,
        args: &[&str],
    ) -> Result<Capture, String> {
        let name = format!(
            "{}-{phase}",
            self.config
                .path()
                .file_name()
                .expect("temporary dir")
                .to_string_lossy()
        );
        let mut cmd = self.command();
        cmd.args([
            "run",
            "--rm",
            "--interactive",
            "--name",
            &name,
            "--pull=never",
            "--network=none",
            "--ipc=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--no-healthcheck",
            "--log-driver=none",
            "--user=10001:10001",
            "--memory=1536m",
            "--memory-swap=1536m",
            "--cpus=1",
            "--pids-limit=128",
            "--tmpfs=/work:rw,nodev,nosuid,mode=1777,size=640m",
            "--tmpfs=/tmp:rw,noexec,nodev,nosuid,mode=1777,size=64m",
            "--env=HOME=/work/.concierge-home",
            "--env=npm_config_cache=/work/.concierge-cache",
            "--env=npm_config_userconfig=/tmp/.concierge-user.npmrc",
            "--env=npm_config_globalconfig=/tmp/.concierge-global.npmrc",
            "--env=OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/work/db",
            "--entrypoint=/usr/bin/timeout",
            self.image,
            "--kill-after=3s",
            "55s",
            "/bin/sh",
            "-ec",
            script,
            "concierge",
        ])
        .args(args);
        let result = capture(cmd, archive, Duration::from_secs(60))?;
        if result.failure.is_some() {
            let mut stop = self.command();
            stop.args(["kill", &name]);
            let _ = capture(stop, None, Duration::from_secs(8));
        }
        Ok(result)
    }
}

pub(super) fn capture(
    cmd: Command,
    input: Option<File>,
    timeout: Duration,
) -> Result<Capture, String> {
    limited(cmd, input, timeout, MAX_INPUT)
}
pub(super) fn limited(
    cmd: Command,
    input: Option<File>,
    timeout: Duration,
    limit: u64,
) -> Result<Capture, String> {
    collect(cmd, input, timeout, limit, MAX_INPUT, false)
}

// The supervisor owns a new group per project. Nested Docker clients must
// remain in that group, so ordinary command capture never creates a group.
pub(super) fn supervise(cmd: Command, timeout: Duration) -> Result<Capture, String> {
    collect(cmd, None, timeout, 64 * 1024, 64 * 1024, true)
}

pub(super) fn scanner_output(cmd: Command, timeout: Duration) -> Result<Capture, String> {
    collect(cmd, None, timeout, MAX_INPUT, 64 * 1024, false)
}

fn collect(
    mut cmd: Command,
    input: Option<File>,
    timeout: Duration,
    limit: u64,
    err_limit: u64,
    group: bool,
) -> Result<Capture, String> {
    if group {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    // Serialize just the spawn window. A peer must never inherit an open
    // write end of these pipes on platforms without atomic close-on-exec.
    static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = SPAWN
        .lock()
        .map_err(|_| "cannot isolate child descriptors")?;
    let mut child = cmd
        .stdin(input.map_or_else(Stdio::null, Stdio::from))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start local process: {e}"))?;
    drop(guard);
    let over_limit = Arc::new(AtomicBool::new(false));
    let stdout = reader(
        child.stdout.take().expect("stdout pipe"),
        limit,
        over_limit.clone(),
    );
    let stderr = reader(
        child.stderr.take().expect("stderr pipe"),
        err_limit,
        over_limit.clone(),
    );
    let status = wait(&mut child, timeout, &over_limit);
    if !matches!(status, Ok(Some(_))) {
        if group && matches!(status, Ok(None)) {
            use rustix::process::{Pid, Signal, kill_process_group};
            // The timed-out child has not been reaped, so its PID is reserved.
            let _ = kill_process_group(Pid::from_child(&child), Signal::KILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    let stdout = stdout
        .join()
        .map_err(|_| "cannot collect stdout")?
        .map_err(|e| e.to_string())?;
    let stderr = stderr
        .join()
        .map_err(|_| "cannot collect stderr")?
        .map_err(|e| e.to_string())?;
    let status = status.map_err(|e| e.to_string())?;
    let failure = if over_limit.load(Ordering::Relaxed) {
        Some(Failure::OutputLimit)
    } else if status.is_none() || status.and_then(|s| s.code()) == Some(124) {
        Some(Failure::Timeout)
    } else {
        None
    };
    Ok(Capture {
        code: status.and_then(|s| s.code()),
        stdout,
        stderr,
        failure,
    })
}

fn reader(
    stream: impl Read + Send + 'static,
    limit: u64,
    over_limit: Arc<AtomicBool>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        stream.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            over_limit.store(true, Ordering::Relaxed);
        }
        Ok(bytes)
    })
}

fn wait(
    child: &mut Child,
    timeout: Duration,
    over_limit: &AtomicBool,
) -> io::Result<Option<ExitStatus>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if start.elapsed() >= timeout || over_limit.load(Ordering::Relaxed) {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(20));
    }
}
