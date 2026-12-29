//! Common lifecycle and resource boundary for offline dependency test containers.
use super::{Docker, capture};
use concierge_core::{digest::digest, update::Capture};
use std::{fs::File, time::Duration};

const LIMITS: &[&str] = &[
    "--pull=never",
    "--init",
    "--network=none",
    "--ipc=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--no-healthcheck",
    "--log-driver=none",
    "--memory=5g",
    "--memory-swap=5g",
    "--cpus=2",
    "--pids-limit=512",
];
// Only the empty, root-owned volume needs its owner's credentials. No project
// input or host paths are mounted here. Keep all capability and network limits.
const INIT_USER: &str = "--user=0:0";
const TEST_USER: &str = "--user=10001:10001";
pub(in crate::update) const LOOPBACK_READY: &str =
    "concierge: loopback only, TCP verified, external TCP and UDP unreachable";

pub(super) struct Sandbox<'a>(Docker<'a>);

impl<'a> Sandbox<'a> {
    pub(super) fn new(image: &'a str, socket: &str) -> Result<Self, String> {
        Ok(Self(Docker::new(image, socket)?))
    }

    pub(super) fn recipe(&self, engine: &str, scope: &str, script: &str, probe: &[u8]) -> String {
        digest(
            format!(
                "dependency-review/{engine}\n{}\n{}\n{}\n{}\n{INIT_USER}\n{TEST_USER}\n{scope}",
                self.0.image,
                digest(probe),
                digest(script.as_bytes()),
                LIMITS.join("\n"),
            )
            .as_bytes(),
        )
    }

    pub(super) fn run(
        &self,
        archive: File,
        script: &str,
        args: &[&str],
        environment: &[&str],
    ) -> Result<Capture, String> {
        let mut create = self.0.command();
        create.args(["volume", "create"]);
        let result = capture(create, None, Duration::from_secs(10))?;
        let volume = std::str::from_utf8(&result.stdout)
            .map_err(|_| "invalid work volume name")?
            .trim();
        if result.code != Some(0)
            || result.failure.is_some()
            || volume.len() != 64
            || !volume.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("could not create an isolated Docker work volume".into());
        }
        let mount = format!("type=volume,source={volume},target=/work,volume-nocopy");
        let run = self.with_volume(&mount, archive, script, args, environment);
        let mut remove = self.0.command();
        remove.args(["volume", "rm", volume]);
        let removed = capture(remove, None, Duration::from_secs(10))?;
        if removed.code != Some(0) || removed.failure.is_some() {
            return Err("could not release the isolated Docker work volume".into());
        }
        run
    }

    fn with_volume(
        &self,
        mount: &str,
        archive: File,
        script: &str,
        args: &[&str],
        environment: &[&str],
    ) -> Result<Capture, String> {
        let mut init = self.0.command();
        init.args(["run", "--rm"]).args(LIMITS).args([
            INIT_USER,
            "--mount",
            mount,
            "--entrypoint=/usr/bin/timeout",
            self.0.image,
            "5s",
            "/bin/chmod",
            "1777",
            "/work",
        ]);
        let setup = capture(init, None, Duration::from_secs(10))?;
        if setup.code != Some(0) || setup.failure.is_some() {
            return Err("could not initialize the isolated Docker work volume".into());
        }

        let name = format!(
            "{}-dependency-review",
            self.0
                .config
                .path()
                .file_name()
                .expect("temporary directory name")
                .to_string_lossy()
        );
        let mut command = self.0.command();
        command
            .args(["run", "--rm", "--interactive", "--name", &name])
            .args(LIMITS)
            .args([
                TEST_USER,
                "--tmpfs=/tmp:rw,exec,nodev,nosuid,mode=1777,size=256m",
                "--mount",
                mount,
                "--env=HOME=/work/home",
            ]);
        for setting in environment {
            command.args(["--env", setting]);
        }
        command
            .args([
                "--entrypoint=/usr/bin/timeout",
                self.0.image,
                "--kill-after=3s",
                "360s",
                "/bin/sh",
                "-ec",
                script,
                "concierge",
            ])
            .args(args);
        let result = capture(command, Some(archive), Duration::from_secs(370));
        if !result
            .as_ref()
            .is_ok_and(|capture| capture.failure.is_none())
        {
            let mut kill = self.0.command();
            kill.args(["kill", &name]);
            let _ = capture(kill, None, Duration::from_secs(8));
        }
        result
    }
}
