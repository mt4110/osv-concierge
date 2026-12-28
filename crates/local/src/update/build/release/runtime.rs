//! Borrow only the Linux Node executable and its shared libraries from a pinned
//! local image. Run the actual scratch image without a published port.
use super::{super::verify, files::Files};
use crate::{
    files::Input,
    update::runner::{Docker, capture, limited},
};
use concierge_core::{digest::digest, release::Kind};
use std::{process::Command, time::Duration};

pub(super) fn command(docker: &Docker<'_>, network: &str) -> Command {
    let mut cmd = docker.command();
    cmd.args([
        "run",
        "--rm",
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--no-healthcheck",
        "--user=10001:10001",
        "--pids-limit=128",
        "--memory=768m",
        "--cpus=1",
        "--tmpfs=/tmp:rw,noexec,nodev,nosuid,size=16m",
        "--network",
        network,
    ]);
    cmd
}

pub fn names(arch: &str) -> Vec<String> {
    let (loader, triplet) = if arch == "arm64" {
        ("lib/ld-linux-aarch64.so.1", "aarch64")
    } else {
        ("lib64/ld-linux-x86-64.so.2", "x86_64")
    };
    let mut files = vec!["usr/local/bin/node".into(), loader.into()];
    for lib in [
        "libdl.so.2",
        "libstdc++.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "libpthread.so.0",
        "libc.so.6",
    ] {
        files.push(format!("lib/{triplet}-linux-gnu/{lib}"));
    }
    files
}

pub fn node(docker: &Docker<'_>, arch: &str) -> Result<Files, String> {
    let names = names(arch);
    let mut cmd = command(docker, "none");
    cmd.args([
        "--entrypoint=/bin/tar",
        docker.image,
        "-chf",
        "-",
        "-C",
        "/",
    ])
    .args(&names);
    let output = limited(cmd, None, Duration::from_secs(60), 180 * 1024 * 1024)?;
    if output.code != Some(0) || output.failure.is_some() {
        return Err("cannot export local glibc Node runtime".into());
    }
    let files = verify::entries(&output.stdout, names.len())?;
    let mut result = Files::new();
    for name in names {
        let (_, bytes) = files.get(&name).ok_or("missing runtime library")?;
        if !bytes.starts_with(b"\x7fELF") {
            return Err("expected ELF runtime".into());
        }
        result.insert(
            name,
            Input {
                mode: 0o755,
                bytes: bytes.to_vec(),
            },
        );
    }
    Ok(result)
}

pub fn smoke(
    docker: &Docker<'_>,
    manifest: &str,
    kind: Kind,
    holder: Option<&str>,
) -> Result<String, String> {
    let mut cmd = command(docker, "none");
    let tmp = tempfile::Builder::new()
        .prefix("concierge-release-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let name = tmp
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .ok_or("bad container name")?;
    cmd.args(["--name", name]);
    if let Some(id) = holder {
        cmd.args([
            "--volumes-from",
            id,
            "--env",
            match kind {
                Kind::Next => "NODE_V8_COVERAGE=/probe",
                Kind::Rust => "LLVM_PROFILE_FILE=/probe/run.profraw",
            },
        ]);
    }
    if kind == Kind::Next {
        cmd.args(["--detach", manifest]);
    } else {
        cmd.args([manifest, "--version"]);
    }
    let outcome = (|| {
        let run = capture(cmd, None, Duration::from_secs(25))?;
        if run.code != Some(0) || run.failure.is_some() || run.stdout.is_empty() {
            return Err("final image did not start or return version".into());
        }
        if kind == Kind::Rust {
            return Ok(digest(&run.stdout));
        }
        // Helper enters only the server's isolated network namespace. No new interface.
        let mut probe = command(docker, &format!("container:{name}"));
        probe.args([
            "--entrypoint=/bin/bash",
            docker.image,
            "-c",
            r#"for i in {1..50}; do
  if exec 3<>/dev/tcp/127.0.0.1/3000; then
    printf 'GET / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3
    exec cat <&3
  fi
  sleep 0.2
done
exit 1"#,
        ]);
        let response = capture(probe, None, Duration::from_secs(25))?;
        if response.code != Some(0)
            || response.failure.is_some()
            || !response.stdout.starts_with(b"HTTP/1.1 200 ")
            || !response
                .stdout
                .windows(5)
                .any(|w| w.eq_ignore_ascii_case(b"<html"))
        {
            return Err("isolated GET / did not return HTTP 200 with HTML".into());
        }
        if holder.is_some() {
            let mut stop = docker.command();
            stop.args(["stop", "-t", "8", name]);
            let exit = capture(stop, None, Duration::from_secs(12))?;
            if exit.code != Some(0) || exit.failure.is_some() {
                return Err("cannot flush V8 coverage".into());
            }
        }
        Ok(digest(&response.stdout))
    })();
    if (kind == Kind::Next && holder.is_none()) || outcome.is_err() {
        let mut stop = docker.command();
        stop.args(["kill", name]);
        let _ = capture(stop, None, Duration::from_secs(10));
    }
    outcome
}
