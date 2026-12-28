//! Build only the CLI, using the host toolchain. Never package an arbitrary old binary.
use crate::{CLI, VERSION};
use std::{env, fs, path::Path, process::Command};

pub(crate) struct Platform {
    pub target: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
}

impl Platform {
    pub fn native() -> Result<Self, &'static str> {
        let (target, os, arch) = match (env::consts::OS, env::consts::ARCH) {
            ("macos", "aarch64") => ("aarch64-apple-darwin", "macos", "arm64"),
            ("macos", "x86_64") => ("x86_64-apple-darwin", "macos", "x86_64"),
            ("linux", "aarch64") if cfg!(target_env = "gnu") => {
                ("aarch64-unknown-linux-gnu", "linux", "arm64")
            }
            ("linux", "x86_64") if cfg!(target_env = "gnu") => {
                ("x86_64-unknown-linux-gnu", "linux", "x86_64")
            }
            _ => return Err("この OS または CPU での Homebrew 用ビルドには未対応です。"),
        };
        Ok(Self { target, os, arch })
    }
}

pub(crate) fn compile(
    root: &Path,
    platform: &Platform,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut paths = Vec::new();
    let mut flags = Vec::new();
    for (path, label) in [
        (env::var_os("HOME").map(Into::into), "home"),
        (env::var_os("CARGO_HOME").map(Into::into), "cargo"),
        (Some(root.to_path_buf()), "source"),
    ] {
        if let Some(path) = path.filter(|p| p.is_absolute() && p.parent().is_some()) {
            let raw = path.to_str().ok_or("non-UTF-8 build path")?;
            if raw.contains(['\x1f', '=']) {
                return Err("unsupported build path".into());
            }
            flags.push(format!("--remap-path-prefix={raw}=/{label}"));
            paths.push(path);
        }
    }
    let target_dir = root.join("target/dist-build");
    let status = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .current_dir(root)
        .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"))
        .env("CARGO_PROFILE_RELEASE_STRIP", "symbols")
        .args([
            "build",
            "--release",
            "--locked",
            "--offline",
            "-p",
            CLI,
            "--bin",
            CLI,
            "--target",
            platform.target,
            "--target-dir",
        ])
        .arg(&target_dir)
        .status()?;
    if !status.success() {
        return Err("CLI のビルドに失敗しました。".into());
    }
    let executable = target_dir.join(platform.target).join("release").join(CLI);
    let version = Command::new(&executable).arg("--version").output()?;
    if !version.status.success() || version.stdout != format!("{CLI} {VERSION}\n").as_bytes() {
        return Err("CLI のバージョンが配布情報と一致しません。".into());
    }
    let bytes = fs::read(&executable)?;
    for path in paths {
        let needle = path.as_os_str().as_encoded_bytes();
        if bytes.windows(needle.len()).any(|window| window == needle) {
            return Err("配布バイナリにローカルのビルドパスが残っています。".into());
        }
    }
    Ok(bytes)
}
