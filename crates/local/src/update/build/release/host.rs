//! Offline, trusted local toolchains only. Test and build get separate work trees.
use super::{
    Release,
    files::{self, Files, Scope, Source},
};
use crate::{
    files::read_file,
    update::{
        bundle::{Bundle, open_dir},
        runner::capture,
    },
};
use concierge_core::update::{Capture, remediation::input_id};
use concierge_core::{digest::digest, release::Kind};
use std::{
    env, fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

pub(super) fn program(name: &str) -> Result<PathBuf, String> {
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .filter(|d| d.is_absolute())
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("missing tool {name}"))
}

pub struct Output {
    pub files: Files,
    pub validation: String,
    pub build: String,
    pub tools: String,
    pub deps: String,
}

pub(super) fn command(
    tool: &Path,
    root: &Path,
    app: &Path,
    home: &Path,
) -> Result<Command, String> {
    let user = PathBuf::from(env::var_os("HOME").ok_or("HOME required")?);
    let reg = user.join(".cargo/registry");
    let rust = user.join(".rustup/toolchains");
    let mut cmd = if cfg!(target_os = "macos") {
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        for (name, path) in [
            ("TMP", root),
            (
                "TMPDIR",
                &env::temp_dir().canonicalize().map_err(|e| e.to_string())?,
            ),
            ("USER_HOME", user.as_path()),
            ("RUST", &rust),
            ("REG", &reg),
        ] {
            cmd.arg("-D").arg(format!("{name}={}", path.display()));
        }
        cmd.args([
            "-p",
            r#"(version 1)(allow default)(deny network*)(allow network-bind network-inbound (local unix-socket (subpath (param "TMP"))))(deny file-write*)
          (allow file-write* (subpath (param "TMP")) (literal "/dev/null"))
          (deny file-read* (subpath (param "USER_HOME")) (subpath (param "TMPDIR")) (subpath "/private/tmp"))
          (allow file-read-metadata (literal "/private/tmp"))
          (allow file-read* (subpath (param "TMP")))
          (allow file-read* (subpath (param "RUST")) (subpath (param "REG")))"#,
        ]);
        cmd
    } else if cfg!(target_os = "linux") {
        let mut cmd = Command::new("bwrap");
        cmd.args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
        ]);
        for p in [
            Path::new("/usr"),
            Path::new("/bin"),
            Path::new("/lib"),
            Path::new("/lib64"),
            &reg,
            &rust,
        ] {
            if p.exists() {
                cmd.arg("--ro-bind").arg(p).arg(p);
            }
        }
        cmd.arg("--bind")
            .arg(root)
            .arg(root)
            .arg("--chdir")
            .arg(app);
        cmd
    } else {
        return Err("unsupported build host".into());
    };
    cmd.arg(tool)
        .current_dir(app)
        .env_clear()
        .env("PATH", env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("TMPDIR", home)
        .env("CARGO_HOME", home.join("cargo"))
        .env("CARGO_NET_OFFLINE", "true")
        .env("NEXT_TELEMETRY_DISABLED", "1")
        .env("NEXT_PRIVATE_STANDALONE", "1")
        .env("NEXT_IGNORE_INCORRECT_LOCKFILE", "1")
        .env("npm_config_offline", "true")
        .env("CI", "true");
    Ok(cmd)
}

fn binary_owner(metadata: &[u8], binary: &str) -> Result<String, String> {
    let value: serde_json::Value =
        serde_json::from_slice(metadata).map_err(|_| "invalid cargo metadata")?;
    let mut owners = value["packages"]
        .as_array()
        .ok_or("missing workspace")?
        .iter()
        .filter(|p| {
            p["targets"].as_array().is_some_and(|ts| {
                ts.iter()
                    .any(|t| t["kind"][0] == "bin" && t["name"] == binary)
            })
        });
    let name = owners
        .next()
        .and_then(|p| p["name"].as_str())
        .ok_or("unknown binary")?;
    if owners.next().is_some() {
        return Err("ambiguous workspace binary".into());
    }
    Ok(name.to_string())
}

fn execute(cmd: Command, stage: &str) -> Result<String, String> {
    let out = capture(cmd, None, Duration::from_secs(360))?;
    if out.code != Some(0) || out.failure.is_some() {
        return Err(format!(
            "{stage} failed (exit {:?}, failure {:?}, stderr {})",
            out.code,
            out.failure.is_some(),
            digest(&out.stderr)
        ));
    }
    Ok(digest(
        format!("{}:{}:{}", stage, digest(&out.stdout), digest(&out.stderr)).as_bytes(),
    ))
}

fn setup(
    root: &Path,
    source: &Source,
    dir: &Path,
    kind: Kind,
) -> Result<(PathBuf, PathBuf, String), String> {
    let app = root.join("app");
    let home = root.join("home");
    let io = |e: std::io::Error| e.to_string();
    fs::create_dir_all(&home).map_err(io)?;
    files::materialize(&source.files, &app).map_err(io)?;
    if kind == Kind::Rust {
        let cache =
            PathBuf::from(env::var_os("HOME").ok_or("HOME required")?).join(".cargo/registry");
        let reg = home.join("cargo/registry");
        fs::create_dir_all(&reg).map_err(io)?;
        for d in ["index", "cache"] {
            symlink(cache.join(d), reg.join(d)).map_err(io)?
        }
    }
    let deps = source.deps(dir, kind, Some(&app))?;
    Ok((app, home, deps))
}

pub(super) fn workspace() -> Result<tempfile::TempDir, String> {
    let mut builder = tempfile::Builder::new();
    builder
        .prefix("oc-release-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    if cfg!(target_os = "macos") {
        builder.tempdir_in("/private/tmp")
    } else {
        builder.tempdir()
    }
    .map_err(|e| e.to_string())
}

fn cargo_test(cmd: &mut Command, selected: Option<&str>) {
    cmd.args(["test", "--workspace", "--frozen"]);
    match selected {
        Some(name) => cmd.args(["--test", name]),
        None => cmd.arg("--all-targets"),
    };
}

pub(super) fn review_rust(
    dir: &Path,
    source: &Source,
    selected: Option<&str>,
) -> Result<(String, Capture), String> {
    let cargo = program("cargo")?;
    let rustc = program("rustc")?;
    let identity = format!(
        "{}{}",
        digest(&fs::read(&cargo).map_err(|e| e.to_string())?),
        digest(&fs::read(rustc).map_err(|e| e.to_string())?),
    );
    let tmp = workspace()?;
    let root = tmp.path().canonicalize().map_err(|e| e.to_string())?;
    let (app, home, deps) = setup(&root, source, dir, Kind::Rust)?;
    let mut cmd = command(&cargo, &root, &app, &home)?;
    cargo_test(&mut cmd, selected);
    let result = capture(cmd, None, Duration::from_secs(360))?;
    let after = Source::read(&app, Kind::Rust)?;
    if after.hash != source.hash || after.deps(&app, Kind::Rust, None)? != deps {
        return Err("source or dependencies changed during test".into());
    }
    Ok((
        input_id(
            &source.hash,
            &deps,
            &digest(format!("{identity}:{selected:?}").as_bytes()),
        ),
        result,
    ))
}

/// Cargo resolves the actual workspace without exposing the caller's tree for writing.
pub(super) fn resolve(
    source: &Source,
    dir: &Path,
    before: &concierge_core::update::automatic::Versions,
    after: &concierge_core::update::automatic::Versions,
) -> Result<Option<Vec<u8>>, String> {
    let tool = program("cargo")?;
    let tmp = workspace()?;
    let root = tmp.path().canonicalize().map_err(|e| e.to_string())?;
    let (app, home, _) = setup(&root, source, dir, Kind::Rust)?;
    for (name, next) in after {
        let mut cmd = command(&tool, &root, &app, &home)?;
        cmd.args([
            "update",
            "--offline",
            "-p",
            &format!("{name}@{}", before[name]),
            "--precise",
            next,
        ]);
        let result = capture(cmd, None, Duration::from_secs(20))?;
        if result.failure.is_some() {
            return Err("offline Cargo resolver resource limit".into());
        }
        if result.code != Some(0) {
            return Ok(None);
        }
    }
    let out = Bundle::open(&app).map_err(|e| e.to_string())?;
    Ok(Some(out.read("Cargo.lock").map_err(|e| e.to_string())?))
}

fn output_dir(app: &Path, components: &[&str]) -> Result<Bundle, String> {
    let mut dir = Bundle::open(app).map_err(|e| e.to_string())?;
    for name in components {
        dir = Bundle(open_dir(&dir.0, name).map_err(|e| format!("invalid output directory: {e}"))?);
    }
    Ok(dir)
}

fn next(app: &Path) -> Result<Files, String> {
    let mut files = files::read_dir(
        output_dir(app, &[".next", "standalone"])?,
        Scope::Standalone,
    )?;
    for (path, dest) in [(".next/static", ".next/static"), ("public", "public")] {
        if path == "public" && !app.join(path).try_exists().map_err(|e| e.to_string())? {
            continue;
        }
        for (name, file) in files::read_dir(
            output_dir(app, &path.split('/').collect::<Vec<_>>())?,
            Scope::Assets,
        )? {
            let key = format!("{dest}/{name}");
            if let Some(old) = files.insert(key, file) {
                return Err(format!("duplicate Next.js asset ({})", digest(&old.bytes)));
            }
        }
    }
    if files
        .keys()
        .any(|n| n.ends_with(".node") || n.ends_with(".dylib"))
    {
        return Err("unsupported native Next.js runtime dependency".into());
    }
    Ok(files)
}

pub fn build(spec: &Release<'_>, source: &Source, arch: &str) -> Result<Output, String> {
    let (validation, artifact) = run(spec, source, arch, false)?;
    let (build, files) = artifact.ok_or("missing build output")?;
    Ok(Output {
        deps: validation.deps,
        validation: validation.log,
        tools: validation.tools,
        build,
        files,
    })
}
pub struct Validation {
    pub deps: String,
    pub tools: String,
    pub log: String,
}
pub fn validate(spec: &Release<'_>, source: &Source, arch: &str) -> Result<Validation, String> {
    Ok(run(spec, source, arch, true)?.0)
}
type Stages = (Validation, Option<(String, Files)>);
fn run(
    spec: &Release<'_>,
    source: &Source,
    arch: &str,
    validate_only: bool,
) -> Result<Stages, String> {
    let kind = spec.kind;
    let tool = program(if kind == Kind::Next { "node" } else { "cargo" })?;
    let mut identity = digest(&fs::read(&tool).map_err(|e| e.to_string())?);
    if kind == Kind::Rust {
        identity.push_str(&digest(
            &fs::read(program("rustc")?).map_err(|e| e.to_string())?,
        ))
    }
    if kind == Kind::Rust && !source.runtime_targets.is_empty() {
        identity.push_str(" instrument-coverage v1");
    }
    let target = match arch {
        "arm64" => "aarch64-unknown-linux-musl",
        "amd64" => "x86_64-unknown-linux-musl",
        _ => return Err("unsupported Linux target".into()),
    };
    let stage = |test: bool| -> Result<_, String> {
        // macOS sockaddr_un paths are short, including those made by nested tests.
        let tmp = workspace()?;
        let root = tmp.path().canonicalize().map_err(|e| e.to_string())?;
        let (app, home, deps) = setup(&root, source, spec.dir, kind)?;
        if !source.required_crates.is_empty() {
            let mut metadata = command(&tool, &root, &app, &home)?;
            metadata.args(["metadata", "--frozen", "--no-deps", "--format-version", "1"]);
            let result = capture(metadata, None, Duration::from_secs(60))?;
            if result.code != Some(0) || result.failure.is_some() {
                return Err("cannot identify binary owner".into());
            }
            let owner = binary_owner(&result.stdout, spec.binary)?;
            let mut tree = command(&tool, &root, &app, &home)?;
            tree.args(["tree", "-p", &owner]);
            tree.args([
                "--frozen", "--target", target, "--edges", "normal", "--prefix", "none",
                "--format", "{p}",
            ]);
            let result = capture(tree, None, Duration::from_secs(90))?;
            if result.code != Some(0)
                || result.failure.is_some()
                || !source.required_crates.iter().all(|required| {
                    String::from_utf8_lossy(&result.stdout)
                        .lines()
                        .any(|line| line == required)
                })
            {
                return Err("target crate absent from Linux dependency tree".into());
            }
        }
        let mut cmd = command(&tool, &root, &app, &home)?;
        let desc = match (kind, test) {
            (Kind::Next, true) => {
                cmd.args([
                    "node_modules/typescript/bin/tsc",
                    "--noEmit",
                    "--incremental",
                    "false",
                ]);
                "tsc --noEmit"
            }
            (Kind::Next, false) => {
                cmd.args(["node_modules/next/dist/bin/next", "build", "--webpack"]);
                "next build --webpack"
            }
            (Kind::Rust, true) => {
                cargo_test(&mut cmd, None);
                "cargo test --workspace --frozen --all-targets"
            }
            (Kind::Rust, false) => {
                cmd.args([
                    "build",
                    "--release",
                    "--frozen",
                    "--target",
                    target,
                    "--bin",
                    spec.binary,
                ]);
                let mut flags = String::from("-C linker=rust-lld -C target-feature=+crt-static");
                if !source.runtime_targets.is_empty() {
                    flags.push_str(&format!(" -C instrument-coverage --remap-path-prefix={}/cargo/registry/src/index.crates.io-1949cf8c6b5b557f=/concierge/registry",home.display()));
                }
                cmd.env("RUSTFLAGS", flags);
                "cargo build --release --frozen"
            }
        };
        let log = execute(cmd, desc)?;
        let after = Source::read(&app, kind)?;
        if after.hash != source.hash || after.deps(&app, kind, None)? != deps {
            return Err("source or dependencies changed during test or build".into());
        }
        let mut files = Files::new();
        if !test {
            if kind == Kind::Next {
                files = next(&app)?;
                for target in &source.overlays {
                    target.check_standalone(&files)?;
                }
            } else {
                let dir = output_dir(app.as_path(), &["target", target, "release"])?;
                let file = read_file(&dir.0, spec.binary, 128 * 1024 * 1024, "binary too large")
                    .map_err(|e| e.to_string())?;
                if !file.bytes.starts_with(b"\x7fELF") || file.mode != 0o755 {
                    return Err("expected an executable Linux ELF".into());
                }
                files.insert(spec.binary.to_string(), file);
            }
        }
        Ok((deps, log, files))
    };
    let (deps, validation, _) = stage(true)?;
    let check = Validation {
        deps: deps.clone(),
        tools: digest(identity.as_bytes()),
        log: validation,
    };
    if validate_only {
        return Ok((check, None));
    }
    let (built_deps, build, files) = stage(false)?;
    if deps != built_deps {
        return Err("dependencies changed between validation and build".into());
    }
    Ok((check, Some((build, files))))
}
