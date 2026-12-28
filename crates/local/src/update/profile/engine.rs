//! Resolve a local Docker endpoint only when a review needs an isolated test.
mod image;
mod start;
use super::{
    super::runner::{Docker, capture},
    absolute,
};
use concierge_core::digest::valid_digest;
use std::{
    env, fs,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::PathBuf,
    time::Duration,
};

const MISSING: &str = "隔離テストには Docker CLI が必要です。Docker Desktop または Docker Engine と CLI を導入してください。";
const STOPPED: &str = "隔離テスト用のローカル Docker に接続できません。Docker を起動するか、--start desktop または --start colima:NAME を追加してください。接続先の指定は --socket を使います。";
const MULTIPLE: &str = "複数の Docker が見つかりました。利用するものを --socket で指定してください。例  --socket /var/run/docker.sock";
const LOCAL_ONLY: &str =
    "ローカルの Docker Unix ソケットだけを利用できます。--socket で絶対パスを指定してください。";

#[derive(Clone, Copy)]
pub(in crate::update) enum Engine<'a> {
    Discover,
    Socket(&'a str),
    Start(&'a str),
}

impl<'a> Engine<'a> {
    // Parse without reading any user settings, checking the CLI, or starting a process.
    pub(in crate::update) fn parse(
        socket: Option<&'a str>,
        start: Option<&'a str>,
    ) -> Result<Self, String> {
        match (socket, start) {
            (None, None) => Ok(Self::Discover),
            (Some(path), None) if absolute(path) => Ok(Self::Socket(path)),
            (Some(_), None) => Err(LOCAL_ONLY.into()),
            (None, Some(target)) => {
                start::validate(target)?;
                Ok(Self::Start(target))
            }
            (Some(_), Some(_)) => Err("--socket と --start は同時に指定できません。".into()),
        }
    }

    pub(in crate::update) fn resolve(self, image: &str) -> Result<String, String> {
        if !valid_digest(image) {
            return Err(
                "--test-image に sha256: から始まる完全なローカルイメージ ID を指定してください。"
                    .into(),
            );
        }
        match self {
            Self::Discover => select(None, |path| server(image, path)),
            Self::Socket(path) => select(Some(path), |path| server(image, path)),
            Self::Start(target) => start::start(target, image),
        }
    }
}

fn variable(name: &str) -> Result<Option<String>, String> {
    match env::var(name) {
        Ok(s) if !s.is_empty() => Ok(Some(s)),
        Ok(_) | Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(LOCAL_ONLY.into()),
    }
}

fn endpoint<'a>(host: Option<&'a str>, context: Option<&str>) -> Result<Option<&'a str>, String> {
    if context.is_some_and(|c| c != "default") {
        // A named context can redirect the CLI to SSH/TCP. Never load its credentials.
        return Err(LOCAL_ONLY.into());
    }
    host.map(|h| {
        h.strip_prefix("unix://")
            .filter(|p| absolute(p))
            .ok_or_else(|| LOCAL_ONLY.into())
    })
    .transpose()
}

fn require_cli() -> Result<(), String> {
    if !env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|dir| {
        dir.is_absolute()
            && fs::metadata(dir.join("docker"))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }) {
        return Err(MISSING.into());
    }
    Ok(())
}

fn select(fixed: Option<&str>, probe: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let pinned = match fixed {
        Some(path) if absolute(path) => Some(path.to_owned()),
        Some(_) => return Err(LOCAL_ONLY.into()),
        None => endpoint(
            variable("DOCKER_HOST")?.as_deref(),
            variable("DOCKER_CONTEXT")?.as_deref(),
        )?
        .map(str::to_owned),
    };
    require_cli()?;
    if let Some(path) = pinned {
        return probe(&path).map(|_| path).ok_or_else(|| STOPPED.into());
    }
    let mut paths = vec![
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from(format!(
            "/run/user/{}/docker.sock",
            rustix::process::geteuid().as_raw()
        )),
    ];
    if let Some(runtime) = env::var_os("XDG_RUNTIME_DIR") {
        paths.push(PathBuf::from(runtime).join("docker.sock"));
    }
    if let Some(home) = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        paths.push(home.join(".docker/run/docker.sock"));
        paths.push(home.join(".docker/desktop/docker.sock"));
        if let Ok(profiles) = fs::read_dir(home.join(".colima")) {
            for profile in profiles.flatten() {
                if profile.file_type().is_ok_and(|t| t.is_dir()) {
                    paths.push(profile.path().join("docker.sock"));
                }
                if paths.len() > 64 {
                    return Err(MULTIPLE.into());
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    unique(
        paths
            .iter()
            .filter_map(|p| p.to_str())
            .filter(|p| absolute(p) && is_socket(p)),
        probe,
    )
}

fn is_socket(path: &str) -> bool {
    fs::metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

// The same daemon may be exposed at a Docker Desktop path and /var/run/docker.sock.
fn unique<'a>(
    paths: impl Iterator<Item = &'a str>,
    probe: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let mut first = None;
    for (i, path) in paths.enumerate() {
        if i >= 8 {
            return Err(MULTIPLE.into());
        }
        if let Some(id) = probe(path) {
            let (selected, other) = first.get_or_insert((id.clone(), path));
            if *selected != id {
                // Only offer copyable commands for paths without shell metacharacters.
                if [*other, path].iter().all(|p| {
                    p.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c))
                }) {
                    return Err(format!(
                        "複数の Docker が稼働しています。使う接続先を --socket で指定してください。候補例\n  --socket {other}\n  --socket {path}"
                    ));
                }
                return Err(MULTIPLE.into());
            }
        }
    }
    first
        .map(|(_, path)| path.to_owned())
        .ok_or_else(|| STOPPED.into())
}

fn server(image: &str, socket: &str) -> Option<String> {
    let docker = Docker::local(image, socket).ok()?;
    let mut command = docker.command();
    command
        .current_dir("/")
        .args(["info", "--format", "{{.ID}}"]);
    let result = capture(command, None, Duration::from_secs(4)).ok()?;
    if result.code != Some(0) || result.failure.is_some() {
        return None;
    }
    let id = std::str::from_utf8(&result.stdout).ok()?.trim();
    (!id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b":-_".contains(&c)))
    .then(|| id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuse_context_redirects_and_relative_or_remote_hosts() {
        assert_eq!(
            endpoint(Some("unix:///run/docker.sock"), None).unwrap(),
            Some("/run/docker.sock")
        );
        assert!(endpoint(None, Some("remote")).is_err());
        for host in [
            "tcp://example.invalid:1234",
            "ssh://example.invalid",
            "unix://local",
            "unix:///tmp/../socket",
        ] {
            assert!(endpoint(Some(host), None).is_err());
        }
    }

    #[test]
    fn distinguish_socket_aliases_from_independent_daemons() {
        let paths = ["/first.sock", "/second.sock"];
        assert_eq!(
            unique(paths.into_iter(), |_| Some("same".into())).unwrap(),
            paths[0]
        );
        let message = unique(paths.into_iter(), |p| Some(p.into())).unwrap_err();
        assert!(
            message.contains("--socket /first.sock") && message.contains("--socket /second.sock")
        );
        assert_eq!(
            unique(["/first.sock", "/$unsafe"].into_iter(), |p| Some(p.into())).unwrap_err(),
            MULTIPLE
        );
        assert_eq!(unique(paths.into_iter(), |_| None).unwrap_err(), STOPPED);
    }

    #[test]
    fn parse_does_not_start_or_probe_and_rejects_ambiguous_targets() {
        assert!(matches!(Engine::parse(None, None), Ok(Engine::Discover)));
        assert!(matches!(
            Engine::parse(Some("/test.sock"), None),
            Ok(Engine::Socket("/test.sock"))
        ));
        for target in ["desktop", "colima:default", "colima:dev-1"] {
            assert!(matches!(
                Engine::parse(None, Some(target)),
                Ok(Engine::Start(_))
            ));
            assert!(Engine::parse(Some("/test.sock"), Some(target)).is_err());
        }
        for target in ["colima", "colima:", "colima:../other", "remote"] {
            assert!(Engine::parse(None, Some(target)).is_err());
        }
        assert!(Engine::parse(Some("test.sock"), None).is_err());
        assert!(Engine::Discover.resolve("tag:latest").is_err());
        assert!(Engine::Start("desktop").resolve("tag:latest").is_err());
    }
}
