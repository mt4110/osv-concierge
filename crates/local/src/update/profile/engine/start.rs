//! Explicit opt-in only. Never create a Colima VM or change the active context.
use super::{super::super::runner::supervise, STOPPED, absolute, require_cli, server};
use std::{
    env, fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const INVALID: &str = "--start は desktop または colima:NAME を指定してください。";
const BAD_PATH: &str =
    "起動先のパス・権限を確認してください。リンクされた設定やソケットは自動起動に利用できません。";
const NO_VM: &str = "既存の Colima 環境を確認できません。colima list で作成済みのプロファイル名を確認してください。";
const PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

pub(super) fn validate(target: &str) -> Result<(), String> {
    if target == "desktop" {
        return Ok(());
    }
    let name = target.strip_prefix("colima:").ok_or(INVALID)?;
    if name.len() > 63
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
    {
        return Err(INVALID.into());
    }
    Ok(())
}

pub(super) fn start(target: &str, image: &str) -> Result<String, String> {
    let home = env::var("HOME").map_err(|_| BAD_PATH)?;
    let (socket, mut command) = plan(target, &home)?;
    require_cli()?;
    if server(image, &socket).is_some() {
        return Ok(socket);
    }
    command
        .current_dir("/")
        .env_clear()
        .env("HOME", &home)
        .env("PATH", PATH);
    #[cfg(target_os = "linux")]
    command.env(
        "XDG_RUNTIME_DIR",
        format!("/run/user/{}", rustix::process::geteuid().as_raw()),
    );
    let result = supervise(command, Duration::from_secs(120)).map_err(
        |_| "起動コマンドが使えません。Docker Desktop または Colima の導入先を確認してください。",
    )?;
    if result.code != Some(0) || result.failure.is_some() {
        return Err(
            "Docker の起動に失敗したか、時間切れになりました。手動で起動状態を確認してください。"
                .into(),
        );
    }
    let until = Instant::now() + Duration::from_secs(60);
    while Instant::now() < until {
        if server(image, &socket).is_some() {
            return Ok(socket);
        }
        thread::sleep(Duration::from_secs(1));
    }
    Err(STOPPED.into())
}

fn plan(target: &str, home: &str) -> Result<(String, Command), String> {
    validate(target)?;
    if !absolute(home) {
        return Err(BAD_PATH.into());
    }
    let home = Path::new(home);
    check(home, true, true)?;
    let (dir, command) = if target == "desktop" {
        let root = home.join(".docker");
        let dir = root.join(if cfg!(target_os = "macos") {
            "run"
        } else {
            "desktop"
        });
        check(&root, true, false)?;
        check(&dir, true, false)?;
        let command = if cfg!(target_os = "macos") {
            let mut open = Command::new("/usr/bin/open");
            open.args(["-g", "/Applications/Docker.app"]);
            open
        } else if cfg!(target_os = "linux") {
            let mut service = Command::new("/usr/bin/systemctl");
            service.args(["--user", "start", "docker-desktop"]);
            service
        } else {
            return Err("Docker Desktop の起動は macOS と Linux で利用できます。".into());
        };
        (dir, command)
    } else {
        let name = target.strip_prefix("colima:").ok_or(INVALID)?;
        let root = home.join(".colima");
        let dir = root.join(name);
        let lima = root.join("_lima");
        let vm = lima.join(if name == "default" {
            "colima".into()
        } else {
            format!("colima-{name}")
        });
        for path in [&root, &dir, &lima, &vm] {
            check(path, true, true)?;
        }
        check(&dir.join("colima.yaml"), false, true)?;
        check(&vm.join("lima.yaml"), false, true)?;
        let mut command = Command::new("colima");
        command.args(["start", "--profile", name, "--activate=false"]);
        (dir, command)
    };
    let path = dir.join("docker.sock");
    let socket = path.to_str().ok_or(BAD_PATH)?;
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_socket() => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(BAD_PATH.into()),
    }
    Ok((socket.into(), command))
}

fn check(path: &Path, dir: bool, required: bool) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(m)
            if m.uid() == rustix::process::geteuid().as_raw()
                && m.mode() & 0o022 == 0
                && if dir {
                    m.is_dir()
                } else {
                    m.is_file() && m.nlink() == 1 && m.len() != 0
                } =>
        {
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if required {
                Err(NO_VM.into())
            } else {
                Ok(())
            }
        }
        _ => Err(BAD_PATH.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_unknown_targets_and_uncreated_colima() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_str().unwrap();
        for name in [
            "remote",
            "colima:",
            "colima:--help",
            "colima:../x",
            "colima:x/y",
            "colima:x\ny",
        ] {
            assert_eq!(plan(name, home).unwrap_err(), INVALID);
        }
        assert_eq!(plan("colima:default", home).unwrap_err(), NO_VM);
        assert_eq!(plan("desktop", "../relative").unwrap_err(), BAD_PATH);
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn desktop_is_local_and_cannot_replace_a_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_str().unwrap();
        let (socket, command) = plan("desktop", home).unwrap();
        assert!(Path::new(&socket).starts_with(tmp.path().join(".docker")));
        assert!(Path::new(command.get_program()).is_absolute());
        fs::create_dir_all(Path::new(&socket).parent().unwrap()).unwrap();
        fs::write(&socket, "not a socket").unwrap();
        assert_eq!(plan("desktop", home).unwrap_err(), BAD_PATH);
    }

    #[test]
    fn checks_both_local_profiles_and_rejects_redirection_before_launch() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_str().unwrap();
        for (target, name, vm) in [
            ("colima:default", "default", "colima"),
            ("colima:dev-1", "dev-1", "colima-dev-1"),
        ] {
            let dir = tmp.path().join(".colima").join(name);
            let lima = tmp.path().join(".colima/_lima").join(vm);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("colima.yaml"), "runtime: docker").unwrap();
            assert!(plan(target, home).is_err());
            fs::create_dir_all(&lima).unwrap();
            fs::write(lima.join("lima.yaml"), "vmType: vz").unwrap();
            let (socket, command) = plan(target, home).unwrap();
            assert_eq!(Path::new(&socket), dir.join("docker.sock"));
            assert_eq!(
                command.get_args().collect::<Vec<_>>(),
                ["start", "--profile", name, "--activate=false"]
            );
            symlink("other.sock", dir.join("docker.sock")).unwrap();
            assert_eq!(plan(target, home).unwrap_err(), BAD_PATH);
        }
    }

    #[test]
    #[ignore = "explicitly starts the existing CONCIERGE_TEST_START local environment"]
    fn start_selected_local_engine() {
        let target = env::var("CONCIERGE_TEST_START").unwrap();
        let image = env::var("CONCIERGE_TEST_IMAGE").unwrap();
        let socket = super::super::Engine::parse(None, Some(&target))
            .unwrap()
            .resolve(&image)
            .unwrap();
        assert!(server(&image, &socket).is_some());
    }
}
