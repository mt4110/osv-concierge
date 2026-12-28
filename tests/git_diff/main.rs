//! Disposable Git repositories shared by staged inspection and hook contracts.
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

#[cfg(unix)]
mod pre_commit;
mod staged;

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        let repo = Self::temp_dir();
        repo.git(["init", "-q", "-b", "main"]);
        repo
    }

    fn temp_dir() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("concierge-git-{}-{id}", std::process::id()));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
    }

    fn isolated(&self, mut command: Command) -> Command {
        command
            .current_dir(&self.0)
            .env_remove("GIT_DIR")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.0.join("no-global-config"));
        command
    }

    fn git(&self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Output {
        let out = self.git_command().args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        out
    }

    fn git_command(&self) -> Command {
        let mut command = self.isolated(Command::new("git"));
        command.args([
            "-c",
            "user.name=Concierge Tests",
            "-c",
            "user.email=concierge@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ]);
        command
    }

    fn write(&self, name: impl AsRef<Path>, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn lock(&self, name: impl AsRef<Path>, packages: Value) {
        self.write(
            name,
            serde_json::to_vec_pretty(&json!({
                "name": "fixture",
                "lockfileVersion": 3,
                "packages": packages
            }))
            .unwrap(),
        );
    }

    fn command(&self, dir: &str) -> Command {
        let mut command = self.isolated(Command::new(env!("CARGO_BIN_EXE_osv-concierge")));
        command.args(["git-diff", dir]);
        command
    }

    fn inspect(&self) -> Value {
        json_output(self.command(".").output().unwrap())
    }

    fn rejected(&self, message: &str) {
        let out = self.command(".").output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(message), "{stderr}");
        assert!(!stderr.contains("token-not-for-output"), "{stderr}");
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn json_output(out: Output) -> Value {
    assert!(out.status.success(), "{out:?}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("token-not-for-output"),
        "output contained raw lockfile data"
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
