//! Fixed Git plumbing, isolated from the caller's global config, tracing,
//! pager and aliases. Keep Git's repository and index selection in hooks.
use super::Result;
use rustix::process::{Pid, Signal, kill_process_group};
use std::{
    env,
    ffi::OsString,
    io::{BufReader, Read},
    os::unix::process::CommandExt,
    path::Path,
    process::{ChildStdin, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) struct Git<'a> {
    dir: &'a Path,
    pub(super) index: Option<OsString>,
    deadline: Instant,
}

impl<'a> Git<'a> {
    pub(super) fn new(dir: &'a Path) -> Self {
        Self {
            dir,
            index: env::var_os("GIT_INDEX_FILE"),
            deadline: Instant::now() + Duration::from_secs(15),
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new("/usr/bin/git");
        command
            .current_dir(self.dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "--no-pager",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.attributesFile=/dev/null",
                "-c",
                "protocol.allow=never",
            ]);
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        ] {
            if let Some(value) = env::var_os(key) {
                command.env(key, value);
            }
        }
        if let Some(index) = &self.index {
            command.env("GIT_INDEX_FILE", index);
        }
        command
    }

    pub(super) fn output(&self, args: &[&str], limit: u64) -> Result<Vec<u8>> {
        self.exchange(args, |input, output| {
            drop(input);
            let mut bytes = Vec::new();
            output
                .take(limit + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "git_read")?;
            if bytes.len() as u64 > limit {
                return Err("git_metadata_limit");
            }
            Ok(bytes)
        })
    }

    pub(super) fn exchange<T: Send>(
        &self,
        args: &[&str],
        exchange: impl FnOnce(ChildStdin, BufReader<ChildStdout>) -> Result<T> + Send,
    ) -> Result<T> {
        if Instant::now() >= self.deadline {
            return Err("git_timeout");
        }
        let mut child = self
            .command()
            .args(args)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "git_unavailable")?;
        let input = child.stdin.take().expect("piped stdin");
        let output = BufReader::new(child.stdout.take().expect("piped stdout"));
        thread::scope(|scope| {
            let worker =
                thread::Builder::new().spawn_scoped(scope, move || exchange(input, output));
            loop {
                // Keep the PID reserved until the pipes are closed. A wedged
                // process cannot leave the reader waiting without a deadline.
                if worker.as_ref().is_ok_and(|worker| worker.is_finished()) {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            let value = worker
                                .map_err(|_| "git_unavailable")?
                                .join()
                                .map_err(|_| "git_read")??;
                            return if status.success() {
                                Ok(value)
                            } else {
                                Err("git_command")
                            };
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                }
                if worker.is_err() || Instant::now() >= self.deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            let _ = kill_process_group(Pid::from_child(&child), Signal::KILL);
            let _ = child.kill();
            let _ = child.wait();
            Err(if worker.is_err() {
                "git_unavailable"
            } else {
                "git_timeout"
            })
        })
    }
}
