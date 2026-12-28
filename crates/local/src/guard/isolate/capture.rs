//! Bounded, concurrent pipe capture and process-group cleanup.
use super::Failure;
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    process::{Pid, Signal, WaitId, WaitIdOptions as Wait, kill_process_group, waitid},
};
use std::{
    io::{self, Read},
    os::{fd::AsFd, unix::process::CommandExt},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const STDOUT_LIMIT: usize = 8 * 1024 * 1024;
const STDERR_LIMIT: usize = 1024 * 1024;
const MAX_RSS_KIB: u64 = 1024 * 1024;

impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        Self::Error
    }
}

pub(super) fn capture(mut command: Command, timeout: Duration) -> Result<Output, Failure> {
    let deadline = Instant::now() + timeout;
    let mut child = command
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = Pid::from_child(&child);
    let result = collect(&mut child, pid, deadline);
    // WNOWAIT reserves the leader's pid until after group shutdown, including
    // on normal exit. This covers the watchdog and any lingering pipe holders.
    let stopped = kill_process_group(pid, Signal::KILL);
    if stopped.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let (stdout, stderr) = result?;
    if status.code().is_none() || stopped.is_err_and(|e| e != rustix::io::Errno::SRCH) {
        return Err(Failure::Error);
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn collect(child: &mut Child, pid: Pid, deadline: Instant) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let mut stdout = Pipe::new(child.stdout.take().ok_or(Failure::Error)?, STDOUT_LIMIT)?;
    let mut stderr = Pipe::new(child.stderr.take().ok_or(Failure::Error)?, STDERR_LIMIT)?;
    let mut sample = Instant::now() + Duration::from_millis(100);
    while Instant::now() < deadline {
        let progress = stdout.read()? | stderr.read()?;
        if exited(pid)? {
            if stdout.eof && stderr.eof {
                return Ok((stdout.bytes, stderr.bytes));
            }
        } else if Instant::now() >= sample {
            if !within_memory_limit(pid, deadline)? && !exited(pid)? {
                return Err(Failure::Error);
            }
            sample = Instant::now() + Duration::from_millis(100);
        }
        if !progress {
            thread::sleep(Duration::from_millis(3));
        }
    }
    Err(Failure::Error)
}

pub(super) fn exited(pid: Pid) -> Result<bool, Failure> {
    waitid(WaitId::Pid(pid), Wait::NOHANG | Wait::NOWAIT | Wait::EXITED)
        .map(|status| status.is_some())
        .map_err(|_| Failure::Error)
}

// Sampling is separate from RLIMIT_AS. Gitleaks reserves a 4 GiB
// virtual Wasm arena. The supervised bwrap child consumes much less RSS.
#[cfg(target_os = "linux")]
fn within_memory_limit(pid: Pid, _: Instant) -> Result<bool, Failure> {
    let mut remaining = MAX_RSS_KIB;
    let mut queue = vec![pid.as_raw_pid() as u32];
    for _ in 0..8 {
        let Some(id) = queue.pop() else {
            return Ok(true);
        };
        let read = |path: String| match std::fs::read_to_string(path) {
            Ok(s) => Ok(s),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(_) => Err(Failure::Error),
        };
        let status = read(format!("/proc/{id}/status"))?;
        if let Some(row) = status.lines().find_map(|l| l.strip_prefix("VmRSS:")) {
            let rss = row
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or(Failure::Error)?;
            let Some(left) = remaining.checked_sub(rss) else {
                return Ok(false);
            };
            remaining = left;
        }
        let children = read(format!("/proc/{id}/task/{id}/children"))?;
        for child in children.split_whitespace() {
            queue.push(child.parse().map_err(|_| Failure::Error)?);
        }
    }
    Ok(queue.is_empty())
}

// Darwin does not enforce an address-space ulimit. In addition to the Go
// runtime budget, sample the only allowed scanner process, with a bounded wait.
#[cfg(target_os = "macos")]
fn within_memory_limit(pid: Pid, deadline: Instant) -> Result<bool, Failure> {
    let mut ps = Command::new("/bin/ps")
        .env_clear()
        .args(["-o", "rss=", "-p", &pid.as_raw_pid().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let end = deadline.min(Instant::now() + Duration::from_millis(250));
    while Instant::now() < end {
        match ps.try_wait() {
            Ok(Some(status)) => {
                let mut value = String::new();
                ps.stdout
                    .take()
                    .ok_or(Failure::Error)?
                    .take(64)
                    .read_to_string(&mut value)?;
                return Ok(status.success()
                    && value
                        .trim()
                        .parse::<u64>()
                        .is_ok_and(|rss| rss <= MAX_RSS_KIB));
            }
            Ok(None) => thread::sleep(Duration::from_millis(2)),
            Err(_) => break,
        }
    }
    let _ = ps.kill();
    let _ = ps.wait();
    Err(Failure::Error)
}

pub(super) struct Pipe<R> {
    reader: R,
    limit: usize,
    bytes: Vec<u8>,
    eof: bool,
}

impl<R: Read + AsFd> Pipe<R> {
    pub(super) fn new(reader: R, limit: usize) -> Result<Self, Failure> {
        fcntl_getfl(&reader)
            .and_then(|flags| fcntl_setfl(&reader, flags | OFlags::NONBLOCK))
            .map_err(|_| Failure::Error)?;
        Ok(Self {
            reader,
            limit,
            bytes: Vec::new(),
            eof: false,
        })
    }

    pub(super) fn read(&mut self) -> Result<bool, Failure> {
        let mut buf = [0; 16 * 1024];
        match self.reader.read(&mut buf) {
            Ok(0) => self.eof = true,
            Ok(n) if n <= self.limit - self.bytes.len() => {
                self.bytes.extend_from_slice(&buf[..n]);
                return Ok(true);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            _ => return Err(Failure::Error),
        }
        Ok(false)
    }
}
