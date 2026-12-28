use super::*;
use std::{io::Write, process::Output};

pub(super) struct Process(pub Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Process {
    pub fn new(args: &[&str]) -> Self {
        Self(
            Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }
    pub fn signal(&self, signal: &str) {
        assert!(
            Command::new("kill")
                .args([signal, &self.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }
    pub fn result(&mut self) -> Output {
        use std::io::Read;
        let mut stdout = vec![];
        let mut stderr = vec![];
        self.0
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        self.0
            .stderr
            .take()
            .unwrap()
            .read_to_end(&mut stderr)
            .unwrap();
        Output {
            status: self.0.wait().unwrap(),
            stdout,
            stderr,
        }
    }
}
pub(super) fn in_copy(
    process: &mut Process,
    pending: &Path,
    generation: &Path,
    name: &str,
) -> PathBuf {
    let timeout = Instant::now() + Duration::from_secs(20);
    loop {
        assert!(Instant::now() < timeout, "no staged {name}");
        if let Some(file) = fs::read_dir(pending)
            .unwrap()
            .filter_map(Result::ok)
            .map(|d| d.path().join(name))
            .find(|file| file.is_file())
        {
            process.signal("-STOP");
            assert!(!generation.exists(), "generation already published");
            let pid = process.0.id().to_string();
            let output = Command::new("/usr/sbin/lsof")
                .args(["-a", "-p", &pid, "-F", "fn", s(&file)])
                .output()
                .unwrap();
            let raw = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success()
                    && raw.lines().any(|l| l.strip_prefix('n') == file.to_str()),
                "file must be open in copy process: {file:?}, {output:?}"
            );
            return file;
        }
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "copy finished without entering staging"
        );
        std::thread::yield_now();
    }
}
pub(super) fn fill(volume: &Path) -> (fs::File, u64) {
    // The anonymous file releases the reservation when its descriptor closes.
    // This volume was created by the test; no existing device is accepted.
    let mut held = tempfile::tempfile_in(volume).unwrap();
    let mut bytes = 0;
    for block in [65_536, 4096] {
        let chunk = vec![71; block];
        loop {
            assert!(bytes <= 32 * 1024 * 1024, "expected dedicated 32 MiB image");
            match held.write_all(&chunk) {
                Ok(()) => bytes += block as u64,
                Err(e) if e.kind() == std::io::ErrorKind::StorageFull => break,
                Err(e) => panic!("unexpected fill result: {e}"),
            }
        }
    }
    held.sync_all().unwrap();
    (held, bytes)
}
