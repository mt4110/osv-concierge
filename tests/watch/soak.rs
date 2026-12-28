//! Wall-clock acceptance test. Run against disposable media and local fixtures.
#[path = "soak/fault.rs"]
mod fault;
use super::*;
use fault::Process;
use std::{
    io::Write,
    process::{Child, Output, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn parsed(out: Output, args: &[&str]) -> Value {
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}
fn retry(args: &[&str]) -> Value {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .args(args)
            .output()
            .unwrap();
        if out.status.success() {
            return parsed(out, args);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("locked or locking unavailable")
                || stderr.contains("interrupted watch operation"),
            "{args:?}: {stderr}"
        );
        assert!(
            Instant::now() < end,
            "persistent lock / pending: {args:?}: {stderr}"
        );
        std::thread::sleep(Duration::from_millis(120));
    }
}
struct Watcher(Child);
impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Watcher {
    fn start(d: &Demo, dir: &Path) -> Self {
        let log = |name| {
            fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(dir.join(name))
                .unwrap()
        };
        Self(
            Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
                .args(["watch", s(&d.config), s(&d.anchor)])
                .stdout(log("watch.jsonl"))
                .stderr(log("watch-errors.txt"))
                .spawn()
                .unwrap(),
        )
    }
    fn interrupt(&mut self) {
        assert!(self.0.try_wait().unwrap().is_none());
        self.0.kill().unwrap();
        assert!(self.0.wait().unwrap().code().is_none());
    }
}
struct Run {
    d: Demo,
    policy: PathBuf,
    evidence: PathBuf,
    log: fs::File,
    start: Instant,
    local: String,
    remote: String,
    source: String,
    wanted: Vec<String>,
    sealed: u64,
    mirrored: u64,
    reclaimed: u64,
    last_capture_at: u64,
    recoveries: Vec<Value>,
}
impl Run {
    fn event(&mut self, event: &str, data: Value) {
        writeln!(self.log,"{}",json!({"wall":clock(),"elapsed_ms":self.start.elapsed().as_millis(),"event":event,"data":data})).unwrap();
        self.log.flush().unwrap();
    }
    fn args(&self) -> [&str; 7] {
        [
            "archive-maintain",
            s(&self.d.config),
            s(&self.d.anchor),
            s(&self.policy),
            &self.local,
            &self.remote,
            "--compact",
        ]
    }
    fn accept(&mut self, v: Value) -> Value {
        self.local = v["archive_head"].as_str().unwrap().to_owned();
        self.remote = v["media_head"].as_str().unwrap().to_owned();
        if v["local"]["state"] == "sealed" {
            self.sealed += 1;
        }
        self.mirrored += v["backup"]["generations_added"].as_u64().unwrap_or(0);
        self.reclaimed += v["compaction"]["reclaimed_files"].as_u64().unwrap_or(0);
        self.event("maintenance", v.clone());
        v
    }
    fn maintain(&mut self, state: &str) -> Value {
        let result = retry(&self.args());
        assert_eq!(result["backup"]["state"], state, "{result}");
        self.accept(result)
    }
    fn status(&self) -> Value {
        retry(&["watch-status", s(&self.d.config), s(&self.d.anchor)])
    }
    fn wait_confirmed(&mut self) {
        let limit = Instant::now() + Duration::from_secs(90);
        let n = self.wanted.len() as u64;
        loop {
            let status = self.status();
            if status["queue"]["through"].as_u64().unwrap() >= n {
                return;
            }
            if Instant::now() >= limit {
                self.event(
                    "confirmation_timeout",
                    json!({"sequence":n,"status":status}),
                );
                panic!("watch failed to confirm observation {n}");
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    fn collect(&mut self, heavy: bool) {
        let n = self.wanted.len() + 1;
        let mut cap = read(self.d.base.join("input/ecs-1.json"));
        let mut at = clock();
        while at == self.last_capture_at {
            std::thread::sleep(Duration::from_millis(75));
            at = clock();
        }
        assert!(
            at > self.last_capture_at,
            "collector wall clock moved backwards"
        );
        self.last_capture_at = at;
        cap["snapshots"][0]["at"] = json!(at);
        let mut data = serde_json::to_vec(&cap).unwrap();
        if heavy {
            let mut bits = 0x12345678u32;
            data.extend((0..2 * 1024 * 1024).map(|_| {
                bits ^= bits << 13;
                bits ^= bits >> 17;
                bits ^= bits << 5;
                b" \t\r\n"[(bits & 3) as usize]
            }));
        }
        let file = self.d.base.join("input/current.json");
        fs::write(&file, &data).unwrap();
        let args = ["collector-put", s(&self.d.config), &n.to_string(), s(&file)];
        let v = retry(&args);
        assert_eq!(v["stored"], n);
        self.source = v["source_head"].as_str().unwrap().into();
        assert_eq!(retry(&args)["action"], "duplicate");
        let args = ["collector-send", s(&self.d.config), s(&self.d.anchor)];
        assert_eq!(retry(&args)["sent"], 1);
        assert_eq!(retry(&args)["sent"], 0);
        self.wanted.push(digest(&data));
        self.event(
            "observation",
            json!({"sequence":n,"capture_sha256":self.wanted.last()}),
        );
    }
    fn verify(&mut self, mirror: &Path, min_count: usize, active_ms: u128) {
        self.wait_confirmed();
        let final_state = self.maintain("synced");
        assert_eq!(self.local, self.remote);
        let v = retry(&[
            "verify-delivery",
            s(&self.d.config),
            s(&self.d.anchor),
            self.d.guard(clock() - self.d.start)["guard_head"]
                .as_str()
                .unwrap(),
        ]);
        let n = self.wanted.len();
        assert!(n >= min_count, "too few observations: {n}");
        for cursor in ["planned", "stored", "received", "confirmed"] {
            assert_eq!(v["delivery"][cursor], n, "{v}");
        }
        let collector = retry(&[
            "collector-check",
            s(&self.d.config),
            "init",
            &self.source,
            "--full",
        ]);
        assert_eq!(collector["pulses"], n + 1);
        let status = retry(&[
            "history-check",
            s(&self.d.config),
            s(&self.d.anchor),
            &self.local,
            "--full",
        ]);
        assert_eq!(status["rounds"], n);
        let restored = self.d.base.join("mirror-restore");
        let v = retry(&[
            "archive-restore",
            s(&self.d.config),
            s(mirror),
            &self.remote,
            s(&restored),
        ]);
        assert_eq!(v["rounds"], n);
        let mut checks = vec![];
        for dir in sorted(&restored.join("journal")) {
            for check in read(dir.join("report.json"))["checks"].as_array().unwrap() {
                checks.push((
                    check["sequence"].as_u64().unwrap(),
                    check["capture_sha256"].as_str().unwrap().to_owned(),
                ));
            }
        }
        assert_eq!(checks.len(), n);
        let mut captures = sorted(&restored.join("anchor/inbox")).into_iter();
        let mut originals = sorted(&restored.join("outbox/records")).into_iter();
        originals.next().unwrap(); // initial heartbeat
        for (i, (checked, expected)) in checks.iter().zip(&self.wanted).enumerate() {
            let seq = (i + 1) as u64;
            assert_eq!(checked, &(seq, expected.clone()));
            for path in [captures.next().unwrap(), originals.next().unwrap()] {
                assert_eq!(
                    &digest(&fs::read(path.join("capture.json")).unwrap()),
                    expected
                );
            }
        }
        assert!(captures.next().is_none() && originals.next().is_none());
        let receipts = sorted(&restored.join("anchor/records"));
        let mut ticks = vec![];
        for dir in receipts {
            let tick = read(dir.join("receipt.json"))["last_tick"]
                .as_u64()
                .unwrap();
            if tick > 0 && ticks.last().is_none_or(|v| *v != tick) {
                ticks.push(tick);
            }
        }
        assert!(ticks.len() > 10);
        let gap = ticks.windows(2).map(|w| w[1] - w[0]).max().unwrap();
        let monitor_errors = fs::read_to_string(self.evidence.join("watch-errors.txt")).unwrap();
        for line in monitor_errors.lines() {
            assert!(
                line == "watch paused: watch anchor locked or locking unavailable",
                "unexpected continuous watcher failure: {line}"
            );
        }
        let max_recovery = |metric: &str| {
            self.recoveries
                .iter()
                .filter_map(|v| v[metric].as_u64())
                .max()
                .unwrap()
        };
        let summary = json!({"active_runtime_ms":active_ms,"max_mirror_recovery_ms":max_recovery("mirror_ms_after_release"),"max_monitor_recovery_ms":max_recovery("monitor_ms_after_release"),"observations":n,"watch_ticks":ticks.len(),"max_tick_gap_seconds":gap,
            "generations":v["generations"],"retention":final_state["retention"],"locally_sealed":self.sealed,
            "new_mirror_generations":self.mirrored,"reclaimed_files":self.reclaimed,
            "archive_verified":status["archive_head"],"watch_lock_notices":monitor_errors.lines().count(),"capture_and_sequence_mismatches":0,"recoveries":self.recoveries});
        assert!(self.reclaimed > 0, "never reclaimed an expired payload");
        self.event("verified", summary.clone());
        fs::write(
            self.evidence.join("summary.json"),
            serde_json::to_vec_pretty(&summary).unwrap(),
        )
        .unwrap();
        eprintln!("{}: {summary}", self.evidence.display());
    }
}
fn sorted(dir: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    entries
}
fn mounted_project(mount: &Path) -> PathBuf {
    sorted(mount)
        .into_iter()
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("osv-concierge-")
        })
        .unwrap()
}
fn exercise(kind: &str, evidence: PathBuf, duration: Duration, cancel: &AtomicBool) {
    fs::create_dir(&evidence).unwrap();
    let long = duration.as_secs() == 86400;
    let interval = if long { 15 } else { 2 };
    let d = Demo::window_at_interval(
        kind,
        true,
        true,
        &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
        true,
        (duration.as_secs() + 7200, None, interval),
    );
    retry(&["collector-init", s(&d.config), s(&d.anchor)]);
    let mut media = media::Media::new();
    media.attach("primary");
    let mount = media.mountpoint();
    let p = mounted_project_after_enrollment(&d, &mount);
    let policy = d.base.join("wall-policy.json");
    fs::write(&policy, serde_json::to_vec(&p.1).unwrap()).unwrap();
    let mirror = p.0.join("generations");
    let pending = p.0.join("pending");
    let mut watcher = Watcher::start(&d, &evidence);
    let log = fs::File::create(evidence.join("events.jsonl")).unwrap();
    let mut r = Run {
        d,
        policy,
        evidence,
        log,
        start: Instant::now(),
        local: "init".into(),
        remote: "init".into(),
        source: String::new(),
        wanted: vec![],
        sealed: 0,
        mirrored: 0,
        reclaimed: 0,
        last_capture_at: 0,
        recoveries: vec![],
    };
    r.event(
        "start",
        json!({"kind":kind,"duration_seconds":duration.as_secs()}),
    );
    let wall_start = clock();
    let mut cadence = Instant::now();
    let period = Duration::from_secs(if long {
        300
    } else if duration.as_secs() > 300 {
        16
    } else {
        7
    });
    let schedule = schedule(duration);
    let mut faults = 0;
    while r.start.elapsed() < duration || faults < schedule.len() {
        assert!(!cancel.load(Ordering::Relaxed), "paired project failed");
        let elapsed = r.start.elapsed();
        let due = schedule.get(faults).copied().unwrap_or(Duration::MAX);
        if elapsed >= due {
            let phase = faults % 3;
            r.collect(phase == 0);
            r.wait_confirmed();
            let next_mirror = mirror.join(format!("{:012}", sorted(&mirror).len() + 1));
            // A maintenance process may lose the race for the anchor briefly.
            let mut process = start_copy(&r, &pending);
            let name = if phase == 0 {
                "history.gz"
            } else {
                "checkpoint.json"
            };
            let active = fault::in_copy(&mut process, &pending, &next_mirror, name);
            r.event("copy_open",json!({"phase":faults,"member":name,"bytes_at_stop":fs::metadata(&active).unwrap().len()}));
            let fault_start = Instant::now();
            let (kind, released, mirrored) = match phase {
                0 => {
                    media.force_detach();
                    process.signal("-CONT");
                    let result = parsed(process.result(), &r.args());
                    assert_eq!(r.accept(result)["backup"]["state"], "blocked");
                    r.event("forced_detach", json!({"copier_was_open":true}));
                    r.maintain("offline");
                    std::thread::sleep(Duration::from_secs(2));
                    r.collect(false);
                    r.wait_confirmed();
                    r.event(
                        "confirmed_while_detached",
                        json!({"sequence":r.wanted.len()}),
                    );
                    media.attach("primary");
                    let released = Instant::now();
                    assert!(
                        r.maintain("synced")["backup"]["generations_added"]
                            .as_u64()
                            .unwrap()
                            > 0
                    );
                    ("detach", released, Instant::now())
                }
                1 => {
                    let (held, bytes) = fault::fill(&mount);
                    r.event("enospc", json!({"reserved_bytes":bytes}));
                    process.signal("-CONT");
                    let result = parsed(process.result(), &r.args());
                    assert_eq!(r.accept(result)["backup"]["state"], "blocked");
                    assert!(!next_mirror.exists());
                    drop(held);
                    let released = Instant::now();
                    assert!(
                        r.maintain("synced")["backup"]["abandoned_stages"]
                            .as_u64()
                            .unwrap()
                            > 0
                    );
                    ("capacity", released, Instant::now())
                }
                2 => {
                    process.0.kill().unwrap();
                    assert!(process.0.wait().unwrap().code().is_none());
                    watcher.interrupt();
                    r.event(
                        "process_stop",
                        json!({"archiver":"SIGKILL","watcher":"SIGKILL"}),
                    );
                    std::thread::sleep(Duration::from_secs(2));
                    let released = Instant::now();
                    r.collect(false);
                    watcher = Watcher::start(&r.d, &r.evidence);
                    assert_eq!(r.maintain("synced")["local"]["state"], "recovered");
                    ("stop", released, Instant::now())
                }
                _ => unreachable!(),
            };
            if phase != 2 {
                r.collect(false);
            }
            r.wait_confirmed();
            let confirmed = Instant::now();
            let sample = json!({"kind":kind,"round":faults/3+1,
                "mirror_ms_after_release":mirrored.duration_since(released).as_millis(),
                "monitor_ms_after_release":confirmed.duration_since(released).as_millis(),
                "outage_to_mirror_ms":mirrored.duration_since(fault_start).as_millis(),
                "outage_to_confirmation_ms":confirmed.duration_since(fault_start).as_millis(),
                "confirmed_sequence":r.wanted.len()});
            r.event("recovery", sample.clone());
            r.recoveries.push(sample);
            faults += 1;
            cadence = Instant::now() + period;
        } else if Instant::now() >= cadence {
            r.collect(false);
            r.maintain("synced");
            cadence = Instant::now() + period;
        } else {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    assert_eq!(faults, schedule.len());
    assert!(
        clock().saturating_sub(wall_start) + 1 >= duration.as_secs(),
        "wall clock shortened run"
    );
    let active_ms = r.start.elapsed().as_millis();
    assert!(active_ms >= duration.as_millis());
    r.event("end_interval", json!({"active_ms":active_ms}));
    r.wait_confirmed();
    watcher.interrupt();
    if r.d.anchor.join("pending").exists() {
        assert_eq!(
            retry(&["watch-once", s(&r.d.config), s(&r.d.anchor)])["action"],
            "recovered"
        );
    }
    r.verify(
        &mirror,
        if long {
            240
        } else if duration.as_secs() > 300 {
            25
        } else {
            5
        },
        active_ms,
    );
    media.detach();
}
fn schedule(duration: Duration) -> Vec<Duration> {
    match duration.as_secs() {
        86400 => [0, 8 * 3600, 16 * 3600]
            .into_iter()
            .flat_map(|base| [60, 120, 180].map(move |t| Duration::from_secs(base + t)))
            .collect(),
        180..=240 => (1..=6).map(|phase| duration * phase / 8).collect(),
        _ => (1..=3).map(|phase| duration * phase / 5).collect(),
    }
}
fn mounted_project_after_enrollment(d: &Demo, mount: &Path) -> (PathBuf, Value) {
    let init = retry(&["archive-media-init", s(&d.config), s(&d.anchor), s(mount)]);
    let policy = json!({"schema":1,"mount":mount,"media_pin":init["media_pin"],
        "free_watermark_bytes":1u64<<60,"staging_reserve_bytes":1048576,
        "max_unsealed_seconds":15,"max_unsealed_records":64,"hot_seconds":12,"archive_min_seconds":35});
    (mounted_project(mount), policy)
}
fn start_copy(r: &Run, pending: &Path) -> Process {
    assert!(sorted(pending).is_empty());
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let mut child = Process::new(&r.args());
        // Poll the stage and the process together. Only a lock race is retried.
        loop {
            if !sorted(pending).is_empty() {
                return child;
            }
            if child.0.try_wait().unwrap().is_some() {
                let out = child.result();
                assert!(
                    String::from_utf8_lossy(&out.stderr).contains("locked or locking unavailable"),
                    "{out:?}"
                );
                break;
            }
            assert!(Instant::now() < end, "copy did not enter media staging");
            std::thread::yield_now();
        }
        assert!(Instant::now() < end, "watch lock never released");
        std::thread::sleep(Duration::from_millis(120));
    }
}

#[test]
#[ignore = "real-time lock contention with local signed fixtures"]
fn foreground_watch_retries_anchor_contention() {
    let demo = Demo::window_at_interval(
        "rust",
        true,
        true,
        &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
        true,
        (90, None, 15),
    );
    let evidence = tempfile::tempdir().unwrap();
    let lock = fs::File::open(&demo.anchor).unwrap();
    lock.try_lock().unwrap();
    let mut watcher = Watcher::start(&demo, evidence.path());
    let errors = evidence.path().join("watch-errors.txt");
    let deadline = Instant::now() + Duration::from_secs(10);
    while fs::metadata(&errors).unwrap().len() == 0 {
        assert!(watcher.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline, "watch did not report the lock");
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        fs::read_to_string(errors)
            .unwrap()
            .contains("anchor locked")
    );
    drop(lock);

    let receipt = demo.anchor.join("records/000000000002/receipt.json");
    let deadline = Instant::now() + Duration::from_secs(8);
    while !receipt.is_file() {
        assert!(watcher.0.try_wait().unwrap().is_none());
        assert!(
            Instant::now() < deadline,
            "watch missed a tick after lock release"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(read(receipt)["last_tick"].as_u64().unwrap() > 0);
}

#[test]
#[ignore = "wall-clock fault acceptance test, creates and force-unmounts disposable macOS images"]
fn wall_clock_archive_faults() {
    let seconds = env::var("CONCIERGE_TEST_SOAK_SECONDS")
        .ok()
        .map(|v| v.parse().unwrap())
        .unwrap_or(900);
    assert!((90..=3600).contains(&seconds) || seconds == 86400);
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    let output = match env::var_os("CONCIERGE_TEST_SOAK_OUTPUT") {
        Some(dir) => {
            let dir = PathBuf::from(dir).canonicalize().unwrap();
            assert!(
                dir.starts_with(&target) && dir != target,
                "evidence must be under target"
            );
            assert!(
                !dir.join("run-result.json").exists(),
                "existing trial result"
            );
            dir
        }
        None => tempfile::Builder::new()
            .prefix("qa-wall-clock-")
            .tempdir_in(target)
            .unwrap()
            .keep(),
    };
    eprintln!("evidence: {}", output.display());
    let cancel = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let tasks = ["next", "rust"].map(|kind| {
            let dir = output.join(kind);
            let cancel = &cancel;
            scope.spawn(move || {
                let result = std::panic::catch_unwind(|| {
                    exercise(kind, dir, Duration::from_secs(seconds), cancel)
                });
                if let Err(panic) = result {
                    cancel.store(true, Ordering::Relaxed);
                    std::panic::resume_unwind(panic);
                }
            })
        });
        for task in tasks {
            task.join().unwrap();
        }
    });
    let next = read(output.join("next/summary.json"));
    let rust = read(output.join("rust/summary.json"));
    fs::write(
        output.join("run-result.tmp"),
        serde_json::to_vec_pretty(&json!({
            "status":"passed","requested_runtime_seconds":seconds,"verified_at":clock(),
            "projects":{"next":next,"rust":rust}
        }))
        .unwrap(),
    )
    .unwrap();
    fs::rename(
        output.join("run-result.tmp"),
        output.join("run-result.json"),
    )
    .unwrap();
}
