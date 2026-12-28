use super::*;
use std::{
    process::{Child, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TOTAL: u64 = 10_001;
struct Project {
    demo: Demo,
    inputs: PathBuf,
    checkpoint: String,
    head: String,
    now: u64,
}
impl Project {
    fn new(kind: &str, total: u64) -> Self {
        let demo = Demo::delivery(kind);
        let head =
            digest(&fs::read(demo.base.join("outbox/records/000000000001/record.json")).unwrap());
        let checkpoint = run(&["collector-seal", s(&demo.config), "init", &head], 0)["checkpoint"]
            .as_str()
            .unwrap()
            .to_owned();
        let inputs = demo.base.join("bulk");
        fs::create_dir(&inputs).unwrap();
        let mut capture = read(demo.base.join("input/ecs-1.json"));
        for number in 1..=total {
            capture["snapshots"][0]["at"] = json!(demo.start + 10 + number);
            fs::write(
                inputs.join(format!("{number:012}.json")),
                serde_json::to_vec(&capture).unwrap(),
            )
            .unwrap();
        }
        let now = demo.start + 10 + total;
        Self {
            demo,
            inputs,
            checkpoint,
            head,
            now,
        }
    }
    fn args<'a>(&'a self, command: &'a str, count: &'a str, now: &'a str) -> [&'a str; 8] {
        [
            command,
            s(&self.demo.config),
            &self.checkpoint,
            &self.head,
            "1",
            count,
            s(&self.inputs),
            now,
        ]
    }
    fn start(&self, count: u64) -> Job {
        let child = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .args(self.args(
                "collector-ingest",
                &count.to_string(),
                &self.now.to_string(),
            ))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Job(Some(child))
    }
    fn pack(&self, n: u64) -> PathBuf {
        self.demo.base.join(format!("outbox/packs/{n:012}"))
    }
    fn verify(&self, answer: &Value, count: u64, attempts: u64) {
        assert_eq!(answer["stored"], count);
        let seal = answer["checkpoint"].as_str().unwrap();
        let tip = answer["source_head"].as_str().unwrap();
        let v = run(
            &["collector-check", s(&self.demo.config), seal, tip, "--full"],
            0,
        );
        assert_eq!(v["stored"], count);
        assert_eq!(v["pulses"], count + 1);
        let same = run(
            &self.args(
                "collector-ingest",
                &attempts.to_string(),
                &self.now.to_string(),
            ),
            0,
        );
        assert_eq!(same["stored"], count);
        assert_eq!(same["added"], 0);
        assert_eq!(same["groups"], 0);
        assert_eq!(same["source_head"], tip);
    }
}
// Ensure failed assertions cannot leave a background writer using the fixtures.
struct Job(Option<Child>);
impl Job {
    fn active(&mut self) -> bool {
        self.0.as_mut().unwrap().try_wait().unwrap().is_none()
    }
    fn stop(&mut self) {
        let mut child = self.0.take().unwrap();
        child.kill().unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.code().is_none());
        assert!(result.stdout.is_empty());
    }
    fn result(mut self) -> Value {
        let out = self.0.take().unwrap().wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
#[ignore = "local test runner and signed fixtures"]
fn concurrent_deadline_and_kill_recovery() {
    let projects = [Project::new("next", TOTAL), Project::new("rust", TOTAL)];
    let peers = [
        Demo::init("next", true, true),
        Demo::init("rust", true, true),
    ];
    let manifest = peers[0].base.join("fleet.json");
    queued::manifest(
        &manifest,
        json!([peers[0].project("next"), peers[1].project("rust")]),
        4,
    );
    for peer in &peers {
        run(
            &[
                "watch-put",
                s(&peer.config),
                s(&peer.anchor),
                "1",
                s(&peer.base.join("input/ecs-1.json")),
            ],
            0,
        );
    }
    let start = Instant::now();
    let mut jobs = projects.each_ref().map(|p| p.start(TOTAL));
    let mut stats = [(0u64, 0u64, 0u64); 2];
    let mut durations = vec![];
    let mut restarts = [0u64; 2];
    let mut during_writes = 0;
    while jobs.iter_mut().any(Job::active) {
        assert!(
            start.elapsed() < Duration::from_secs(100),
            "ingest did not finish"
        );
        let both = jobs.iter_mut().all(Job::active);
        let tick = Instant::now();
        let v = run(&["fleet-once", s(&manifest)], 0);
        let elapsed = tick.elapsed();
        assert!(elapsed < Duration::from_secs(5));
        for ((last, max_gap, count), name) in stats.iter_mut().zip(["next", "rust"]) {
            let result = &v["projects"][name]["result"];
            assert_eq!(result["queue"]["through"], 1, "{result}");
            let now = result["last_tick"].as_u64().unwrap();
            if now > *last {
                if *last > 0 {
                    *max_gap = (*max_gap).max(now - *last);
                    assert!(now - *last < 5, "{name}: {now} vs {last}");
                }
                *last = now;
                *count += 1;
            }
            assert!(
                unix_seconds().saturating_sub(now) < 5,
                "{name}: stale monitor"
            );
        }
        durations.push(elapsed.as_millis());
        during_writes += u64::from(both);
        for ((project, job), at) in projects.iter().zip(&mut jobs).zip(&mut restarts) {
            if *at == 0 && project.pack(20).is_dir() {
                job.stop();
                // Restart with the exact original request, before inspecting the tip.
                *at = 20;
                *job = project.start(TOTAL);
            }
        }
        std::thread::sleep(Duration::from_millis(350).saturating_sub(tick.elapsed()));
    }
    assert_eq!(restarts, [20, 20]);
    assert!(during_writes >= 5);
    assert!(stats.iter().all(|(_, _, samples)| *samples >= 5));
    eprintln!(
        "concurrent ticks={} both_active={during_writes} max_call_ms={} next_max_gap_s={} rust_max_gap_s={} elapsed={:?}",
        durations.len(),
        durations.iter().max().unwrap(),
        stats[0].1,
        stats[1].1,
        start.elapsed()
    );
    for ((kind, project), job) in ["next", "rust"].into_iter().zip(&projects).zip(jobs) {
        let result = job.result();
        project.verify(&result, TOTAL, TOTAL);
        let per_kind = TOTAL - result["added"].as_u64().unwrap();
        assert!(per_kind > 0 && per_kind < TOTAL);
        eprintln!(
            "{kind} total={TOTAL} reused_after_kill={per_kind} groups_after_kill={} pulses={}",
            result["groups"],
            TOTAL + 1
        );
    }
}

#[test]
#[ignore = "local signed fixtures"]
fn group_failure_and_compatibility() {
    for kind in ["next", "rust"] {
        let p = Project::new(kind, 65);
        // Count 66 with one missing input. The next group begins at 65,
        // so even the valid 65th capture stays unpublished.
        let cold = p.demo.base.join("outbox/.packing-abandoned");
        fs::create_dir(&cold).unwrap();
        fs::write(cold.join("records.gz"), b"partial write").unwrap();
        run(&p.args("collector-ingest", "66", &p.now.to_string()), 2);
        assert!(p.pack(2).is_dir());
        assert!(!p.pack(3).exists());
        let v = p.start(65).result();
        assert_eq!(v["added"], 1);
        p.verify(&v, 65, 65);
        let tip = v["source_head"].as_str().unwrap();
        let cp = v["checkpoint"].as_str().unwrap();
        let check = || run(&["collector-check", s(&p.demo.config), cp, tip], 2);
        archive::mutate(&p.pack(2).join("records.gz"), || {
            check();
        });
        let held = p.demo.base.join("held");
        fs::rename(p.pack(3), &held).unwrap();
        check();
        fs::rename(&held, p.pack(3)).unwrap();
        let conflict = p.inputs.join("000000000003.json");
        archive::mutate(&conflict, || {
            run(&p.args("collector-ingest", "65", &p.now.to_string()), 2);
        });
        let backup = p.demo.base.join("intake-backup");
        let restored = p.demo.base.join("intake-restored");
        run(&["collector-export", s(&p.demo.config), cp, s(&backup)], 0);
        let restored_tip = run(
            &[
                "collector-restore",
                s(&p.demo.config),
                s(&backup),
                cp,
                s(&restored),
            ],
            0,
        );
        assert_eq!(restored_tip["source_head"], tip);
        for n in 1..=65 {
            let capture =
                fs::read(restored.join(format!("records/{:012}/capture.json", n + 1))).unwrap();
            assert_eq!(
                capture,
                fs::read(p.inputs.join(format!("{n:012}.json"))).unwrap()
            );
        }
        assert_eq!(p.demo.send(75)["sent"], 64);
        assert_eq!(p.demo.send(75)["sent"], 1);
        assert_eq!(p.demo.send(75)["sent"], 0);
        // A prepended legacy directory and a subsequent legacy heartbeat
        // use the same chain and can still be archived by the recorder.
        let beat = p.demo.beat(66, 76, 0);
        let tip = beat["source_head"].as_str().unwrap();
        run(&["collector-check", s(&p.demo.config), cp, tip], 0);
        p.demo.seal("init");
    }
}

#[test]
#[ignore = "timed local disk comparison with the legacy collector-batch path"]
fn compare_1025() {
    let count = 1025;
    for kind in ["next", "rust"] {
        for command in ["collector-batch", "collector-ingest"] {
            let p = Project::new(kind, count);
            let started = Instant::now();
            let result = run(&p.args(command, &count.to_string(), &p.now.to_string()), 0);
            assert_eq!(result["stored"], count);
            eprintln!(
                "{kind} {command} count={count} elapsed_ms={}",
                started.elapsed().as_millis()
            );
        }
    }
}
