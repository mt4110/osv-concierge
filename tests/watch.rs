#![cfg(unix)]
//! End-to-end local clock, receipts, interruption boundaries and signature checks.
#[path = "watch/archive.rs"]
mod archive;
#[path = "watch/collector.rs"]
mod collector;
#[path = "watch/delivery.rs"]
mod delivery;
#[path = "../examples/support/rescan.rs"]
mod fixture;
#[path = "watch/ingest.rs"]
mod ingest;
#[cfg(target_os = "macos")]
#[path = "watch/media.rs"]
mod media;
#[path = "watch/queued.rs"]
mod queued;
#[path = "watch/retirement.rs"]
mod retirement;
#[cfg(target_os = "macos")]
#[path = "watch/soak.rs"]
mod soak;
use concierge_core::digest::digest;
use serde_json::{Value, json};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn run(args: &[&str], expected: i32) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(expected),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    if expected == 2 {
        assert!(out.stdout.is_empty());
        return Value::Null;
    }
    serde_json::from_slice(&out.stdout).unwrap()
}
fn read(p: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn signed(p: &Path, k: &str, n: u64, t: u64, prev: &str, file: &str) -> String {
    signed_until(p, k, n, t, prev, file, t + 90)
}
fn signed_until(p: &Path, k: &str, n: u64, t: u64, prev: &str, file: &str, expires: u64) -> String {
    let zip = p.join("input").join(file);
    run(
        &[
            "sign-database",
            k,
            s(&zip),
            &digest(&fs::read(&zip).unwrap()),
            &n.to_string(),
            &t.to_string(),
            &expires.to_string(),
            prev,
            s(&p.join(format!("bundle-{n}"))),
            s(&p.join("publisher/signing.key")),
        ],
        0,
    )["release_sha256"]
        .as_str()
        .unwrap()
        .into()
}

struct Demo {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    config: PathBuf,
    anchor: PathBuf,
    start: u64,
    db: String,
}
impl Demo {
    fn new(kind: &str, live_clock: bool) -> Self {
        Self::init(kind, live_clock, false)
    }
    fn init(kind: &str, live_clock: bool, queue: bool) -> Self {
        Self::with_socket(
            kind,
            live_clock,
            queue,
            &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
        )
    }
    fn with_socket(kind: &str, live_clock: bool, queue: bool, socket: &str) -> Self {
        Self::configure(kind, live_clock, queue, socket, false)
    }
    fn configure(kind: &str, live_clock: bool, queue: bool, socket: &str, delivery: bool) -> Self {
        Self::window(kind, live_clock, queue, socket, delivery, 90, None)
    }
    fn window(
        kind: &str,
        live_clock: bool,
        queue: bool,
        socket: &str,
        delivery: bool,
        window: u64,
        parent: Option<&Path>,
    ) -> Self {
        Self::window_at_interval(
            kind,
            live_clock,
            queue,
            socket,
            delivery,
            (window, parent, 2),
        )
    }
    fn window_at_interval(
        kind: &str,
        live_clock: bool,
        queue: bool,
        socket: &str,
        delivery: bool,
        timing: (u64, Option<&Path>, u64),
    ) -> Self {
        let (window, parent, interval) = timing;
        let tmp = parent
            .map_or_else(tempfile::tempdir, tempfile::tempdir_in)
            .unwrap();
        let p = tmp.path().canonicalize().unwrap();
        let cfg = p.join("config.json");
        let anchor = p.join("separate/anchor");
        let db = p.join("db");
        let log = p.join("journal");
        for path in [&db, &log, &p.join("separate")] {
            fs::create_dir(path).unwrap();
        }
        for k in ["recorder", "publisher"] {
            run(&["keygen", s(&p.join(k))], 0);
        }
        let src = PathBuf::from(env::var_os("CONCIERGE_TEST_RESCAN_DIR").unwrap())
            .join(kind)
            .canonicalize()
            .unwrap();
        let mut summary = read(src.join("summary.json"));
        let t = if live_clock {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 10
        } else if queue {
            // The two independently signed builds may be days apart.
            ["next", "rust"]
                .into_iter()
                .map(|k| {
                    read(src.parent().unwrap().join(k).join("summary.json"))["built_at"]
                        .as_u64()
                        .unwrap()
                })
                .max()
                .unwrap()
        } else {
            summary["built_at"].as_u64().unwrap()
        };
        if queue {
            summary["built_at"] = json!(t);
        }
        fixture::example(&summary, &p.join("input"));
        let head = signed_until(&p, kind, 1, t + 5, "init", "new.zip", t + 5 + window);
        let public = p.join("publisher/verify.pub");
        run(
            &[
                "update-database",
                kind,
                s(&p.join("bundle-1")),
                &head,
                s(&db),
                "init",
                s(&public),
                &(t + 5).to_string(),
            ],
            0,
        );
        let mut config = json!({"schema":1,"proof":src.join("proof"),"proof_sha256":summary["proof_sha256"],
            "build_public":src.join("verify.pub"),"database":db,"database_public":public,
            "journal":log,"signing_key":p.join("recorder/signing.key"),"log_public":p.join("recorder/verify.pub"),
            "socket":socket,"capture":p.join("capture.json"),
            "interval":interval,"max_age":30,"max_database_age":window,
            "plan":PathBuf::from(env::var_os("CONCIERGE_TEST_RESCAN_INPUT").unwrap()).join(kind).canonicalize().unwrap()});
        if queue {
            config["schema"] = json!(2);
            config["max_age"] = json!(300);
            config.as_object_mut().unwrap().remove("capture");
        }
        if delivery {
            run(&["keygen", s(&p.join("collector"))], 0);
            config["schema"] = json!(3);
            config["delivery"] = json!({"collector_key":p.join("collector/signing.key"),"collector_public":p.join("collector/verify.pub"),
                "outbox":p.join("outbox"),"collector_timeout":if live_clock{4}else{8},"monitor_timeout":if live_clock{interval+3}else{10},"delivery_timeout":4});
        }
        if parent.is_some() && delivery {
            config["delivery"]["capacity"] =
                json!({"reserve_bytes":4194304,"horizon_seconds":86400});
        }
        fs::write(&cfg, serde_json::to_vec(&config).unwrap()).unwrap();
        run(
            &["watch-init", s(&cfg), s(&log.join("unsafe")), &head, "init"],
            2,
        );
        assert!(!log.join("unsafe").exists());
        run(&["watch-init", s(&cfg), s(&anchor), &head, "init"], 0);
        Self {
            _tmp: tmp,
            base: p,
            config: cfg,
            anchor,
            start: t,
            db: head,
        }
    }
    fn tick(&self, secs: u64, code: i32) -> Value {
        run(
            &[
                "watch-once",
                s(&self.config),
                s(&self.anchor),
                &(self.start + secs).to_string(),
            ],
            code,
        )
    }
    fn capture(&self, i: u64) {
        fs::copy(
            self.base.join(format!("input/ecs-{i}.json")),
            self.base.join("capture.json"),
        )
        .unwrap();
    }
    fn status(&self, code: i32) -> Value {
        run(&["watch-status", s(&self.config), s(&self.anchor)], code)
    }
    fn notice(&self, r: &Value) -> Value {
        read(self.anchor.join(r["notification"].as_str().unwrap()))
    }

    // Reconstruct the two persisted crash states in this disposable fixture.
    // Recovery runs in a fresh process with no scanner available.
    fn recover(&self, receipt: &Value, before_publish: bool) {
        let number = receipt["number"].as_u64().unwrap();
        let dir = self.anchor.join(format!("records/{number:012}"));
        let pending = self.anchor.join("pending");
        fs::rename(&dir, &pending).unwrap();
        let state = read(pending.join("receipt.json"));
        let stage = &state["stage"];
        let dest = self
            .base
            .join(if stage["database"] == true {
                "db"
            } else {
                "journal"
            })
            .join(format!("{:012}", stage["sequence"].as_u64().unwrap()));
        if before_publish {
            fs::rename(&dest, self.base.join(stage["name"].as_str().unwrap())).unwrap();
        }
        self.status(2);
        let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .env_clear()
            .args(["watch-once", s(&self.config), s(&self.anchor)])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let recovered: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(recovered["action"], "recovered");
        for key in ["number", "notification", "database_head", "journal_head"] {
            assert_eq!(recovered[key], receipt[key]);
        }
        assert!(dir.is_dir() && dest.is_dir() && !pending.exists());
        assert_eq!(self.status(0)["number"], number);
    }
}
fn exercise(kind: &str) {
    let w = Demo::new(kind, false);
    w.tick(4, 2);
    let missing = w.tick(6, 0);
    assert_eq!(missing["health"], "capture_missing");
    assert!(w.tick(8, 0)["notification"].is_null());
    w.capture(1);
    let a = w.tick(10, 0);
    assert_eq!(w.notice(&a)["events"][0]["current"]["state"], "new");
    w.recover(&a, true);
    let early = w.tick(11, 0);
    assert_eq!(early["action"], "not_due");
    assert!(early["notification"].is_null());
    let same = w.tick(12, 0);
    assert_eq!(same["journal_head"], a["journal_head"]);
    assert!(same["notification"].is_null());
    w.capture(2);
    let b = w.tick(20, 0);
    assert_ne!(b["journal_head"], a["journal_head"]);
    assert!(b["notification"].is_null());
    w.tick(19, 2);
    w.capture(1);
    w.tick(22, 2);
    w.capture(4);
    let fixed = w.tick(40, 0);
    assert_eq!(
        w.notice(&fixed)["events"][0]["current"]["state"],
        "resolved"
    );
    w.capture(5);
    let back = w.tick(50, 0);
    assert_eq!(w.notice(&back)["events"][0]["current"]["state"], "reopened");
    w.recover(&back, false);
    assert_eq!(w.tick(81, 0)["health"], "capture_stale");
    assert!(w.tick(83, 0)["notification"].is_null());
    let expired = w.tick(100, 0);
    assert_eq!(expired["health"], "database_expired");
    let pin = signed(&w.base, kind, 2, w.start + 60, &w.db, "later.zip");
    let update = run(
        &[
            "watch-update",
            s(&w.config),
            s(&w.anchor),
            s(&w.base.join("bundle-2")),
            &pin,
            &(w.start + 101).to_string(),
        ],
        0,
    );
    w.recover(&update, true);
    w.capture(6);
    let mut cap = read(w.base.join("capture.json"));
    cap["snapshots"][0]["at"] = json!(w.start + 102);
    fs::write(
        w.base.join("capture.json"),
        serde_json::to_vec(&cap).unwrap(),
    )
    .unwrap();
    let latest = w.tick(102, 0);
    assert!(
        w.notice(&latest)["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["current"]["advisory"] == "DEMO-later")
    );
    assert_eq!(latest["database_head"], pin);
    let adopted = w.base.join("separate/adopted");
    let adopted_state = run(
        &[
            "watch-init",
            s(&w.config),
            s(&adopted),
            &pin,
            latest["journal_head"].as_str().unwrap(),
        ],
        0,
    );
    assert_eq!(adopted_state["last_scan_status"], "affected");
    let unchanged = run(
        &[
            "watch-once",
            s(&w.config),
            s(&adopted),
            &(w.start + 104).to_string(),
        ],
        0,
    );
    assert_eq!(unchanged["action"], "unchanged");
    assert!(unchanged["notification"].is_null());
    let secret = w.base.join("recorder/signing.key");
    let offline = w.base.join("offline");
    fs::rename(&secret, &offline).unwrap();
    assert_eq!(w.status(0)["database_head"], pin);
    fs::rename(offline, secret).unwrap();
    for path in [
        w.base.join("db/000000000002"),
        w.base.join("journal/000000000005"),
        w.anchor.join("records/000000000002"),
    ] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        let withheld = w.base.join("held");
        fs::rename(&path, &withheld).unwrap();
        w.status(2);
        fs::rename(withheld, path).unwrap();
    }
    assert_eq!(w.status(0)["journal_head"], latest["journal_head"]);
    let guard = fs::File::open(&w.anchor).unwrap();
    guard.try_lock().unwrap();
    w.tick(104, 2);
    drop(guard);
    fs::write(
        w.anchor.join(back["notification"].as_str().unwrap()),
        b"tampered",
    )
    .unwrap();
    w.tick(104, 2);
    w.status(2);
}
#[test]
#[ignore = "local Next.js proof, cached packages and scanner"]
fn next_watch() {
    exercise("next")
}
#[test]
#[ignore = "local Rust proof, cached packages and scanner"]
fn rust_watch() {
    exercise("rust")
}

#[test]
#[ignore = "real-time loop with local Rust proof and scanner"]
fn foreground_restart_is_quiet() {
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };
    let demo = Demo::new("rust", true);
    let mut capture = read(demo.base.join("input/ecs-1.json"));
    capture["snapshots"][0]["at"] = json!(demo.start + 10);
    fs::write(
        demo.base.join("capture.json"),
        serde_json::to_vec(&capture).unwrap(),
    )
    .unwrap();
    let args = ["watch", s(&demo.config), s(&demo.anchor)];
    let mut child = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(args)
        .arg("10")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !demo
        .anchor
        .join("records/000000000002/notification.json")
        .is_file()
    {
        if child.try_wait().unwrap().is_some() {
            panic!("monitor stopped before first notification")
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("no notification");
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let initial = demo.status(0);
    assert_eq!(initial["last_scan_status"], "affected");
    let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
        .args(args)
        .arg("2")
        .output()
        .unwrap();
    assert!(out.status.success() && out.stdout.is_empty(), "{out:?}");
    let last = demo.status(0);
    assert_eq!(initial["journal_head"], last["journal_head"]);
    assert!(initial["number"].as_u64() < last["number"].as_u64());
    assert_eq!(fs::read_dir(demo.base.join("journal")).unwrap().count(), 1);
}
