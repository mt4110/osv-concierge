use super::*;

impl Demo {
    pub(super) fn delivery(kind: &str) -> Self {
        let d = Demo::configure(
            kind,
            false,
            true,
            &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
            true,
        );
        d.invoke("collector-init", 6, 0);
        d
    }
    pub(super) fn invoke(&self, cmd: &str, at: u64, code: i32) -> Value {
        run(
            &[
                cmd,
                s(&self.config),
                s(&self.anchor),
                &(self.start + at).to_string(),
            ],
            code,
        )
    }
    pub(super) fn beat(&self, n: u64, at: u64, code: i32) -> Value {
        run(
            &[
                "collector-beat",
                s(&self.config),
                &n.to_string(),
                &(self.start + at).to_string(),
            ],
            code,
        )
    }
    pub(super) fn collect(&self, seq: u64, i: u64, at: u64, code: i32) -> Value {
        run(
            &[
                "collector-put",
                s(&self.config),
                &seq.to_string(),
                s(&self.base.join(format!("input/ecs-{i}.json"))),
                &(self.start + at).to_string(),
            ],
            code,
        )
    }
    pub(super) fn guard(&self, t: u64) -> Value {
        self.invoke("watch-guard", t, 0)
    }
    pub(super) fn send(&self, t: u64) -> Value {
        self.invoke("collector-send", t, 0)
    }
}
fn exercise_delivery(kind: &str) {
    let d = Demo::delivery(kind);
    assert_eq!(d.guard(6)["delivery"]["alerts"], json!([]));
    d.collect(1, 1, 9, 2);
    assert_eq!(d.collect(1, 1, 10, 0)["stored"], 1);
    d.collect(1, 2, 10, 2);
    assert_eq!(d.send(10)["sent"], 1);
    assert_eq!(d.send(10)["sent"], 0);
    assert_eq!(d.guard(10)["delivery"]["confirmed"], 0);
    let first = d.tick(10, 0);
    assert_eq!(first["queue"]["through"], 1);
    assert_eq!(d.guard(11)["delivery"]["confirmed"], 1);
    assert_eq!(d.collect(1, 1, 15, 0)["collector_at"], d.start + 10);
    // The receiver is ticking. Neither retries nor a guard check can fake collector life.
    d.tick(17, 0);
    assert_eq!(d.guard(17)["delivery"]["alerts"], json!([]));
    assert_eq!(d.guard(18)["raised"], json!(["collector_stopped"]));
    assert!(d.guard(19)["notification"].is_null());
    d.beat(2, 20, 0);
    d.beat(1, 21, 2);
    d.beat(2, 19, 2);
    assert_eq!(d.guard(20)["recovered"], json!(["collector_stopped"]));
    d.beat(2, 23, 0);
    d.tick(23, 0);
    let missing = d.guard(24);
    assert_eq!(missing["raised"], json!(["source_missing"]));
    assert_eq!(missing["delivery"]["planned"], 2);
    assert_eq!(missing["delivery"]["stored"], 1);
    // Persist locally even while the entire receiver anchor is unavailable.
    let held = d.base.join("held");
    fs::rename(&d.anchor, &held).unwrap();
    d.collect(2, 2, 25, 0);
    d.invoke("collector-send", 25, 2);
    fs::rename(&held, &d.anchor).unwrap();
    let late = d.guard(25);
    assert_eq!(late["recovered"], json!(["source_missing"]));
    assert_eq!(late["raised"], json!(["undelivered"]));
    assert_eq!(d.send(26)["sent"], 1);
    let waiting = d.guard(27);
    assert_eq!(waiting["raised"], json!(["unconfirmed"]));
    assert_eq!(waiting["delivery"]["confirmed"], 1);
    // Receiver loses its not-yet-pinned tail before the next scan.
    let tail = d.anchor.join("inbox/000000000002");
    fs::rename(&tail, &held).unwrap();
    assert_eq!(d.guard(28)["raised"], json!(["undelivered"]));
    assert_eq!(d.send(29)["sent"], 1);
    assert_eq!(d.send(29)["sent"], 0);
    assert_eq!(
        fs::read(held.join("entry.json")).unwrap(),
        fs::read(tail.join("entry.json")).unwrap()
    );
    d.beat(2, 32, 0);
    assert_eq!(d.guard(32)["delivery"]["alerts"], json!(["unconfirmed"]));
    let lock = fs::File::open(&d.anchor).unwrap();
    lock.try_lock().unwrap();
    assert_eq!(d.guard(33)["raised"], json!(["monitor_stopped"]));
    assert!(d.guard(34)["notification"].is_null());
    drop(lock);
    let r = d.tick(35, 0);
    assert_eq!(r["queue"]["through"], 2);
    assert!(r["notification"].is_null());
    // A staged or installed journal is not a committed monitor heartbeat.
    let record = d
        .anchor
        .join(format!("records/{:012}", r["number"].as_u64().unwrap()));
    fs::rename(&record, d.anchor.join("pending")).unwrap();
    assert_eq!(d.guard(35)["delivery"]["confirmed"], 1);
    fs::rename(d.anchor.join("pending"), &record).unwrap();
    d.recover(&r, true);
    let healthy = d.guard(36);
    assert_eq!(
        healthy["recovered"],
        json!(["monitor_stopped", "unconfirmed"])
    );
    assert_eq!(healthy["delivery"]["confirmed"], 2);
    let final_check = d.guard(37);
    assert!(final_check["notification"].is_null());
    let verify = |head: &str, code| {
        run(
            &[
                "verify-delivery",
                s(&d.config),
                s(&d.anchor),
                head,
                &(d.start + 37).to_string(),
            ],
            code,
        )
    };
    let key = d.base.join("recorder/signing.key");
    let offline = d.base.join("offline");
    fs::rename(&key, &offline).unwrap();
    verify(healthy["guard_head"].as_str().unwrap(), 2);
    assert_eq!(
        verify(final_check["guard_head"].as_str().unwrap(), 0)["delivery"],
        final_check["delivery"]
    );
    fs::rename(offline, key).unwrap();
    assert_eq!(d.send(37)["sent"], 0);
    assert_eq!(fs::read_dir(d.base.join("journal")).unwrap().count(), 2);
    d.invoke("watch-guard", 36, 2);
    // Rollback of a beat is detectable even with unchanged planned/confirmed.
    let records = d.base.join("outbox/records");
    let latest = records.join(format!("{:012}", fs::read_dir(&records).unwrap().count()));
    let detached = d.base.join("detached");
    fs::rename(&latest, &detached).unwrap();
    d.invoke("watch-guard", 37, 2);
    d.invoke("collector-send", 37, 2);
    fs::rename(&detached, latest).unwrap();
    let signed = d.anchor.join("guards/000000000001/record.sig");
    let prior = fs::read(&signed).unwrap();
    fs::write(&signed, b"invalid").unwrap();
    d.invoke("watch-guard", 38, 2);
    fs::write(signed, prior).unwrap();
    fs::write(records.join("000000000002/capture.json"), b"corrupt").unwrap();
    d.invoke("collector-send", 38, 2);
    d.invoke("watch-guard", 38, 2);
}
#[test]
#[ignore = "signed Next.js proof and local scanner"]
fn next_delivery() {
    exercise_delivery("next")
}
#[test]
#[ignore = "signed Rust proof and local scanner"]
fn rust_delivery() {
    exercise_delivery("rust")
}

#[test]
#[ignore = "real-time foreground retry and independent watchdog, both proofs"]
fn independent_fleet_loops() {
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };
    let live = |kind| {
        Demo::configure(
            kind,
            true,
            true,
            &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
            true,
        )
    };
    let web = live("next");
    let api = live("rust");
    let file = web.base.join("fleet.json");
    queued::manifest(&file, json!([web.project("web"), api.project("api")]), 60);
    let fleet = |cmd: &str, arg: &str| {
        let mut p = Command::new(env!("CARGO_BIN_EXE_osv-concierge"));
        p.args([cmd, s(&file), arg])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        p
    };
    for d in [&web, &api] {
        d.invoke("collector-init", 6, 0);
        d.tick(10, 0);
        d.collect(1, 1, 10, 0);
    }
    // One intake is locked. The peer must advance before the lock is released.
    let lock = fs::File::open(web.anchor.join("inbox")).unwrap();
    lock.try_lock().unwrap();
    let process = fleet("fleet-forward", "3").spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !api.anchor.join("inbox/000000000001").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let delivered = api.anchor.join("inbox/000000000001").exists();
    std::thread::sleep(Duration::from_millis(150));
    drop(lock);
    let result = process.wait_with_output().unwrap();
    assert!(delivered && result.status.success(), "{result:?}");
    let parse = |bytes: &[u8]| {
        serde_json::Deserializer::from_slice(bytes)
            .into_iter::<Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let sent = parse(&result.stdout);
    assert!(
        sent.iter()
            .any(|v| v["project"] == "web" && v["outcome"]["ok"] == false)
    );
    assert_eq!(
        sent.iter()
            .filter(|v| v["outcome"]["result"]["sent"] == 1)
            .count(),
        2
    );
    // Neither collection nor monitor is running. Guard ticks alone must detect both.
    let alerts = fleet("fleet-guard", "6").output().unwrap();
    assert!(alerts.status.success(), "{alerts:?}");
    let events = parse(&alerts.stdout);
    for id in ["web", "api"] {
        for alert in ["collector_stopped", "monitor_stopped", "unconfirmed"] {
            assert_eq!(
                events
                    .iter()
                    .filter(|v| v["project"] == id)
                    .flat_map(|v| v["outcome"]["result"]["raised"].as_array().unwrap())
                    .filter(|v| **v == alert)
                    .count(),
                1,
                "{events:?}"
            );
        }
    }
    let restart = fleet("fleet-guard", "1").output().unwrap();
    assert!(
        restart.status.success() && restart.stdout.is_empty(),
        "{restart:?}"
    );
    let at = web.start.max(api.start) + 45;
    for d in [&web, &api] {
        d.beat(1, at - d.start, 0);
    }
    let now = at.to_string();
    for cmd in ["fleet-send", "fleet-once", "fleet-guard-once"] {
        let out = fleet(cmd, &now).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let body: Value = serde_json::from_slice(&out.stdout).unwrap();
        for id in ["web", "api"] {
            let v = &body["projects"][id]["result"];
            match cmd {
                "fleet-send" => assert_eq!(v["sent"], 0),
                "fleet-once" => assert_eq!(v["queue"]["through"], 1),
                _ => {
                    assert_eq!(v["delivery"]["alerts"], json!([]));
                    assert_eq!(v["recovered"].as_array().unwrap().len(), 3);
                }
            }
        }
    }
}

#[test]
#[ignore = "local signed proofs and offline scanners across a batch boundary"]
fn delayed_tail_across_batches() {
    for kind in ["next", "rust"] {
        let d = Demo::delivery(kind);
        d.beat(65, 7, 0);
        let mut cap = read(d.base.join("input/ecs-1.json"));
        for seq in 1..=65 {
            cap["snapshots"][0]["at"] = json!(d.start + 7 + seq);
            fs::write(
                d.base.join("input/ecs-9.json"),
                serde_json::to_vec(&cap).unwrap(),
            )
            .unwrap();
            d.collect(seq, 9, 7 + seq, 0);
        }
        let first = d.send(72);
        assert_eq!(first["sent"], 64);
        assert_eq!(first["confirmed"], 0);
        d.tick(73, 0);
        let tail = d.guard(73);
        assert_eq!(tail["delivery"]["alerts"], json!(["undelivered"]));
        assert_eq!(tail["delivery"]["confirmed"], 64);
        assert_eq!(d.send(74)["sent"], 1);
        assert_eq!(d.send(74)["sent"], 0);
        let last = d.tick(75, 0);
        assert!(last["notification"].is_null());
        assert_eq!(d.guard(75)["delivery"]["confirmed"], 65);
        assert_eq!(fs::read_dir(d.base.join("journal")).unwrap().count(), 2);
    }
}
