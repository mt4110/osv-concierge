use super::*;
use std::{os::unix::fs::MetadataExt, time::Instant};

fn blocks(path: &Path) -> u64 {
    let m = fs::symlink_metadata(path).unwrap();
    let mut n = m.blocks() * 512;
    if m.is_dir() {
        for e in fs::read_dir(path).unwrap() {
            n += blocks(&e.unwrap().path());
        }
    }
    n
}
impl Demo {
    fn collector(&self, cmd: &str, args: &[&str], code: i32) -> Value {
        let mut a = vec![cmd, s(&self.config)];
        a.extend_from_slice(args);
        run(&a, code)
    }
}
fn large(kind: &str) {
    let started = Instant::now();
    let d = Demo::window(
        kind,
        false,
        true,
        &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
        true,
        1_000_000,
        None,
    );
    let init = d.invoke("collector-init", 6, 0);
    let live = d.base.join("outbox");
    let inputs = d.base.join("inputs");
    let backup = d.base.join("safe");
    let restored = d.base.join("recovered");
    fs::create_dir(&inputs).unwrap();
    let mut cap = read(d.base.join("input/ecs-1.json"));
    let total = 10001;
    for n in 1..=total {
        cap["snapshots"][0]["at"] = json!(d.start + 10 + n * 60);
        fs::write(
            inputs.join(format!("{n:012}.json")),
            serde_json::to_vec(&cap).unwrap(),
        )
        .unwrap();
    }
    let t = (d.start + 10 + total * 60).to_string();
    let batch = d.collector(
        "collector-batch",
        &[
            "init",
            init["source_head"].as_str().unwrap(),
            "1",
            &total.to_string(),
            s(&inputs),
            &t,
        ],
        0,
    );
    assert_eq!(batch["stored"], total);
    let before = blocks(&live);
    eprintln!(
        "{kind} stored={total} allocated={before} elapsed={:?}",
        started.elapsed()
    );
    let head = batch["source_head"].as_str().unwrap();
    let seal = d.collector("collector-seal", &["init", head], 0);
    let pin = seal["checkpoint"].as_str().unwrap();
    assert_eq!(seal["remaining"], 0);
    d.collector("collector-export", &[pin, s(&backup)], 0);
    let retired = d.collector("collector-retire", &[pin, s(&backup), "--compact"], 0);
    assert_eq!(retired["reclaimed_records"], total + 1);
    let after = blocks(&live);
    let copies = blocks(&backup);
    assert!(after + copies < before);
    let mut times = [vec![], vec![]];
    for i in 0..5 {
        for j in [i % 2, 1 - i % 2] {
            let mut args = vec![pin, head];
            if j == 1 {
                args.push("--full");
            }
            let start = Instant::now();
            let checked = d.collector("collector-check", &args, 0);
            times[j].push(start.elapsed().as_micros());
            assert_eq!(checked["stored"], total);
            assert_eq!(
                checked["signatures_reused"],
                if j == 0 { total + 1 } else { 0 }
            );
        }
    }
    for v in &mut times {
        v.sort();
    }
    eprintln!(
        "{kind} compacted={after} backup={copies} times_us={times:?} elapsed={:?}",
        started.elapsed()
    );
    let v = d.collector("collector-restore", &[s(&backup), pin, s(&restored)], 0);
    assert_eq!(v["stored"], total);
    assert_eq!(v["source_head"], head);
    for n in 1..=total {
        assert_eq!(
            fs::read(inputs.join(format!("{n:012}.json"))).unwrap(),
            fs::read(restored.join(format!("records/{:012}/capture.json", n + 1))).unwrap()
        );
    }
    let next = d.beat(total + 1, 11 + total * 60, 0);
    let tail = d.collector(
        "collector-check",
        &[pin, next["source_head"].as_str().unwrap()],
        0,
    );
    assert_eq!(tail["signatures_reused"], total + 1);
    assert_eq!(tail["signatures_verified"], 1);
    eprintln!(
        "{kind} restored={total} bytes_matched={total} elapsed={:?}",
        started.elapsed()
    );
}
#[test]
#[ignore = "local signed build fixtures and 10001 durable observations"]
fn large_next() {
    large("next")
}
#[test]
#[ignore = "local signed build fixtures and 10001 durable observations"]
fn large_rust() {
    large("rust")
}

#[test]
#[ignore = "requires local signed build fixtures and isolated runner"]
fn compact_replay_and_rollback() {
    for kind in ["next", "rust"] {
        let d = Demo::delivery(kind);
        let hot = d.base.join("outbox");
        let raw = hot.join("records");
        let packs = hot.join("packs");
        let backup = d.base.join("backup");
        let backup2 = d.base.join("backup2");
        let restored = d.base.join("restored");
        let r = d.collect(1, 1, 10, 0);
        let head = r["source_head"].as_str().unwrap();
        let a = d.collector("collector-seal", &["init", head], 0);
        let p = a["checkpoint"].as_str().unwrap();
        assert_eq!(
            d.collector("collector-seal", &[p, head], 0)["action"],
            "unchanged"
        );
        d.collector("collector-check", &["init", head], 2);
        d.collector("collector-export", &[p, s(&backup)], 0);
        let second = d.collect(2, 4, 40, 0);
        let h = second["source_head"].as_str().unwrap();
        d.collector("collector-check", &[p, head], 2);
        let v = d.collector("collector-check", &[p, h], 0);
        assert_eq!(v["signatures_reused"], 2);
        assert_eq!(v["signatures_verified"], 1);
        let retire = |code| d.collector("collector-retire", &[p, s(&backup), "--compact"], code);
        for name in ["checkpoint.sig", "records.gz", "checkpoint.json"] {
            archive::mutate(&backup.join("000000000001").join(name), || {
                retire(2);
            });
            assert!(raw.join("000000000002/capture.json").is_file());
            archive::mutate(&packs.join("000000000001").join(name), || {
                d.collector("collector-check", &[p, h], 2);
            });
        }
        for name in ["record.sig", "record.json", "capture.json"] {
            archive::mutate(&raw.join("000000000002").join(name), || {
                retire(2);
            });
        }
        d.collector("collector-retire", &[p, s(&packs), "--compact"], 2);
        assert_eq!(retire(0)["live_tail"], 1);
        assert!(raw.join("000000000003/capture.json").is_file());
        assert_eq!(retire(0)["reclaimed_records"], 0);
        // Interrupted cleanup can leave a subset of already retired files.
        d.collector("collector-restore", &[s(&backup), p, s(&restored)], 0);
        let partial = raw.join("000000000002");
        fs::create_dir(&partial).unwrap();
        fs::copy(
            restored.join("records/000000000002/record.sig"),
            partial.join("record.sig"),
        )
        .unwrap();
        archive::mutate(&partial.join("record.sig"), || {
            retire(2);
        });
        assert_eq!(retire(0)["reclaimed_records"], 1);
        archive::mutate(&hot.join("retired"), || {
            d.collector("collector-check", &[p, h], 2);
        });
        assert_eq!(d.collect(1, 1, 40, 0)["action"], "duplicate");
        d.collect(1, 2, 40, 2);
        assert_eq!(d.send(40)["sent"], 2);
        assert_eq!(d.send(40)["sent"], 0);
        assert_eq!(d.tick(40, 0)["queue"]["through"], 2);
        let g = d.guard(41);
        assert_eq!(g["delivery"]["confirmed"], 2);
        let first = d.seal("init");
        let b = d.collector("collector-seal", &[p, h], 0);
        let pin = b["checkpoint"].as_str().unwrap();
        d.collector("collector-export", &[pin, s(&backup2)], 0);
        d.collector("collector-retire", &[pin, s(&backup), "--compact"], 2);
        d.collector("collector-retire", &[pin, s(&backup2), "--compact"], 0);
        let held = d.base.join("held");
        for n in ["000000000001", "000000000002"] {
            fs::rename(packs.join(n), &held).unwrap();
            d.collector("collector-check", &[pin, h], 2);
            d.invoke("watch-guard", 42, 2);
            fs::rename(&held, packs.join(n)).unwrap();
        }
        d.collect(3, 5, 50, 0);
        assert_eq!(d.send(50)["sent"], 1);
        assert_eq!(d.tick(50, 0)["queue"]["through"], 3);
        assert_eq!(d.guard(51)["delivery"]["confirmed"], 3);
        let latest = d.seal(&first);
        fs::rename(&hot, &held).unwrap();
        fs::rename(
            d.base.join("collector/signing.key"),
            d.base.join("offline-key"),
        )
        .unwrap();
        assert_eq!(d.unpack(&latest, &d.base.join("history"), 0)["rounds"], 3);
        d.collector(
            "collector-restore",
            &[s(&backup2), p, s(&d.base.join("bad"))],
            2,
        );
        assert!(!d.base.join("bad").exists());
        let dest = d.base.join("valid");
        d.collector("collector-restore", &[s(&backup2), pin, s(&dest)], 0);
        fs::rename(&dest, &hot).unwrap();
        d.collector("collector-check", &[pin, h, "--full"], 0);
        d.invoke("watch-guard", 52, 2);
    }
}

#[test]
#[ignore = "dedicated 32 MiB test disk only"]
fn disk_forecast() {
    use std::io::Write;
    let vol = archive::dedicated_volume();
    for kind in ["next", "rust"] {
        let d = Demo::window(
            kind,
            false,
            true,
            &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
            true,
            100000,
            Some(&vol),
        );
        d.invoke("collector-init", 6, 0);
        let a = d.guard(7);
        let mut hold = tempfile::tempfile_in(&vol).unwrap();
        let chunk = vec![99; 1024 * 1024];
        hold.write_all(&chunk).unwrap();
        hold.sync_all().unwrap();
        let b = d.guard(160);
        assert_eq!(b["capacity"][0]["seconds_to_empty"], Value::Null);
        hold.write_all(&chunk).unwrap();
        hold.sync_all().unwrap();
        let c = d.guard(320);
        let sample = &c["capacity"][0];
        eprintln!("{kind} forecast={sample}");
        assert_eq!(sample["level"], "forecast");
        assert_eq!(sample["changed"], true);
        assert!(
            sample["seconds_to_empty"].as_u64().unwrap()
                > sample["seconds_to_reserve"].as_u64().unwrap()
        );
        assert!(c["notification"].is_string());
        let same = d.guard(330);
        assert!(same["notification"].is_null());
        d.collector(
            "space-status",
            &[
                s(&d.anchor),
                a["guard_head"].as_str().unwrap(),
                &(d.start + 331).to_string(),
            ],
            2,
        );
        drop(hold);
        let recovered = d.guard(350);
        assert_eq!(recovered["capacity"][0]["level"], "normal");
        assert!(recovered["notification"].is_string());
        archive::mutate(&d.anchor.join("guards/000000000003/record.json"), || {
            d.collector(
                "space-status",
                &[
                    s(&d.anchor),
                    recovered["guard_head"].as_str().unwrap(),
                    &(d.start + 351).to_string(),
                ],
                2,
            );
        });
    }
}

#[test]
#[ignore = "requires local signed build fixtures"]
fn batch_retry() {
    for kind in ["next", "rust"] {
        let d = Demo::delivery(kind);
        let input = d.base.join("staged-batch");
        fs::create_dir(&input).unwrap();
        let zero = read(d.base.join("outbox/records/000000000001/record.json"));
        let init =
            digest(&fs::read(d.base.join("outbox/records/000000000001/record.json")).unwrap());
        assert_eq!(zero["planned"], 0);
        let batch = |head: &str, code| {
            d.collector(
                "collector-batch",
                &[
                    "init",
                    head,
                    "1",
                    "2",
                    s(&input),
                    &(d.start + 40).to_string(),
                ],
                code,
            )
        };
        fs::copy(
            d.base.join("input/ecs-1.json"),
            input.join("000000000001.json"),
        )
        .unwrap();
        batch(&init, 2);
        let first = d.collect(1, 1, 40, 0);
        assert_eq!(first["action"], "duplicate");
        let head = first["source_head"].as_str().unwrap();
        d.collector("collector-check", &["init", head], 0);
        fs::copy(
            d.base.join("input/ecs-4.json"),
            input.join("000000000002.json"),
        )
        .unwrap();
        batch(&init, 2);
        let done = batch(head, 0);
        assert_eq!(done["added"], 1);
        let latest = done["source_head"].as_str().unwrap();
        assert_eq!(batch(latest, 0)["added"], 0);
        fs::copy(
            d.base.join("input/ecs-2.json"),
            input.join("000000000001.json"),
        )
        .unwrap();
        batch(latest, 2);
        d.collector("collector-check", &["init", latest], 0);
    }
}
