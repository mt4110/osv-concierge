use super::*;
use std::time::Instant;
impl Demo {
    fn history(&self, cmd: &str, head: &str, code: i32) -> Value {
        run(&[cmd, s(&self.config), s(&self.anchor), head], code)
    }
    pub(super) fn seal(&self, head: &str) -> String {
        let v = self.history("history-seal", head, 0);
        assert_eq!(v["action"], "sealed");
        eprintln!(
            "generation={} records={} raw={} gzip={}",
            v["checkpoint"]["generation"],
            v["records_added"],
            v["checkpoint"]["raw_bytes"],
            v["checkpoint"]["compressed_bytes"]
        );
        v["archive_head"].as_str().unwrap().into()
    }
    pub(super) fn unpack(&self, head: &str, dest: &Path, code: i32) -> Value {
        run(
            &[
                "archive-restore",
                s(&self.config),
                s(&self.anchor.join("generations")),
                head,
                s(dest),
            ],
            code,
        )
    }
}
fn soak(kind: &str) {
    let start = Instant::now();
    let d = Demo::window(
        kind,
        false,
        true,
        &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
        true,
        1_000_000,
        None,
    );
    d.invoke("collector-init", 6, 0);
    let mut cap = read(d.base.join("input/ecs-1.json"));
    let mut head = String::from("init");
    let mut expected = 0;
    for seq in 1..=1024 {
        let at = 10 + seq * 600;
        cap["snapshots"][0]["at"] = json!(d.start + at);
        fs::write(
            d.base.join("input/ecs-9.json"),
            serde_json::to_vec(&cap).unwrap(),
        )
        .unwrap();
        d.collect(seq, 9, at, 0);
        if seq % 64 != 0 {
            continue;
        }
        assert_eq!(d.send(at)["sent"], 64);
        let r = d.tick(at, 0);
        assert_eq!(r["queue"]["through"], seq);
        assert_eq!(d.guard(at)["delivery"]["confirmed"], seq);
        if seq % 256 == 0 {
            head = d.seal(&head);
            let v = d.history("history-check", &head, 0);
            assert_eq!(v["rounds"], seq);
            assert_eq!(v["recorder_signatures_verified"], 0);
            expected = v["recorder_signatures_reused"].as_u64().unwrap();
            eprintln!("{kind} progress={seq} elapsed={:?}", start.elapsed());
        }
    }
    let mut samples = [vec![], vec![]];
    for i in 0..11 {
        for j in [i % 2, 1 - i % 2] {
            let mut args = vec!["history-check", s(&d.config), s(&d.anchor), &head];
            if j == 1 {
                args.push("--full");
            }
            let t = Instant::now();
            let r = run(&args, 0);
            samples[j].push(t.elapsed().as_micros());
            assert_eq!(r["rounds"], 1024);
            assert_eq!(
                r[if j == 0 {
                    "recorder_signatures_reused"
                } else {
                    "recorder_signatures_verified"
                }],
                expected
            );
        }
    }
    for v in &mut samples {
        v.sort();
    }
    let restored = d.unpack(&head, &d.base.join("restored"), 0);
    assert_eq!(restored["rounds"], 1024);
    eprintln!(
        "{kind} 1024 observations, 16 segments, 4 generations, signatures={expected} times_us(incremental,full)={samples:?}, elapsed={:?}",
        start.elapsed()
    );
}
#[test]
#[ignore = "1024 real signed observations + offline scans, simulated 10-minute intervals"]
fn soak_next() {
    soak("next")
}
#[test]
#[ignore = "1024 real signed observations + offline scans, simulated 10-minute intervals"]
fn soak_rust() {
    soak("rust")
}

// Use only a newly created, disposable 32 MiB test volume.
// The anonymous reservation is released by closing its descriptor.
pub(super) fn dedicated_volume() -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    let vol = PathBuf::from(env::var_os("CONCIERGE_TEST_ARCHIVE_VOLUME").unwrap())
        .canonicalize()
        .unwrap();
    assert_ne!(env::temp_dir().canonicalize().unwrap(), vol);
    let dev = fs::metadata(&vol).unwrap().dev();
    for p in [vol.parent().unwrap(), Path::new("."), Path::new("/")] {
        assert_ne!(fs::metadata(p).unwrap().dev(), dev);
    }
    assert!(
        vol.parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("concierge-space.")
    );
    vol
}
#[test]
#[ignore = "requires dedicated empty 32 MiB test volume and signed fixtures"]
fn disk_full_retry() {
    use std::io::Write;
    let vol = dedicated_volume();
    for kind in ["next", "rust"] {
        let d = Demo::window(
            kind,
            false,
            true,
            &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
            true,
            90,
            Some(&vol),
        );
        d.invoke("collector-init", 6, 0);
        let head = d.seal("init");
        let mut input = fs::read(d.base.join("input/ecs-1.json")).unwrap();
        // Valid JSON whitespace with enough entropy to exhaust a partially
        // free image even after compression.
        let mut x = 1u32;
        input.extend((0..2_000_000).map(|_| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            if x >> 31 == 0 { b' ' } else { b'\t' }
        }));
        fs::write(d.base.join("input/ecs-9.json"), input).unwrap();
        let collected = d.collect(1, 9, 10, 0);
        let h = collected["source_head"].as_str().unwrap();
        let seal = run(&["collector-seal", s(&d.config), "init", h], 0);
        let p = seal["checkpoint"].as_str().unwrap();
        let backup = d.base.join("backup");
        run(&["collector-export", s(&d.config), p, s(&backup)], 0);
        let guard = d.guard(10);
        let g = guard["guard_head"].as_str().unwrap();
        let space = || {
            run(
                &[
                    "space-status",
                    s(&d.config),
                    s(&d.anchor),
                    g,
                    &(d.start + 10).to_string(),
                ],
                0,
            )
        };
        assert_eq!(space()["capacity"][0]["level"], "normal");
        d.send(10);
        let output = d.base.join("snapshot");
        let mut room = tempfile::tempfile_in(&vol).unwrap();
        room.write_all(&vec![7; 192 * 1024]).unwrap();
        room.sync_all().unwrap();
        let mut reserve = tempfile::tempfile_in(&vol).unwrap();
        let mut full = false;
        for block in [65536, 4096] {
            let data = vec![1; block];
            for _ in 0..(36 * 1024 * 1024 / block) {
                if let Err(e) = reserve.write_all(&data) {
                    assert_eq!(e.kind(), std::io::ErrorKind::StorageFull);
                    full = true;
                    break;
                }
            }
            assert!(full, "expected a small test image");
        }
        let fails = |args: &[&str]| {
            let out = Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
                .args(args)
                .output()
                .unwrap();
            let msg = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{msg}");
            assert!(msg.contains("os error 28"), "{msg}");
            eprintln!("{kind} {}: {}", args[0], msg.trim());
        };
        assert_eq!(space()["capacity"][0]["level"], "low");
        fails(&["collector-retire", s(&d.config), p, s(&backup), "--compact"]);
        assert!(
            d.base
                .join("outbox/records/000000000002/capture.json")
                .is_file()
        );
        fails(&["collector-restore", s(&d.config), s(&backup), p, s(&output)]);
        assert!(!output.exists());
        fails(&["history-seal", s(&d.config), s(&d.anchor), &head]);
        assert!(!d.anchor.join("generations/000000000002").exists());
        fails(&[
            "archive-restore",
            s(&d.config),
            s(&d.anchor.join("generations")),
            &head,
            s(&output),
        ]);
        assert!(!output.exists());
        fails(&[
            "collector-beat",
            s(&d.config),
            "2",
            &(d.start + 11).to_string(),
        ]);
        fails(&[
            "watch-once",
            s(&d.config),
            s(&d.anchor),
            &(d.start + 10).to_string(),
        ]);
        assert_eq!(d.status(0)["queue"]["through"], 0);
        // Permit directory creation, then fail during compressed data output.
        drop(room);
        fails(&["history-seal", s(&d.config), s(&d.anchor), &head]);
        assert!(!d.anchor.join("generations/000000000002").exists());
        drop(reserve);
        assert_eq!(space()["capacity"][0]["level"], "normal");
        run(
            &["collector-retire", s(&d.config), p, s(&backup), "--compact"],
            0,
        );
        run(
            &[
                "collector-restore",
                s(&d.config),
                s(&backup),
                p,
                s(&d.base.join("copy")),
            ],
            0,
        );
        d.history("history-check", &head, 0);
        assert_eq!(d.beat(2, 11, 0)["action"], "heartbeat");
        assert_eq!(d.tick(11, 0)["queue"]["through"], 1);
        assert_eq!(d.send(12)["sent"], 0);
        assert_eq!(d.guard(12)["delivery"]["confirmed"], 1);
        let new = d.seal(&head);
        assert_eq!(d.unpack(&new, &output, 0)["generations"], 2);
        assert_eq!(d.history("history-seal", &new, 0)["action"], "unchanged");
    }
}

pub(super) fn mutate(path: &Path, check: impl FnOnce()) {
    let before = fs::read(path).unwrap();
    let mut altered = before.clone();
    let n = altered.len() / 2;
    altered[n] ^= 1;
    fs::write(path, altered).unwrap();
    check();
    fs::write(path, before).unwrap();
}

#[test]
#[ignore = "signed Next.js and Rust evidence, two generations and offline recovery"]
fn rotated_history() {
    for kind in ["next", "rust"] {
        let d = Demo::delivery(kind);
        d.collect(1, 1, 10, 0);
        d.send(10);
        d.tick(10, 0);
        d.guard(10);
        let first = d.seal("init");
        assert_eq!(d.history("history-seal", &first, 0)["action"], "unchanged");
        d.history("history-seal", "init", 2);
        d.collect(2, 4, 40, 0);
        d.send(40);
        let fixed = d.tick(40, 0);
        assert_eq!(
            d.notice(&fixed)["events"][0]["current"]["state"],
            "resolved"
        );
        d.recover(&fixed, true);
        d.guard(40);
        let partial = d.history("history-check", &first, 0);
        assert_eq!(partial["recorder_signatures_reused"], 5);
        assert_eq!(partial["recorder_signatures_verified"], 4);
        let second = d.seal(&first);
        let base = d.anchor.join("generations");
        let first_dir = base.join("000000000001");
        let second_dir = base.join("000000000002");
        let read_only =
            |cmd: &str, head: &str, code| run(&[cmd, s(&d.config), s(&base), head], code);
        let listing = read_only("archive-list", &second, 0);
        assert_eq!(
            listing["generations"][1]["from"],
            listing["generations"][0]["through"]
        );
        assert_eq!(listing["generations"][1]["previous"], first);
        d.history("history-check", &first, 2);
        read_only("archive-verify", &first, 2);
        let temp = d.base.join("prior");
        let old = run(
            &[
                "archive-restore",
                s(&d.config),
                s(&base),
                &second,
                s(&temp),
                "--generation",
                "1",
            ],
            0,
        );
        assert_eq!(old["archive_head"], first);
        assert_eq!(old["rounds"], 1);
        d.unpack(&second, &temp, 2);
        let current = d.base.join("current");
        let check = || {
            d.history("history-check", &second, 2);
        };
        for name in [
            "index.bin",
            "history.gz",
            "checkpoint.json",
            "checkpoint.sig",
        ] {
            mutate(&first_dir.join(name), || {
                check();
                d.unpack(&second, &current, 2);
                assert!(!current.exists());
            });
        }
        for path in [
            d.base.join("journal/000000000001/report.json"),
            d.base.join("journal/000000000001/segment.sig"),
            d.base.join("db/000000000001/database.zip"),
            d.base.join("outbox/records/000000000002/capture.json"),
            d.anchor.join("inbox/000000000001/capture.json"),
            d.anchor.join("inbox/000000000001/entry.sig"),
            d.anchor.join("records/000000000002/notification.json"),
            d.anchor.join("records/000000000002/receipt.sig"),
            d.anchor.join("guards/000000000001/record.sig"),
        ] {
            mutate(&path, check);
        }
        let held = d.base.join("held");
        fs::rename(&first_dir, &held).unwrap();
        check();
        fs::rename(&held, &first_dir).unwrap();
        d.collect(3, 5, 50, 0);
        d.send(50);
        let back = d.tick(50, 0);
        assert_eq!(d.notice(&back)["events"][0]["current"]["state"], "reopened");
        fs::rename(&second_dir, &held).unwrap();
        d.status(2);
        check();
        fs::rename(&held, &second_dir).unwrap();
        let live = d.history("history-check", &second, 0);
        assert_eq!(live["rounds"], 3);
        // Offline recovery cannot depend on the live journal or either secret.
        for dir in ["db", "journal", "outbox"] {
            fs::rename(d.base.join(dir), d.base.join(format!("held-{dir}"))).unwrap();
        }
        for dir in ["recorder", "collector"] {
            fs::rename(
                d.base.join(dir).join("signing.key"),
                d.base.join(format!("held-{dir}")),
            )
            .unwrap();
        }
        assert_eq!(read_only("archive-verify", &second, 0)["rounds"], 2);
        let restored = d.unpack(&second, &current, 0);
        assert_eq!(restored["rounds"], 2);
        assert_eq!(restored["journal_head"], fixed["journal_head"]);
        assert_eq!(
            fs::read(current.join("journal/000000000002/report.json")).unwrap(),
            fs::read(d.base.join("held-journal/000000000002/report.json")).unwrap()
        );
        assert!(
            current
                .join("anchor/generations/000000000002/checkpoint.sig")
                .is_file()
        );
    }
}
