use super::*;
use std::{
    os::unix::fs::MetadataExt,
    process::{Child, Stdio},
    time::{Duration, Instant},
};

fn allocated(path: &Path) -> u64 {
    let m = fs::symlink_metadata(path).unwrap();
    m.blocks() * 512
        + if m.is_dir() {
            fs::read_dir(path)
                .unwrap()
                .map(|e| allocated(&e.unwrap().path()))
                .sum()
        } else {
            0
        }
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn update(d: &Demo, kind: &str, n: u64, time: u64, prev: &str, file: &str) -> Value {
    let pin = signed_until(&d.base, kind, n, d.start + time, prev, file, d.start + 1000);
    run(
        &[
            "watch-update",
            s(&d.config),
            s(&d.anchor),
            s(&d.base.join(format!("bundle-{n}"))),
            &pin,
            &(d.start + time).to_string(),
        ],
        0,
    )
}
fn exercise(kind: &str) {
    let d = Demo::window(
        kind,
        false,
        true,
        &env::var("CONCIERGE_TEST_SOCKET").unwrap(),
        true,
        1000,
        None,
    );
    let init = d.invoke("collector-init", 6, 0);
    let src_head = init["source_head"].as_str().unwrap();
    let packed = run(&["collector-seal", s(&d.config), "init", src_head], 0);
    let inputs = d.base.join("bulk");
    fs::create_dir(&inputs).unwrap();
    let mut cap = read(d.base.join("input/ecs-1.json"));
    for n in 1..=130 {
        cap["snapshots"][0]["at"] = json!(d.start + 10 + n);
        let mut bytes = serde_json::to_vec(&cap).unwrap();
        bytes.extend(std::iter::repeat_n(b' ', 16 * 1024));
        fs::write(inputs.join(format!("{n:012}.json")), bytes).unwrap();
    }
    run(
        &[
            "collector-ingest",
            s(&d.config),
            packed["checkpoint"].as_str().unwrap(),
            src_head,
            "1",
            "130",
            s(&inputs),
            &(d.start + 150).to_string(),
        ],
        0,
    );
    assert_eq!(d.send(150)["sent"], 64);
    assert_eq!(d.tick(150, 0)["queue"]["through"], 64);
    let first = d.seal("init");
    let second_db = update(&d, kind, 2, 153, &d.db, "later.zip");
    assert_eq!(d.send(154)["sent"], 64);
    assert_eq!(d.tick(156, 0)["queue"]["through"], 128);
    assert_eq!(d.send(158)["sent"], 2);
    let second = d.seal(&first);
    let gens = d.anchor.join("generations");
    let copy = d.base.join("backup");
    let db = d.base.join("db");
    let log = d.base.join("journal");
    let inbox = d.anchor.join("inbox");
    let old_db = db.join("000000000001/database.zip");
    let old_report = log.join("000000000001/report.json");
    let old_capture = inbox.join("000000000001/capture.json");
    let marker = d.anchor.join("retired");
    let oldest = [&old_db, &old_report, &old_capture];
    let old_content = oldest.map(|v| fs::read(v).unwrap());
    let usage = || {
        [&db, &log, &inbox, &gens]
            .into_iter()
            .map(|v| allocated(v))
            .sum::<u64>()
    };

    run(
        &["archive-export", s(&d.config), s(&gens), &second, s(&copy)],
        0,
    );
    let backup = allocated(&copy);
    let before = usage();
    let args = [
        "archive-retire",
        s(&d.config),
        s(&d.anchor),
        &second,
        s(&copy),
        "--compact",
    ];
    run(
        &[
            "archive-retire",
            s(&d.config),
            s(&d.anchor),
            &first,
            s(&copy),
            "--compact",
        ],
        2,
    );
    archive::mutate(&copy.join("000000000001/history.gz"), || {
        run(&args, 2);
    });
    assert!(oldest.iter().all(|v| v.exists()));
    assert!(!marker.exists());

    let mut reclaim = Running(
        Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    while old_db.exists() {
        assert!(start.elapsed() < Duration::from_secs(20));
        assert!(reclaim.0.try_wait().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(2));
    }
    let cleanup_pid = reclaim.0.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-STOP", &cleanup_pid])
            .status()
            .unwrap()
            .success()
    );
    assert!(marker.exists());
    assert!(
        inbox.join("000000000128/capture.json").exists(),
        "must stop during cleanup"
    );
    assert!(
        inbox.join("000000000129/capture.json").exists(),
        "unconfirmed capture"
    );
    let during = d.tick(160, 0);
    assert_eq!(during["queue"]["through"], 130);
    assert_eq!(during["action"], "scanned");
    assert_eq!(d.guard(160)["delivery"]["confirmed"], 130);
    reclaim.0.kill().unwrap();
    assert!(reclaim.0.wait().unwrap().code().is_none());
    d.recover(&during, true);

    let result = run(&args, 0);
    assert_eq!(result["cutoffs"], json!([1, 2, 0, 129, 0, 0]));
    assert!(result["reclaimed_files"].as_u64().unwrap() > 0);
    assert_eq!(run(&args, 0)["reclaimed_files"], 0);
    assert!(oldest.iter().all(|v| !v.exists()));
    let after = usage();
    assert!(after + backup < before, "{before} vs {after} + {backup}");
    let current = run(
        &[
            "history-check",
            s(&d.config),
            s(&d.anchor),
            &second,
            "--full",
        ],
        0,
    );
    assert_eq!(current["rounds"], 130);
    let snapshot = d.base.join("restored");
    let restored = run(
        &[
            "archive-restore",
            s(&d.config),
            s(&copy),
            &second,
            s(&snapshot),
        ],
        0,
    );
    assert_eq!(restored["rounds"], 128);
    for (name, expected) in [
        "db/000000000001/database.zip",
        "journal/000000000001/report.json",
        "anchor/inbox/000000000001/capture.json",
    ]
    .into_iter()
    .zip(old_content)
    {
        assert_eq!(fs::read(snapshot.join(name)).unwrap(), expected);
    }
    // Both the primary archive and the retirement marker remain mandatory.
    for name in [
        &gens.join("000000000002/history.gz"),
        &marker,
        &db.join("000000000001/release.sig"),
        &log.join("000000000001/segment.sig"),
        &inbox.join("000000000001/entry.sig"),
    ] {
        archive::mutate(name, || {
            d.status(2);
        });
    }
    let held = d.base.join("held");
    fs::rename(&marker, &held).unwrap();
    d.status(2);
    fs::rename(&held, &marker).unwrap();
    let generation = gens.join("000000000002");
    fs::rename(&generation, &held).unwrap();
    d.status(2);
    fs::rename(&held, &generation).unwrap();
    // Restore only the compressed generation catalog. Live metadata, the
    // retirement marker and newer observations stay where they are.
    fs::rename(&gens, &held).unwrap();
    d.status(2);
    run(
        &["archive-export", s(&d.config), s(&copy), &second, s(&gens)],
        0,
    );
    assert_eq!(d.status(0)["queue"]["through"], 130);

    let later = d.base.join("input/later.zip");
    let mut zip = fs::read(later).unwrap();
    let end = zip.len() - 22;
    assert_eq!(&zip[end..end + 4], b"PK\x05\x06");
    let comment = b"new synthetic release";
    zip[end + 20..end + 22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
    zip.extend(comment);
    fs::write(d.base.join("input/third.zip"), zip).unwrap();
    let third_db = update(
        &d,
        kind,
        3,
        164,
        second_db["database_head"].as_str().unwrap(),
        "third.zip",
    );
    assert_eq!(third_db["action"], "database_updated");
    let mut next = read(d.base.join("input/ecs-1.json"));
    next["snapshots"][0]["at"] = json!(d.start + 165);
    fs::write(
        d.base.join("input/ecs-9.json"),
        serde_json::to_vec(&next).unwrap(),
    )
    .unwrap();
    d.collect(131, 9, 165, 0);
    assert_eq!(d.send(165)["sent"], 1);
    assert_eq!(d.tick(166, 0)["queue"]["through"], 131);
    assert_eq!(d.send(167)["sent"], 0);
    let third = d.seal(&second);
    let v = run(
        &[
            "history-check",
            s(&d.config),
            s(&d.anchor),
            &third,
            "--full",
        ],
        0,
    );
    assert_eq!(v["rounds"], 131);
    eprintln!(
        "{kind} allocated_before={before} live_after={after} backup={backup} observations=131 interrupted_after_database=true"
    );
}

#[test]
#[ignore = "signed Next.js and Rust fixtures, local Docker runner"]
fn continue_after_interrupted_retirement() {
    for kind in ["next", "rust"] {
        exercise(kind);
    }
}
