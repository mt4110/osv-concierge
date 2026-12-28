use super::*;
use std::{
    process::{Child, Stdio},
    time::{Duration, Instant},
};

pub(super) struct Media {
    dir: tempfile::TempDir,
    mounted: bool,
}
impl Media {
    pub(super) fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("concierge-media-")
            .tempdir()
            .unwrap();
        let media = Self {
            dir,
            mounted: false,
        };
        for name in ["primary", "wrong"] {
            let path = media.image(name);
            hdi(&[
                "create",
                "-size",
                "32m",
                "-fs",
                "HFS+",
                "-volname",
                "ConciergeMediaQA",
                s(&path),
            ]);
        }
        media
    }
    pub(super) fn mountpoint(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join("volume")
    }
    fn image(&self, name: &str) -> PathBuf {
        self.dir.path().join(format!("{name}.dmg"))
    }
    pub(super) fn attach(&mut self, name: &str) {
        assert!(!self.mounted);
        hdi(&[
            "attach",
            "-nobrowse",
            "-noautoopen",
            "-mountpoint",
            s(&self.mountpoint()),
            s(&self.image(name)),
        ]);
        self.mounted = true;
    }
    pub(super) fn detach(&mut self) {
        assert!(self.mounted);
        hdi(&["detach", s(&self.mountpoint())]);
        self.mounted = false;
    }
}
impl Media {
    /// Only a disk image created and mounted by this test instance.
    pub(super) fn force_detach(&mut self) {
        use std::os::unix::fs::MetadataExt;
        assert!(self.mounted);
        let mount = self.mountpoint();
        assert_ne!(
            fs::metadata(&mount).unwrap().dev(),
            fs::metadata(mount.parent().unwrap()).unwrap().dev()
        );
        hdi(&["detach", "-force", s(&mount)]);
        self.mounted = false;
    }
}
impl Drop for Media {
    fn drop(&mut self) {
        if self.mounted {
            let result = Command::new("hdiutil")
                .args(["detach", s(&self.mountpoint())])
                .output();
            if !matches!(result,Ok(r) if r.status.success()) {
                // Keep an attached test image intact if the test failed.
                let deferred = std::mem::replace(&mut self.dir, tempfile::tempdir().unwrap());
                eprintln!("test image retained at {:?}", deferred.keep());
            }
        }
    }
}
fn hdi(args: &[&str]) {
    let r = Command::new("hdiutil").args(args).output().unwrap();
    assert!(r.status.success(), "{args:?}: {r:?}");
}
struct Copier(Child);
impl Drop for Copier {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn head(v: &Value) -> &str {
    v["archive_head"].as_str().unwrap()
}
fn add(d: &Demo, seq: u64, at: u64) {
    let mut capture = read(d.base.join("input/ecs-1.json"));
    capture["snapshots"][0]["at"] = json!(d.start + at);
    fs::write(
        d.base.join("input/ecs-9.json"),
        serde_json::to_vec(&capture).unwrap(),
    )
    .unwrap();
    assert_eq!(d.collect(seq, 9, at, 0)["stored"], seq);
    assert_eq!(d.send(at)["sent"], 1);
    assert_eq!(d.tick(at, 0)["queue"]["through"], seq);
}
fn maintenance(d: &Demo, policy: &Path, local: &str, remote: &str, t: &str) -> [String; 7] {
    [
        "archive-maintain".into(),
        s(&d.config).into(),
        s(&d.anchor).into(),
        s(policy).into(),
        local.into(),
        remote.into(),
        t.into(),
    ]
}
fn cycle(
    d: &Demo,
    policy: &Path,
    local: &str,
    remote: &str,
    secs: u64,
    compact: bool,
    code: i32,
) -> Value {
    let mut args = maintenance(d, policy, local, remote, &(d.start + secs).to_string()).to_vec();
    if compact {
        args.push("--compact".into())
    }
    run(&args.iter().map(String::as_str).collect::<Vec<_>>(), code)
}
fn stop_in_staging(args: &[String], pending: &Path) {
    let mut child = Copier(
        Command::new(env!("CARGO_BIN_EXE_osv-concierge"))
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    loop {
        let ready = match fs::read_dir(pending) {
            Ok(mut entries) => entries.next().is_some(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => panic!("cannot inspect test staging: {e}"),
        };
        if ready {
            child.0.kill().unwrap();
            break;
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "publication completed before the interruption point"
        );
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(child.0.wait().unwrap().code().is_none());
}

fn exercise(kind: &str) {
    let d = Demo::delivery(kind);
    let mut media = Media::new();
    let mount = media.mountpoint();
    media.attach("primary");
    let init = run(
        &["archive-media-init", s(&d.config), s(&d.anchor), s(&mount)],
        0,
    );
    let settings = d.base.join("policy.json");
    let mut policy = json!({"schema":1,"mount":mount,"media_pin":init["media_pin"],
        "free_watermark_bytes":1u64<<60,"staging_reserve_bytes":1048576,
        "max_unsealed_seconds":20,"max_unsealed_records":1000,"hot_seconds":25,"archive_min_seconds":50});
    let save = |policy: &Value| fs::write(&settings, serde_json::to_vec(policy).unwrap()).unwrap();
    save(&policy);
    add(&d, 1, 10);
    let first = cycle(&d, &settings, "init", "init", 10, false, 0);
    let h1 = head(&first);
    assert_eq!(first["local"]["reason"], "capacity");
    assert_eq!(first["backup"]["generations_added"], 1);
    assert_eq!(first["media_head"], h1);
    let adopted = cycle(&d, &settings, "init", "init", 11, false, 0);
    assert_eq!(adopted["local"]["state"], "recovered");
    assert_eq!(head(&adopted), h1);
    assert_eq!(adopted["backup"]["generations_added"], 0);
    cycle(&d, &settings, h1, h1, 9, false, 2);

    let component = fs::read_dir(&mount)
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("osv-concierge-")
        })
        .unwrap()
        .file_name();
    let mirrored = mount.join(&component);
    let pending = mirrored.join("pending");
    let mirror = mirrored.join("generations");
    media.detach();
    // A normal directory at the same path cannot receive backup writes.
    fs::create_dir_all(&mount).unwrap();
    add(&d, 2, 18);
    policy["free_watermark_bytes"] = json!(2 * 1024 * 1024);
    save(&policy);
    let waiting = cycle(&d, &settings, h1, h1, 19, true, 0);
    assert_eq!(waiting["local"]["state"], "waiting");
    assert_eq!(waiting["backup"]["state"], "offline");
    assert!(!mirrored.exists());
    policy["staging_reserve_bytes"] = json!(1u64 << 60);
    policy["free_watermark_bytes"] = json!((1u64 << 60) + 1);
    save(&policy);
    assert_eq!(
        cycle(&d, &settings, h1, h1, 40, false, 0)["local"]["state"],
        "deferred_capacity"
    );
    policy["staging_reserve_bytes"] = json!(1048576);
    policy["free_watermark_bytes"] = json!(2 * 1024 * 1024);
    save(&policy);
    let local_stage = d.anchor.join("archive-staging");
    stop_in_staging(
        &maintenance(&d, &settings, h1, h1, &(d.start + 40).to_string()),
        &local_stage,
    );
    assert!(!d.anchor.join("generations/000000000002").exists());
    assert_eq!(d.status(0)["queue"]["through"], 2);
    let second = cycle(&d, &settings, h1, h1, 40, true, 0);
    assert_eq!(fs::read_dir(local_stage).unwrap().count(), 0);
    let h2 = head(&second);
    assert_eq!(second["local"]["reason"], "age");
    assert_eq!(second["backup"]["state"], "offline");
    assert_eq!(second["media_head"], h1);
    assert_eq!(second["retention"]["hot_eligible_generation"], 1);
    assert!(d.anchor.join("inbox/000000000001/capture.json").is_file());
    assert_eq!(
        cycle(&d, &settings, h1, h1, 41, true, 0)["local"]["state"],
        "recovered"
    );
    add(&d, 3, 44);
    let third = cycle(&d, &settings, h2, h1, 60, false, 0);
    let h3 = head(&third);
    assert_eq!(third["local"]["state"], "sealed");
    assert_eq!(third["backup"]["state"], "offline");
    cycle(&d, &settings, h1, h1, 61, false, 2);

    media.attach("wrong");
    run(
        &["archive-media-init", s(&d.config), s(&d.anchor), s(&mount)],
        0,
    );
    let foreign = cycle(&d, &settings, h3, h1, 61, true, 0);
    assert_eq!(foreign["backup"]["state"], "blocked");
    assert_eq!(foreign["media_head"], h1);
    assert_eq!(fs::read_dir(&mirror).unwrap().count(), 0);
    media.detach();
    media.attach("primary");

    let old = mirror.join("000000000001");
    let parked = mirrored.join("parked");
    fs::rename(&old, &parked).unwrap();
    let rollback = cycle(&d, &settings, h3, h1, 61, true, 0);
    assert_eq!(rollback["backup"]["state"], "blocked");
    assert_eq!(fs::read_dir(&mirror).unwrap().count(), 0);
    fs::rename(&parked, &old).unwrap();
    archive::mutate(&old.join("history.gz"), || {
        assert_eq!(
            cycle(&d, &settings, h3, h1, 61, true, 0)["backup"]["state"],
            "blocked"
        );
    });

    let args = maintenance(&d, &settings, h3, h1, &(d.start + 62).to_string());
    stop_in_staging(&args, &pending);
    media.detach();
    // The already sealed local archive is still usable.
    assert_eq!(d.status(0)["queue"]["through"], 3);
    media.attach("primary");

    // Reconnection without enough reserve does not expand the published prefix.
    policy["staging_reserve_bytes"] = json!(48 * 1024 * 1024);
    policy["free_watermark_bytes"] = json!(49 * 1024 * 1024);
    save(&policy);
    let space = cycle(&d, &settings, h3, h1, 63, false, 0);
    assert_eq!(space["backup"]["state"], "blocked");
    assert_eq!(space["media_head"], h1);
    policy["staging_reserve_bytes"] = json!(1048576);
    policy["free_watermark_bytes"] = json!(2 * 1024 * 1024);
    save(&policy);
    let synced = cycle(&d, &settings, h3, h1, 80, true, 0);
    assert_eq!(synced["backup"]["state"], "synced", "{synced}");
    assert_eq!(synced["backup"]["generations_added"], 2);
    assert_eq!(synced["backup"]["abandoned_stages"], 1);
    assert_eq!(synced["media_head"], h3);
    assert_eq!(synced["retention"]["hot_eligible_generation"], 2);
    assert_eq!(
        synced["retention"]["minimum_archive_age_elapsed_through"],
        1
    );
    assert_eq!(synced["compaction"]["action"], "retired", "{synced}");
    assert!(!d.anchor.join("inbox/000000000001/capture.json").exists());
    assert!(d.anchor.join("inbox/000000000003/capture.json").is_file());
    assert_eq!(
        run(&["archive-verify", s(&d.config), s(&mirror), h3], 0)["rounds"],
        3
    );
    assert_eq!(
        cycle(&d, &settings, h3, h3, 81, true, 0)["compaction"]["reclaimed_files"],
        0
    );
    media.detach();
    add(&d, 4, 84);
    assert_eq!(
        run(
            &["history-check", s(&d.config), s(&d.anchor), h3, "--full"],
            0
        )["rounds"],
        4
    );
    eprintln!(
        "{kind}: capacity and age generations, wrong medium and rollback rejected, copy killed/remounted, three generations verified, observation 4 verified while disconnected"
    );
}
#[test]
#[ignore = "creates and mounts new disposable macOS disk images, uses local signed container fixtures"]
fn detachable_archive_medium() {
    for kind in ["next", "rust"] {
        exercise(kind);
    }
}
