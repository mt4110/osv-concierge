use super::*;
use crate::guard::lifecycle::{Change, Detector};
use crate::guard::record;
use ed25519_dalek::SigningKey;
use std::os::unix::fs::symlink;

const DAY: u64 = 86400;
const NOW: u64 = 1_798_416_000;

struct Pair {
    _home: tempfile::TempDir,
    writer: Writer,
}

impl Pair {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let make = |dir: &str| {
            let path = base.path().join(dir);
            std::fs::create_dir(&path).unwrap();
            bundle(&path).unwrap()
        };
        let data = make("data");
        let pin = make("pin");
        let writer = Writer {
            _lock: lock(&data).unwrap(),
            data,
            pin,
        };
        Self {
            _home: base,
            writer,
        }
    }

    fn read(&self, now: u64) -> Result<Option<Active>> {
        read_pair(&self.writer.data, &self.writer.pin, now, false)
    }
    fn assert_active(&self, record: &Record) {
        let found = self.read(record.issued).unwrap().unwrap();
        assert_eq!(&found.record, record);
    }
}

fn sample(old: Option<&Record>, now: u64) -> (Active, Vec<u8>) {
    let key = SigningKey::from_bytes(&[19; 32]);
    let bytes = record::issue(&key, old, now, "all").unwrap();
    (
        Active {
            worktree: None,
            record: Record::decode(&bytes, now).unwrap(),
            source: PathBuf::from("/example"),
            seen: now,
        },
        bytes,
    )
}

#[test]
fn interrupts_before_and_after_atomic_pin_have_different_recovery() {
    for after in [false, true] {
        let pair = Pair::new();
        let w = &pair.writer;
        let (a, one) = sample(None, NOW);
        let (b, two) = sample(Some(&a.record), NOW + DAY);
        w.commit(None, &a, &one, &[]).unwrap();
        let fail = Error("test_aborted");
        assert_eq!(
            w.switch(Some(&a.record), &b, &two, &[], |published| {
                if published == after {
                    Err(fail)
                } else {
                    Ok(())
                }
            }),
            Err(fail)
        );
        let expected = if after { &b.record } else { &a.record };
        pair.assert_active(expected);
        // A committed pending record can be used without the supplier medium.
        w.commit(Some(expected), &b, &two, &[]).unwrap();
        pair.assert_active(&b.record);
        assert!(!exists(&w.data, "pending.json").unwrap());
    }
}

#[test]
fn interrupted_lifecycle_switch_uses_only_the_committed_stop() {
    for after in [false, true] {
        let pair = Pair::new();
        let (old, first) = sample(None, NOW);
        pair.writer.commit(None, &old, &first, &[]).unwrap();
        let issued = NOW + 1;
        let key = SigningKey::from_bytes(&[19; 32]);
        let bytes = record::issue_with(
            &key,
            Some(&old.record),
            issued,
            "lifecycle",
            Some(Change::Stop {
                detector: Detector::Zizmor,
                reason: "upstream_eol",
                at: None,
            }),
        )
        .unwrap();
        let next = Active {
            worktree: None,
            record: Record::decode(&bytes, issued).unwrap(),
            source: PathBuf::from("/offline-medium"),
            seen: issued,
        };
        assert_eq!(
            pair.writer
                .switch(Some(&old.record), &next, &bytes, &[], |published| {
                    if after == published {
                        Err(Error("test_aborted"))
                    } else {
                        Ok(())
                    }
                }),
            Err(Error("test_aborted"))
        );
        let current = pair.read(issued).unwrap().unwrap().record;
        assert_eq!(current.detector(Detector::Zizmor, issued).is_err(), after);
        assert!(current.detector(Detector::Opengrep, issued).is_ok());
    }
}

#[test]
fn independent_pins_detect_each_one_sided_rollback_and_clock_regression() {
    let pair = Pair::new();
    let w = &pair.writer;
    let (a, one) = sample(None, NOW);
    let (b, two) = sample(Some(&a.record), NOW + DAY);
    w.commit(None, &a, &one, &[]).unwrap();
    w.commit(Some(&a.record), &b, &two, &[]).unwrap();
    assert!(matches!(pair.read(NOW), Err(Error("clock_error"))));
    save(&w.data, "current.json", &one).unwrap();
    assert!(matches!(pair.read(b.seen), Err(ROLLBACK)));
    save(&w.data, "current.json", &two).unwrap();
    save(&w.pin, "head.json", &a.pin().unwrap()).unwrap();
    assert!(matches!(pair.read(b.seen), Err(ROLLBACK)));
}

#[test]
fn insufficient_space_and_conflicting_writers_do_not_change_a_valid_head() {
    let pair = Pair::new();
    let w = &pair.writer;
    let (a, one) = sample(None, NOW);
    w.commit(None, &a, &one, &[]).unwrap();
    assert_eq!(w.space(u64::MAX), Err(Error("guard_no_space")));
    assert!(matches!(lock(&w.data), Err(Error("guard_busy"))));
    let full = dir::io(std::io::ErrorKind::StorageFull.into());
    assert_eq!(
        dir::replace(&w.data, "current.json", Mode::RWXU, |out| {
            std::io::Write::write_all(out, b"partial").unwrap();
            Err(full)
        }),
        Err(Error("guard_no_space"))
    );
    pair.assert_active(&a.record);
    let (b, two) = sample(Some(&a.record), NOW + DAY);
    w.commit(Some(&a.record), &b, &two, &[]).unwrap();
    pair.assert_active(&b.record);
}

#[test]
fn symlink_in_staging_is_not_followed() {
    let pair = Pair::new();
    let root = pair._home.path();
    let outside = root.join("keep");
    std::fs::write(&outside, b"keep").unwrap();
    symlink(&outside, root.join("data/.writing")).unwrap();
    assert!(save(&pair.writer.data, "pending.json", b"new").is_err());
    assert_eq!(std::fs::read(outside).unwrap(), b"keep");
}

#[test]
fn expired_intermediate_generation_is_never_used_to_run_a_tool() {
    let pair = Pair::new();
    let w = &pair.writer;
    let (a, one) = sample(None, NOW);
    let (b, two) = sample(Some(&a.record), NOW + DAY);
    let (c, three) = sample(Some(&b.record), NOW + 62 * DAY);
    let bridge = serde_json::to_vec(&[read_json(&two).unwrap()]).unwrap();
    w.commit(None, &a, &one, &[]).unwrap();
    assert_eq!(w.commit(Some(&a.record), &c, &three, &[]), Err(ROLLBACK));
    assert_eq!(
        w.switch(Some(&a.record), &c, &three, &bridge, |after| if after {
            Err(INVALID)
        } else {
            Ok(())
        }),
        Err(INVALID)
    );
    pair.assert_active(&c.record);
    assert_eq!(
        b.record.check(Tool::Docker, c.seen),
        Err(Missing("approval_expired"))
    );
    assert!(c.record.check(Tool::Docker, c.seen).is_ok());
}
