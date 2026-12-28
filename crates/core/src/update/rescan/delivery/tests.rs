use super::*;
use crate::digest::digest;
use alloc::vec;

fn policy() -> Policy {
    Policy {
        outbox: "/out".into(),
        capacity: None,
        collector_key: "/k".into(),
        collector_public: "/p".into(),
        collector_timeout: 6,
        monitor_timeout: 8,
        delivery_timeout: 4,
    }
}
fn row(n: u64, at: u64, planned: u64, observation: Option<u64>) -> Pulse {
    Pulse {
        schema: 1,
        config: "demo".into(),
        previous: "previous".into(),
        number: n,
        at,
        planned,
        service: "app".into(),
        floor: 10,
        item: observation.map(|sequence| Item {
            sequence,
            observed: 10 + sequence,
            sha256: digest(&sequence.to_be_bytes()),
        }),
    }
}
fn append(s: &mut Source, r: Pulse) -> Result<(), String> {
    let n = r.number;
    s.accept(r, "demo", "previous", n)
}
fn start() -> Source {
    let mut s = Source::default();
    append(&mut s, row(1, 10, 0, None)).unwrap();
    s
}
#[test]
fn fresh_beats_do_not_postpone_delivery() {
    let mut s = start();
    append(&mut s, row(2, 11, 1, None)).unwrap();
    append(&mut s, row(3, 14, 999_999_999_999, None)).unwrap();
    let check = |t| s.assess(&policy(), 0, 0, 14, t).unwrap().alerts;
    assert!(check(14).is_empty());
    assert_eq!(check(15), [Alert::SourceMissing]);
    append(&mut s, row(4, 16, 999_999_999_999, Some(1))).unwrap();
    assert_eq!(
        s.assess(&policy(), 0, 0, 16, 16).unwrap().alerts,
        [Alert::Undelivered]
    );
    assert_eq!(
        s.assess(&policy(), 1, 0, 16, 18).unwrap().alerts,
        [Alert::SourceMissing, Alert::Unconfirmed]
    );
    assert_eq!(
        s.assess(&policy(), 1, 1, 16, 18).unwrap().alerts,
        [Alert::SourceMissing]
    );
}
#[test]
fn heartbeat_deadlines_are_independent() {
    let mut s = start();
    let p = policy();
    assert!(p.valid(7) && !p.valid(8));
    assert_eq!(
        s.assess(&p, 0, 0, 0, 16).unwrap().alerts,
        [Alert::CollectorStopped]
    );
    assert_eq!(
        s.assess(&p, 0, 0, 0, 18).unwrap().alerts,
        vec![Alert::CollectorStopped, Alert::MonitorStopped]
    );
    append(&mut s, row(2, 18, 0, None)).unwrap();
    assert_eq!(
        s.assess(&p, 0, 0, 0, 18).unwrap().alerts,
        [Alert::MonitorStopped]
    );
    assert!(s.assess(&p, 0, 0, 18, 18).unwrap().alerts.is_empty());
    assert!(s.assess(&p, 0, 0, 17, 17).is_err());
    assert!(s.assess(&p, 0, 0, 20, 19).is_err());
}
#[test]
fn reject_impossible_claims() {
    let mut s = start();
    append(&mut s, row(2, 15, 3, None)).unwrap();
    for bad in [
        row(3, 15, 2, None),
        row(3, 14, 3, None),
        row(3, 15, 3, Some(2)),
        row(3, 15, u64::MAX, None),
    ] {
        assert!(append(&mut s, bad).is_err());
    }
    append(&mut s, row(3, 16, 3, Some(1))).unwrap();
    assert!(s.assess(&policy(), 0, 1, 16, 16).is_err());
    assert!(s.assess(&policy(), 2, 1, 16, 16).is_err());
}
