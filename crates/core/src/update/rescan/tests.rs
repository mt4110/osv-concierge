use super::*;
use crate::osv::{Finding, Package};
use alloc::{format, vec};
use serde_json::{Value, json};

fn pair(a: bool, b: bool) -> [Inventory; 2] {
    [a, b].map(|v| {
        let mut inv = Inventory::default();
        if v {
            inv.findings.insert(Finding {
                package: Package {
                    ecosystem: "npm".into(),
                    name: "demo".into(),
                    version: "1.2.3".into(),
                },
                id: "DEMO-A".into(),
            });
        }
        inv
    })
}
fn check(
    t: &mut Tracker,
    inv: &[Inventory; 2],
    tasks: [usize; 2],
    fresh: bool,
    complete: bool,
) -> (String, Status) {
    let (issues, status) = t.advance(inv, tasks, fresh, complete).unwrap();
    (json!(issues)[0]["state"].as_str().unwrap().into(), status)
}

#[test]
fn only_confirmed_rollout_closes_and_reappearance_is_an_event() {
    let inv = pair(true, false);
    let mut t = Tracker::new(&inv);
    for (tasks, fresh, complete, state, status) in [
        ([1, 1], true, true, "new", Status::Affected),
        ([1, 0], true, false, "continuing", Status::Affected),
        ([0, 2], false, true, "unknown", Status::Unknown),
        ([0, 1], true, false, "unknown", Status::Unknown),
        ([1, 1], true, true, "continuing", Status::Affected),
        ([0, 2], true, true, "resolved", Status::Clear),
        ([0, 2], true, true, "clear", Status::Clear),
        ([1, 0], true, false, "reopened", Status::Affected),
        ([1, 0], true, true, "continuing", Status::Affected),
    ] {
        assert_eq!(
            check(&mut t, &inv, tasks, fresh, complete),
            (state.into(), status)
        );
    }
}

#[test]
fn db_loss_never_proves_a_fix_or_a_recurrence() {
    let inv = pair(true, false);
    let mut t = Tracker::new(&inv);
    check(&mut t, &inv, [1, 0], true, true);
    for tasks in [[1, 0], [0, 1]] {
        assert_eq!(
            check(&mut t, &pair(false, false), tasks, true, true).1,
            Status::Unknown
        );
    }
    assert_eq!(check(&mut t, &inv, [1, 0], true, true).0, "continuing");
    assert_eq!(
        check(&mut t, &pair(true, true), [0, 2], true, true).0,
        "continuing"
    );
    assert_eq!(check(&mut t, &inv, [0, 2], true, true).0, "unknown");
}

#[test]
fn unknown_manifests_and_zero_scale_never_clear() {
    let mut t = Tracker::default();
    assert_eq!(
        t.advance(&pair(false, false), [0, 0], true, false)
            .unwrap()
            .1,
        Status::Unknown
    );
    assert_eq!(
        t.advance(&pair(false, false), [0, 1], false, true)
            .unwrap()
            .1,
        Status::Unknown
    );
}

fn round(at: u64, db: u64, content: u8) -> Value {
    json!({"at":at,"capture":format!("c{at}.json"),"capture_sha256":digest(b"capture"),
        "database":"db.zip","database_at":db,"database_sha256":digest(&[content])})
}
#[test]
fn history_rejects_ambiguous_times_paths_and_database_rollback() {
    let parse = |rounds: Vec<Value>| {
        History::parse(
            &serde_json::to_vec(&json!({
                "schema":1,"as_of":30,"max_age":10,"max_database_age":5,"rounds":rounds
            }))
            .unwrap(),
            10,
        )
    };
    assert!(parse(vec![round(10, 10, 1), round(11, 10, 1), round(12, 11, 2)]).is_ok());
    for rounds in [
        vec![],
        vec![round(9, 8, 1)],
        vec![round(31, 10, 1)],
        vec![round(20, 21, 1)],
        vec![round(10, 10, 1), round(10, 10, 1)],
        vec![round(10, 10, 1), round(11, 10, 2)],
        vec![round(10, 10, 1), round(11, 11, 1)],
        vec![round(10, 10, 1), round(11, 11, 2), round(12, 12, 1)],
    ] {
        assert!(parse(rounds).is_err());
    }
    let mut unsafe_path = round(10, 10, 1);
    unsafe_path["database"] = json!("../db.zip");
    assert!(parse(vec![unsafe_path]).is_err());
}
