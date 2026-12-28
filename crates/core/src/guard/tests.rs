use super::*;

fn task(file: usize) -> Key {
    Key {
        file,
        check: Check::Secret,
        input: [file as u8; 32],
        policy: "test-v1",
    }
}
fn plan() -> Plan {
    let mut p = Plan::default();
    for id in 1..=2 {
        p.require(task(id)).unwrap();
    }
    p
}
fn clean(id: usize) -> (Key, Outcome) {
    (task(id), Outcome::Checked(vec![]))
}

#[test]
fn incomplete_is_never_clear() {
    assert_eq!(Plan::default().decide(vec![], vec![]).exit_code, 4);
    for first in 0..5 {
        for second in 0..5 {
            let value = |n| match n {
                0 => Outcome::Checked(vec![]),
                1 => Outcome::Missing("missing"),
                2 => Outcome::Failed("error"),
                3 => Outcome::Checked(vec![Finding::secret("generic-api-key".into(), 2, None)]),
                _ => Outcome::Checked(vec![Finding::stop("private-key")]),
            };
            let d = plan().decide(
                vec![(task(1), value(first)), (task(2), value(second))],
                vec![],
            );
            let both = [first, second];
            let expected = if both.contains(&2) {
                2
            } else if first >= 3 || second >= 3 {
                3
            } else if both.contains(&1) {
                4
            } else {
                0
            };
            assert_eq!(d.exit_code, expected);
            assert_eq!(d.action == Action::Block, both.contains(&4));
            assert_eq!(
                d.coverage == Coverage::Complete,
                !both.contains(&1) && !both.contains(&2)
            );
        }
    }
}

#[test]
fn expiry_preserves_positive_evidence_without_certifying_a_pass() {
    let expired = |hits| (task(1), Outcome::Expired(hits));
    let d = plan().decide(vec![expired(vec![]), clean(2)], vec![]);
    assert_eq!(d.exit_code, 4);
    assert_eq!(d.items[0].gap, Some("approval_expired"));
    let hit = expired(vec![Finding::stop("private-key")]);
    let d = plan().decide(
        vec![hit, (task(2), Outcome::Failed("scanner_error"))],
        vec![],
    );
    assert_eq!(d.action, Action::Block);
    assert_eq!(d.coverage, Coverage::None);
    assert_eq!(d.exit_code, 2);
}

#[test]
fn mismatched_or_unaccounted_for_evidence_is_an_error() {
    let mut digest = task(2);
    digest.input = [7; 32];
    let mut policy = task(2);
    policy.policy = "test-v2";
    for invalid in [
        vec![],
        vec![clean(1)],
        vec![clean(1), clean(2), clean(2)],
        vec![clean(1), clean(2), clean(3)],
        vec![clean(1), (digest, Outcome::Checked(vec![]))],
        vec![clean(1), (policy, Outcome::Checked(vec![]))],
    ] {
        let d = plan().decide(invalid, vec![]);
        assert_eq!(d.exit_code, 2);
        assert_ne!(d.coverage, Coverage::Complete);
    }
    assert_eq!(
        plan()
            .decide(vec![clean(1), clean(2)], vec!["git_changed"])
            .exit_code,
        2
    );
    assert!(plan().require(task(1)).is_err());
}
