use super::*;
use crate::guard::record::{self, Record};
use ed25519_dalek::SigningKey;

const NOW: u64 = 1_798_448_200;
fn key() -> SigningKey {
    SigningKey::from_bytes(&[59; 32])
}
fn start() -> Record {
    let first = record::issue(&key(), None, NOW, "all").unwrap();
    Record::decode(&first, NOW).unwrap()
}
fn update(old: &Record, at: u64, change: Change<'_>) -> Record {
    let bytes = record::issue_with(&key(), Some(old), at, "lifecycle", Some(change)).unwrap();
    Record::decode(&bytes, at).unwrap()
}
fn stop(detector: Detector, at: Option<u64>) -> Change<'static> {
    Change::Stop {
        detector,
        at,
        reason: "lts_eol",
    }
}

#[test]
fn support_ends_at_the_signed_instant_and_record_preserves_other_tools() {
    let first = start();
    for detector in [
        Detector::Gitleaks,
        Detector::Trivy,
        Detector::Opengrep,
        Detector::Zizmor,
        Detector::Osv,
    ] {
        let next = update(&first, NOW + 1, stop(detector, Some(NOW + 10)));
        assert_eq!(next.detector(detector, NOW + 9), Ok(()));
        assert_eq!(
            next.detector(detector, NOW + 10),
            Err(Issue::Missing("tool_support_ended"))
        );
        for other in Detector::ALL.into_iter().filter(|d| *d != detector) {
            assert_eq!(next.detector(other, NOW + 100), Ok(()));
        }
        assert!(
            next.lifecycle
                .change(stop(detector, Some(NOW + 20)), NOW + 2)
                .is_err()
        );
        let earlier = update(&next, NOW + 2, stop(detector, None));
        assert!(earlier.detector(detector, NOW + 2).is_err());
        assert!(first.follow(&earlier).is_err());
        let normal = record::issue(&key(), Some(&earlier), NOW + 3, "all").unwrap();
        let normal = Record::decode(&normal, NOW + 3).unwrap();
        assert_eq!(normal.lifecycle, earlier.lifecycle);
        assert!(normal.detector(detector, NOW + 3).is_err());
    }
}

#[test]
fn replacement_requires_explicit_stop_and_uses_earliest_deadline() {
    let first = start();
    let replacement = Change::Replace {
        support_end: Some(NOW + 12),
    };
    assert!(first.lifecycle.change(replacement, NOW + 2).is_err());
    let stopped = update(&first, NOW + 1, stop(Detector::Gitleaks, None));
    let switched = update(
        &stopped,
        NOW + 2,
        Change::Replace {
            support_end: Some(NOW + 12),
        },
    );
    assert!(switched.replacement(NOW + 11).unwrap().is_some());
    assert_eq!(
        switched.replacement(NOW + 12),
        Err(Issue::Missing("tool_support_ended"))
    );
    assert!(
        switched
            .lifecycle
            .change(Change::Replace { support_end: None }, NOW + 3)
            .is_err()
    );
    let revoked = update(&switched, NOW + 4, stop(Detector::Betterleaks, None));
    assert_eq!(
        revoked.replacement(NOW + 4),
        Err(Issue::Missing("tool_support_ended"))
    );
    assert!(
        revoked
            .lifecycle
            .change(
                Change::Replace {
                    support_end: Some(NOW + 12)
                },
                NOW + 5
            )
            .is_err()
    );
    assert!(revoked.detector(Detector::Gitleaks, NOW + 5).is_err());
    assert!(revoked.check(Tool::Docker, NOW + 5).is_ok());
    let with_review_limit = Replacement::new(NOW, None).unwrap();
    assert_eq!(
        with_review_limit.check(NOW + REVIEW_WINDOW),
        Err(Issue::Missing("approval_expired"))
    );
}

#[test]
fn signed_successors_cannot_remove_a_stop_even_with_the_supplier_key() {
    let first = start();
    let retired = update(&first, NOW + 1, stop(Detector::Zizmor, None));
    let signed = record::issue(&key(), Some(&retired), NOW + 2, "all").unwrap();
    let mut next = Record::decode(&signed, NOW + 2).unwrap();
    next.lifecycle = Lifecycle::default();
    let forged = Record::decode(&next.sign(&key()).unwrap(), NOW + 2).unwrap();
    assert_eq!(forged.follow(&retired), Err(ROLLBACK));
    let mut tampered: Value = concierge_core::read_json(&retired.sign(&key()).unwrap()).unwrap();
    tampered["payload"]["lifecycle"]["stops"]["zizmor"]["stop_at"] = json!(NOW + 200);
    assert_eq!(
        Record::decode(tampered.to_string().as_bytes(), NOW + 2),
        Err(Issue::Error("approval_signature"))
    );
}
