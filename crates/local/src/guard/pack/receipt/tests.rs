use super::*;
use crate::guard::record;

const NOW: u64 = 1_798_416_000;
fn signer() -> SigningKey {
    SigningKey::from_bytes(&[23; 32])
}
fn parent(previous: Option<&Record>, at: u64, action: &str) -> Record {
    let bytes = record::issue(&signer(), previous, at, action).unwrap();
    Record::decode(&bytes, at).unwrap()
}
fn signed(body: &Value) -> Vec<u8> {
    encode(body, signer().sign(&message(body)))
}

#[test]
fn renewal_of_staged_rules_does_not_renew_code_or_undo_revocation() {
    let first = parent(None, NOW, "all");
    let receipt = signed(&payload(&first.id, NOW).unwrap());
    let verified = Receipt::decode(receipt.clone(), &first, true).unwrap();
    assert_eq!(verified.check(NOW - 1), Err(Error("clock_error")));
    assert!(verified.check(NOW + PERIOD - 1).is_ok());
    assert_eq!(
        verified.check(NOW + PERIOD),
        Err(Missing("approval_expired"))
    );
    let next = parent(Some(&first), NOW + 42, "gitleaks");
    assert!(Receipt::decode(receipt.clone(), &next, true).is_err());
    let carried = Receipt::decode(receipt.clone(), &next, false).unwrap();
    assert_eq!(
        carried.check(NOW + PERIOD),
        Err(Missing("approval_expired"))
    );
    let revoked = parent(Some(&next), NOW + 43, "revoke-key");
    assert!(matches!(
        Receipt::decode(receipt, &revoked, false),
        Err(Missing("key_revoked"))
    ));
}

#[test]
fn signature_and_local_pins_are_required_even_with_a_valid_parent() {
    let record = parent(None, NOW, "all");
    let body = payload(&record.id, NOW).unwrap();
    let other = SigningKey::from_bytes(&[24; 32]);
    let wrong = encode(&body, other.sign(&message(&body)));
    assert!(matches!(
        Receipt::decode(wrong, &record, true),
        Err(Error("approval_signature"))
    ));
    for (field, value) in [
        ("/zizmor/sha256", json!(digest(b"other executable"))),
        ("/opengrep/rules/sha256", json!(digest(b"other rules"))),
        ("/opengrep/license", json!("unknown")),
        ("/expires_at", json!(NOW + PERIOD + 1)),
        ("/parent", json!(digest(b"another record"))),
        ("/maintenance", json!("lts")),
    ] {
        let mut changed = body.clone();
        *changed.pointer_mut(field).unwrap() = value;
        assert!(
            Receipt::decode(signed(&changed), &record, true).is_err(),
            "{field}"
        );
    }
}
