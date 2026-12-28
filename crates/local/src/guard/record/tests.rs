use super::*;
mod expiry;
use base64::{Engine, engine::general_purpose::STANDARD};
use concierge_core::{digest::digest, read_json};
use ed25519_dalek::Signer;
use serde_json::{Value, json};

const NOW: u64 = 1_798_416_000; // 2026-12-28 UTC
const DOMAIN: &[u8] = b"osv-concierge/guard-approval/v1\0";

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

fn next(previous: Option<&Record>, now: u64, action: &str) -> Record {
    let bytes = issue(&signer(), previous, now, action).unwrap();
    let record = Record::decode(&bytes, now).unwrap();
    assert_eq!(record.action(), action);
    assert_eq!(record.id, digest(&bytes));
    record
}

fn signed(payload: &Value, domain: &[u8]) -> Vec<u8> {
    let message = [domain, payload.to_string().as_bytes()].concat();
    let sig = signer().sign(&message);
    json!({"payload": payload, "signature": STANDARD.encode(sig.to_bytes())})
        .to_string()
        .into_bytes()
}

#[test]
fn expiry_is_exclusive_and_each_tool_recovers_independently() {
    let first = next(None, NOW, "all");
    let until = NOW + PERIOD;
    assert_eq!(first.seq, 1);
    assert_eq!(first.previous, None);
    assert_eq!(first.deadline(Tool::Secret), until);
    for tool in [Tool::Secret, Tool::Docker] {
        assert_eq!(first.check(tool, NOW + 86_400), Ok(()));
        assert_eq!(first.check(tool, until - 1), Ok(()));
        assert_eq!(first.check(tool, until), Err(Missing("approval_expired")));
    }

    let second = next(Some(&first), until, "gitleaks");
    assert_eq!(second.seq, 2);
    assert_eq!(second.previous.as_ref(), Some(&first.id));
    assert_eq!(second.deadline(Tool::Secret), until + PERIOD);
    assert_eq!(second.check(Tool::Secret, until), Ok(()));
    assert_eq!(
        second.check(Tool::Docker, until),
        Err(Missing("approval_expired"))
    );
    let third = next(Some(&second), until + 1, "trivy");
    assert_eq!(third.deadline(Tool::Secret), until + PERIOD);
    assert_eq!(third.deadline(Tool::Docker), until + 1 + PERIOD);
    assert_eq!(third.check(Tool::Docker, until + 1), Ok(()));
}

#[test]
fn shortened_windows_are_independent_and_never_reset_on_import() {
    let bytes = issue(&signer(), None, NOW, "all").unwrap();
    let mut doc = read_json(&bytes).unwrap();
    doc["payload"]["gitleaks"]["binary"]["expires_at"] = (NOW + 2).into();
    doc["payload"]["trivy"]["rules"]["expires_at"] = (NOW + 1).into();
    let bytes = signed(&doc["payload"], DOMAIN);
    let a = Record::decode(&bytes, NOW + 1).unwrap();
    assert_eq!(a.check(Tool::Secret, NOW + 1), Ok(()));
    assert_eq!(
        a.check(Tool::Docker, NOW + 1),
        Err(Missing("approval_expired"))
    );
    let b = Record::decode(&bytes, NOW + 2).unwrap();
    assert_eq!(b, a);
    assert_eq!(
        b.check(Tool::Secret, NOW + 2),
        Err(Missing("approval_expired"))
    );
}

#[test]
fn checks_clock_before_approval_and_after_import() {
    let bytes = issue(&signer(), None, NOW, "all").unwrap();
    assert_eq!(Record::decode(&bytes, NOW - 1), Err(Error("clock_error")));
    let a = Record::decode(&bytes, NOW).unwrap();
    assert_eq!(a.check(Tool::Docker, NOW - 1), Err(Error("clock_error")));
    assert_eq!(
        issue(&signer(), Some(&a), NOW - 1, "all"),
        Err(Error("clock_error"))
    );
    assert_eq!(
        issue(&signer(), None, u64::MAX, "all"),
        Err(Error("clock_error"))
    );
    assert_eq!(issue(&signer(), None, 1, "all"), Err(INVALID));
}

#[test]
fn signed_manifest_is_closed_and_binds_sources_pins_and_review_windows() {
    let bytes = issue(&signer(), None, NOW, "all").unwrap();
    let doc = read_json(&bytes).unwrap();
    for (pointer, invalid) in [
        ("/os", json!("linux")),
        ("/arch", json!("x86_64")),
        ("/seq", json!(0)),
        ("/seq", json!(2)),
        ("/previous", json!(digest(b"wrong"))),
        ("/previous", json!(false)),
        ("/gitleaks/bytes", json!(0)),
        ("/gitleaks/source", json!("file:///tmp/local")),
        ("/gitleaks/sha256", json!(digest(b"unapproved"))),
        (
            "/gitleaks/embedded_rules/config_sha256",
            json!(digest(b"fixture")),
        ),
        ("/trivy/version", json!("0.76.0")),
        ("/trivy/published_at", json!(1)),
        ("/trivy/asset_created_at", json!(1)),
        ("/trivy/embedded_rules/scanner", json!("custom")),
        ("/trivy/rules/checked_at", json!(NOW + 1)),
        ("/trivy/binary/checked_at", json!(null)),
        ("/gitleaks/rules/expires_at", json!(NOW + PERIOD + 1)),
        ("/trivy/binary/expires_at", json!(NOW)),
        ("/trivy/revoked_at", json!(NOW + 1)),
    ] {
        let mut payload = doc["payload"].clone();
        *payload.pointer_mut(pointer).unwrap() = invalid;
        assert_eq!(
            Record::decode(&signed(&payload, DOMAIN), NOW),
            Err(INVALID),
            "{pointer}"
        );
    }
    let mut payload = doc["payload"].clone();
    payload["extra"] = true.into();
    assert_eq!(Record::decode(&signed(&payload, DOMAIN), NOW), Err(INVALID));
}

#[test]
fn reject_reformatting_duplicate_keys_corrupt_signatures_and_other_domains() {
    let bytes = issue(&signer(), None, NOW, "all").unwrap();
    let mut doc = read_json(&bytes).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    let duplicate = text.replace("\"seq\":1", "\"seq\":1,\"seq\":1");
    assert_eq!(Record::decode(duplicate.as_bytes(), NOW), Err(INVALID));
    assert_eq!(
        Record::decode(format!("{text}\n").as_bytes(), NOW),
        Err(INVALID)
    );
    assert_eq!(Record::decode(&[b' '; 8193], NOW), Err(INVALID));
    assert_eq!(
        Record::decode(&signed(&doc["payload"], b""), NOW),
        Err(Error("approval_signature"))
    );
    doc["payload"]["issued_at"] = (NOW - 1).into();
    assert_eq!(
        Record::decode(doc.to_string().as_bytes(), NOW),
        Err(Error("approval_signature"))
    );
    doc["signature"] = "bad".into();
    assert_eq!(
        Record::decode(doc.to_string().as_bytes(), NOW),
        Err(Error("approval_signature"))
    );
}

#[test]
fn each_successor_must_extend_the_exact_pinned_history() {
    let a = next(None, NOW, "all");
    let b = next(Some(&a), NOW + 1, "trivy");
    let fork = next(Some(&a), NOW + 1, "gitleaks");
    let c = next(Some(&b), NOW + 2, "gitleaks");
    assert_eq!(c.follow(&b), Ok(()));
    assert_eq!(c.follow(&a), Err(ROLLBACK));
    assert_eq!(c.follow(&c), Err(ROLLBACK));
    assert_eq!(c.follow(&fork), Err(ROLLBACK));
    let wrong_key = SigningKey::from_bytes(&[0x24; 32]);
    assert_eq!(
        issue(&wrong_key, Some(&a), NOW, "all"),
        Err(Error("approval_key_changed"))
    );
    let mut substitute = b.clone();
    substitute.key = wrong_key.verifying_key().to_bytes();
    let data = substitute.sign(&wrong_key).unwrap();
    let signed = Record::decode(&data, NOW + 1).unwrap();
    assert_eq!(signed.follow(&a), Err(Error("approval_key_changed")));

    // A valid signature alone cannot reactivate an old window or change
    // the other scanner as a side effect of a partial update.
    let mut rollback = c.clone();
    rollback.trivy = a.trivy;
    let data = rollback.sign(&signer()).unwrap();
    assert_eq!(
        Record::decode(&data, NOW + 2).unwrap().follow(&b),
        Err(ROLLBACK)
    );
    let mut rollback = next(Some(&b), NOW + 2, "trivy");
    rollback.trivy.rules = a.trivy.rules;
    let data = rollback.sign(&signer()).unwrap();
    assert_eq!(
        Record::decode(&data, NOW + 2).unwrap().follow(&b),
        Err(ROLLBACK)
    );
}

#[test]
fn revocation_survives_reapproval_and_revoked_keys_cannot_extend_history() {
    let a = next(None, NOW, "all");
    let b = next(Some(&a), NOW + 1, "revoke-gitleaks");
    assert_eq!(b.check(Tool::Secret, NOW + 1), Err(Missing("tool_revoked")));
    assert_eq!(b.check(Tool::Docker, NOW + 1), Ok(()));
    assert_eq!(
        issue(&signer(), Some(&b), NOW + 2, "gitleaks"),
        Err(Missing("tool_revoked"))
    );
    let c = next(Some(&b), NOW + PERIOD, "all");
    assert_eq!(
        c.check(Tool::Secret, NOW + PERIOD),
        Err(Missing("tool_revoked"))
    );
    assert_eq!(c.check(Tool::Docker, NOW + PERIOD), Ok(()));
    let mut undo = c.clone();
    undo.gitleaks = a.gitleaks;
    let data = undo.sign(&signer()).unwrap();
    assert_eq!(
        Record::decode(&data, NOW + PERIOD).unwrap().follow(&b),
        Err(ROLLBACK)
    );
    let d = next(Some(&c), NOW + PERIOD, "revoke-trivy");
    assert_eq!(
        d.check(Tool::Docker, NOW + PERIOD),
        Err(Missing("tool_revoked"))
    );
    let revoked = next(Some(&d), NOW + PERIOD, "revoke-key");
    for tool in [Tool::Secret, Tool::Docker] {
        assert_eq!(
            revoked.check(tool, NOW + PERIOD),
            Err(Missing("key_revoked"))
        );
    }
    assert_eq!(
        issue(&signer(), Some(&revoked), NOW + PERIOD, "all"),
        Err(Missing("key_revoked"))
    );
    assert_eq!(
        issue(&signer(), None, NOW, "trivy"),
        Err(Error("invalid_guard_action"))
    );
    assert_eq!(
        issue(&signer(), Some(&a), NOW, "unknown"),
        Err(Error("invalid_guard_action"))
    );
}
