use super::*;
use crate::update::native;
use concierge_core::update::LockInventory;
#[test]
fn use_one_declared_script_and_never_a_shell_expression() {
    let manifest=br#"{"scripts":{"test":"exit 1","verify":"exit 0","typecheck":"tsc","build":"next build"}}"#;
    assert_eq!(script(manifest, None).unwrap(), "test");
    assert_eq!(script(manifest, Some("verify")).unwrap(), "verify");
    assert!(script(manifest, Some("unknown")).is_err());
    assert_eq!(
        script(
            br#"{"scripts":{"test":" ","verify":"npm run build","build":"next build"}}"#,
            None
        )
        .unwrap(),
        "verify"
    );
    assert!(
        script(
            br#"{"scripts":{"test && next":"exit 0"}}"#,
            Some("test && next")
        )
        .is_err()
    );
    assert!(script(br#"{"scripts":{"start":"next start"}}"#, None).is_err());
}

#[test]
fn one_scan_distinguishes_still_affected_and_first_safe_version() {
    use std::io::Cursor;
    use zip::{ZipWriter, write::SimpleFileOptions};
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let control = "GHSA-35jh-r3h4-6jhm";
    zip.start_file(format!("{control}.json"), SimpleFileOptions::default())
        .unwrap();
    let entry = json!({"id":control, "affected":[{
       "package":{"ecosystem":"npm","name":"lodash"},"versions":["4.17.15","4.17.16"]
    }]});
    serde_json::to_writer(&mut zip, &entry).unwrap();
    let db = zip.finish().unwrap().into_inner();
    let lock = |v: &str| {
        serde_json::to_vec(&json!({
            "lockfileVersion":3,
            "packages":{"":{}, "node_modules/lodash":{
                "version":v,"integrity":"sha512-example",
                "resolved":format!("https://registry.npmjs.org/lodash/-/lodash-{v}.tgz")
            }}
        }))
        .unwrap()
    };
    let kind = Kind::Next;
    let base = lock("4.17.15");
    let before = native::scan(kind, &db, &LockInventory::read(kind, &base).unwrap(), true).unwrap();
    let target = ranked(&before.findings, None).remove(0);
    let proposals = ["4.17.16", "4.17.17", "4.17.18"]
        .into_iter()
        .map(|version| {
            let bytes = lock(version);
            target
                .validate_change(kind, &base, &bytes, version)
                .unwrap();
            Proposal {
                target: target.clone(),
                version: version.into(),
                lock: bytes,
            }
        })
        .collect();
    let mut attempts = Vec::new();
    let (picked, export, after) = select(&before, proposals, &mut attempts, |lock| {
        let scan = native::scan(kind, &db, &LockInventory::read(kind, lock)?, true)?;
        Ok((native::as_capture(&scan)?, scan))
    })
    .unwrap()
    .unwrap();
    assert_eq!(picked.version, "4.17.17");
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0]["remaining"], 1);
    assert_eq!(attempts[1]["selected"], true);
    assert!(after.findings.is_empty());
    let verify = |v| concierge_core::update::verify_lock_scan(kind, &lock(v), &export);
    assert!(verify("4.17.17").is_ok());
    assert!(verify("4.17.18").is_err());
}
