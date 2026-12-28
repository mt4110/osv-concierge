use super::super::{Bundle, read};
use super::*;
use concierge_core::check::freshness::DAY;
use std::{fs as disk, os::unix::fs::symlink};

fn pin(path: &Path, data: &[u8]) -> Pin {
    Pin {
        path: path.to_str().unwrap().into(),
        sha256: digest(data),
        export: Some(Export {
            modified_at: DAY,
            fetched_at: DAY + 1,
        }),
    }
}

#[test]
fn refresh_policy_keeps_manual_pins_and_never_uses_the_network_offline() {
    let managed = pin(Path::new("/test.zip"), b"ok");
    let mut manual = managed.clone();
    manual.export = None;
    let normal = Options::default();
    let forced = Options {
        refresh: true,
        ..Options::default()
    };
    let offline = Options {
        offline: true,
        ..Options::default()
    };
    assert!(normal.fetch(None, 2 * DAY).unwrap());
    assert!(!normal.fetch(Some(&managed), 2 * DAY - 1).unwrap());
    assert!(normal.fetch(Some(&managed), 2 * DAY).unwrap());
    assert!(normal.fetch(Some(&managed), DAY).is_err());
    assert!(!normal.fetch(Some(&manual), 2 * DAY).unwrap());
    assert!(forced.fetch(Some(&manual), 2 * DAY).unwrap());
    assert!(forced.fetch(Some(&managed), DAY + 1).unwrap());
    assert!(offline.fetch(None, 2 * DAY).is_err());
    assert!(!offline.fetch(Some(&managed), 2 * DAY).unwrap());
}

#[test]
fn failed_second_write_preserves_the_old_pair_and_can_resume() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let dir = Bundle::open(&base).unwrap().0;
    let npm = "osv-0011223344556677-a.zip";
    let cargo = "osv-8899aabbccddeeff-a.zip";
    let old = Profile {
        official: false,
        legacy: None,
        npm: Some(pin(&base.join(npm), b"one")),
        cargo: Some(pin(&base.join(cargo), b"two")),
    };
    let originals = vec![
        (npm.to_owned(), b"one".to_vec()),
        (cargo.to_owned(), b"two".to_vec()),
    ];
    publish(&dir, None, &old, &originals).unwrap();
    let a = next_name(npm).unwrap();
    let b = next_name(cargo).unwrap();
    let new = Profile {
        npm: Some(pin(&base.join(&a), b"three")),
        cargo: Some(pin(&base.join(&b), b"four")),
        ..old.clone()
    };
    let pending = vec![
        (a.clone(), b"three".to_vec()),
        (b.clone(), b"four".to_vec()),
    ];
    symlink(base.join(npm), base.join(&b)).unwrap();
    assert!(publish(&dir, Some(&old), &new, &pending).is_err());
    let active = read(&dir).unwrap().unwrap();
    assert!(active == old);
    assert_eq!(active.database(Kind::Next).unwrap().unwrap().0, b"one");
    assert_eq!(active.database(Kind::Rust).unwrap().unwrap().0, b"two");
    assert!(base.join(&b).is_symlink());
    disk::rename(base.join(&b), base.join("quarantined")).unwrap();
    publish(&dir, Some(&old), &new, &pending).unwrap();
    assert!(read(&dir).unwrap().unwrap() == new);
    assert_eq!(new.database(Kind::Next).unwrap().unwrap().0, b"three");
    assert_eq!(new.database(Kind::Rust).unwrap().unwrap().0, b"four");
    assert!(publish(&dir, Some(&new), &new, &pending).is_err());
    assert_eq!(next_name(&a).as_deref(), Some(npm));
    publish(&dir, Some(&new), &old, &originals).unwrap();
    assert_eq!(disk::read_dir(&base).unwrap().count(), 6);
}

#[test]
fn no_path_injection_or_alias_of_a_manual_pin() {
    for name in [
        "../osv-0011223344556677-a.zip",
        "scan.json",
        "osv-00112233445566/7-b.zip",
        "osv-0011223344556677-c.zip",
    ] {
        assert!(next_name(name).is_none());
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = Bundle::open(tmp.path()).unwrap().0;
    let name = "osv-1111111111111111-b.zip";
    let location = tmp.path().join(name);
    disk::write(&location, b"manual").unwrap();
    let mut manual = pin(&location, b"manual");
    manual.export = None;
    let profile = Profile {
        official: false,
        legacy: None,
        npm: Some(manual),
        cargo: None,
    };
    assert!(publish(&dir, Some(&profile), &profile, &[(name.into(), vec![0])]).is_err());
    assert_eq!(disk::read(&location).unwrap(), b"manual");
}
