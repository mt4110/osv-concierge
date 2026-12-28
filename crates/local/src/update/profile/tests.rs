use super::*;
use std::{
    fs as disk,
    os::unix::fs::{PermissionsExt, symlink},
};

fn sample(path: &Path) -> Profile {
    Profile {
        official: false,
        legacy: None,
        npm: Some(Pin {
            path: path.to_str().unwrap().into(),
            sha256: digest(b"initial"),
            export: None,
        }),
        cargo: None,
    }
}

#[test]
fn generated_settings_are_private_and_fail_closed_on_corruption() {
    let temp = tempfile::tempdir().unwrap();
    let dir = Bundle::open(temp.path()).unwrap().0;
    let p = sample(Path::new("/example/data.zip"));
    assert!(read(&dir).unwrap().is_none());
    save(&dir, &p.encode()).unwrap();
    assert!(read(&dir).unwrap().as_ref() == Some(&p));
    let mode = disk::metadata(temp.path().join(NAME))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0);
    let duplicate = String::from_utf8(p.encode())
        .unwrap()
        .replacen('{', "{\"schema\":1,", 1);
    save(&dir, duplicate.as_bytes()).unwrap();
    assert!(read(&dir).is_err());
    let invalid = sample(Path::new("../project/database.zip"));
    assert!(Profile::decode(&invalid.encode()).is_none());
}

#[test]
fn changed_data_and_symlinked_profiles_or_databases_are_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let db = root.join("data.zip");
    disk::write(&db, b"initial").unwrap();
    let p = sample(&db);
    assert!(p.database(Kind::Rust).unwrap().is_none());
    assert_eq!(p.database(Kind::Next).unwrap().unwrap().0, b"initial");
    disk::write(&db, b"changed").unwrap();
    assert!(p.database(Kind::Next).unwrap_err().contains("SHA-256"));
    let data_link = root.join("linked.zip");
    symlink(&db, &data_link).unwrap();
    assert!(read_database(data_link.to_str().unwrap()).is_err());
    let other = root.join("other.json");
    disk::write(&other, p.encode()).unwrap();
    symlink(other, root.join(NAME)).unwrap();
    assert!(read(&Bundle::open(&root).unwrap().0).is_err());
}

#[test]
fn old_manual_format_is_unchanged_and_managed_dates_are_paired() {
    let mut p = sample(Path::new("/example/data.zip"));
    let old = Legacy {
        image: digest(b"runner"),
        socket: "/var/run/docker.sock".into(),
        recipe: None,
    };
    let v = json!({"schema":1,"image":old.image,"socket":old.socket,"npm":{"path":"/example/data.zip","sha256":digest(b"initial")},"cargo":null});
    p.legacy = Some(old);
    let bytes = serde_json::to_vec_pretty(&v).unwrap();
    assert_eq!(bytes, p.encode());
    assert!(Profile::decode(&bytes).unwrap() == p);
    assert_eq!(p.freshness(Kind::Next, 100), Freshness::Unknown);
    p.npm.as_mut().unwrap().export = Some(Export {
        modified_at: 1,
        fetched_at: 2,
    });
    p.legacy.as_mut().unwrap().recipe = Some(digest(b"old recipe"));
    let mut v: Value = serde_json::from_slice(&p.encode()).unwrap();
    assert_eq!(v["schema"], 2);
    assert!(Profile::decode(&p.encode()).unwrap() == p);
    for invalid in [json!(null), json!(0), json!(3)] {
        v["npm"]["modified_at"] = invalid;
        assert!(Profile::decode(&serde_json::to_vec_pretty(&v).unwrap()).is_none());
    }
}
