use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256, Sha512};
use std::fs;

fn blob(dir: &Path, hex: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = dir.join(&hex[..2]).join(&hex[2..4]);
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join(&hex[4..]);
    fs::write(&file, bytes).unwrap();
    file
}

fn store(root: &Path, bytes: &[u8]) -> (String, std::path::PathBuf) {
    let hash = Sha512::digest(bytes);
    let file = blob(
        &root.join("_cacache/content-v2/sha512"),
        &cache::hex(&hash),
        bytes,
    );
    (format!("sha512-{}", STANDARD.encode(hash)), file)
}

fn tarball(pkg: &Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(pkg).unwrap();
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut h = tar::Header::new_gnu();
    h.set_mode(0o644);
    h.set_size(bytes.len() as u64);
    h.set_cksum();
    tar.append_data(&mut h, "package/package.json", bytes.as_slice())
        .unwrap();
    tar.into_inner().unwrap().finish().unwrap()
}

fn metadata(root: &Path, versions: &Value) {
    let doc = json!({"name":"demo","versions":versions});
    let bytes = serde_json::to_vec(&doc).unwrap();
    let (integrity, _) = store(root, &bytes);
    let url = "https://registry.npmjs.org/demo";
    let key = format!("make-fetch-happen:request-cache:{url}");
    let entry = json!({"key":key,"size":bytes.len(),"integrity":integrity,"metadata":{"url":url}});
    let hash = Sha256::digest(key.as_bytes());
    blob(
        &root.join("_cacache/index-v5"),
        &cache::hex(&hash),
        format!("\n{}\t{entry}", "a".repeat(40)).as_bytes(),
    );
}

fn lock() -> Value {
    json!({"lockfileVersion":3,"packages":{"":{"dependencies":{"parent":"1.1.0"}},
        "node_modules/parent":{"version":"1.1.0","dependencies":{"demo":"^1.0.0"}},
        "node_modules/demo":{"version":"1.0.0","integrity":"old","resolved":"old"}}})
}

#[test]
fn missing_lists_only_distinct_required_public_cache_misses_and_corrupt_files() {
    let tmp = tempfile::tempdir().unwrap();
    let (good, _) = store(tmp.path(), b"present");
    let (bad, file) = store(tmp.path(), b"corrupt");
    fs::write(file, b"changed").unwrap();
    let absent = format!("sha512-{}", STANDARD.encode(Sha512::digest(b"absent")));
    let package = |name: &str, sri: &str| {
        let leaf = name.rsplit('/').next().unwrap();
        json!({"version":"1.0.0","integrity":sri,
               "resolved": format!("https://registry.npmjs.org/{name}/-/{leaf}-1.0.0.tgz")})
    };
    let mut packages = json!({
        "node_modules/present":package("present",&good),
        "node_modules/corrupt":package("corrupt",&bad),
        "node_modules/@scope/demo":package("@scope/demo",&absent),
        "node_modules/nested/node_modules/@scope/demo":package("@scope/demo",&absent),
        "node_modules/optional":package("optional",&absent),
        "node_modules/private":package("private",&absent),
    });
    packages["node_modules/optional"]["optional"] = json!(true);
    packages["node_modules/private"]["resolved"] = json!("https://example.invalid/private");
    let inspect = |packages: &Value| {
        missing(
            tmp.path(),
            &serde_json::to_vec(&json!({"packages":packages})).unwrap(),
        )
        .unwrap()
    };
    assert_eq!(inspect(&packages), ["@scope/demo@1.0.0", "corrupt@1.0.0"]);
    for i in 0..20 {
        packages[format!("node_modules/demo-{i}")] = package(&format!("demo-{i}"), &absent);
    }
    assert_eq!(inspect(&packages).len(), 10);
}

#[test]
fn public_cache_only_offers_verified_compatible_versions_and_rejects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let mut versions = json!({});
    let mut archives = Vec::new();
    for v in [
        "1.0.1",
        "1.0.2",
        "1.0.3",
        "1.0.4",
        "1.0.5",
        "1.0.6",
        "1.0.7-beta.1",
        "2.0.0",
    ] {
        let mut pkg = json!({"name":"demo","version":v});
        if v == "1.0.1" {
            pkg["scripts"] = json!({"postinstall":"new"})
        }
        if v == "1.0.2" {
            pkg["dependencies"] = json!({"unexpected":"^1.0.0"})
        }
        let (sri, blob) = store(dir.path(), &tarball(&pkg));
        archives.push(blob);
        versions[v] = json!({"name":"demo","version":v,"dist":{"tarball":format!("https://registry.npmjs.org/demo/-/demo-{v}.tgz"),"integrity":sri}});
    }
    metadata(dir.path(), &versions);
    let lock = lock();
    let query = || {
        candidates(
            dir.path(),
            &serde_json::to_vec(&lock["packages"][""]).unwrap(),
            &serde_json::to_vec(&lock).unwrap(),
            "demo",
            "1.0.0",
        )
    };
    let got = query().unwrap();
    assert_eq!(
        got.iter().map(|(v, _)| v.as_str()).collect::<Vec<_>>(),
        ["1.0.3", "1.0.4", "1.0.5"]
    );
    let entry = read_json(&got[0].1).unwrap();
    assert_eq!(
        entry["packages"]["node_modules/demo"]["integrity"],
        versions["1.0.3"]["dist"]["integrity"]
    );
    fs::write(&archives[2], b"tampered").unwrap();
    assert!(query().is_err());
}

#[test]
fn exact_pins_overrides_and_duplicate_targets_cannot_be_silently_rewritten() {
    let mut base = lock();
    let pkg = base["packages"][""].clone();
    let check = |pkg: &Value, base: &Value| constraints(pkg, base, "demo", "1.0.0");
    assert!(check(&pkg, &base).is_ok());
    let mut override_pkg = pkg.clone();
    override_pkg["overrides"] = json!({"demo":"1.0.0"});
    assert!(check(&override_pkg, &base).is_err());
    let mut duplicate = base.clone();
    duplicate["packages"]["node_modules/parent/node_modules/demo"] = json!({"version":"1.0.0"});
    assert!(check(&pkg, &duplicate).is_err());
    base["packages"]["node_modules/parent"]["dependencies"]["demo"] = json!("1.0.0");
    assert!(check(&pkg, &base).is_err());
}

#[test]
#[ignore = "requires a project with a cached baseline-browser-mapping update"]
fn real_next_cached_update() {
    let root = std::path::PathBuf::from(std::env::var_os("CONCIERGE_TEST_NEXT_PROJECT").unwrap());
    let cache = std::path::PathBuf::from(std::env::var_os("CONCIERGE_TEST_NPM_CACHE").unwrap());
    let lock = fs::read(root.join("package-lock.json")).unwrap();
    let manifest = fs::read(root.join("package.json")).unwrap();
    let name = "baseline-browser-mapping";
    let parsed = read_json(&lock).unwrap();
    let initial = parsed["packages"][format!("node_modules/{name}")]["version"]
        .as_str()
        .unwrap();
    let absent = missing(&cache, &lock).unwrap();
    assert!(absent.len() <= 10);
    eprintln!("Required public cache entries missing (up to 10): {absent:?}");
    let got = candidates(&cache, &manifest, &lock, name, initial).unwrap();
    assert!(!got.is_empty());
    for (v, data) in got {
        assert_eq!(
            read_json(&data).unwrap()["packages"][format!("node_modules/{name}")]["version"],
            v
        );
        eprintln!("{name} {initial} -> {v}");
    }
}
