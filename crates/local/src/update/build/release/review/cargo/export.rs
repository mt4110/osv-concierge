//! Transfer only locked public crates and their sparse records. No host mounts.
use super::{Bundle, STORE, index_bytes, index_parts, open_dir};
use crate::{files::read_file, update::bundle::append};
use concierge_core::{digest::digest, update::cargo_archives};
use std::{fs::File, io, path::PathBuf};

const LIMIT: usize = 512 * 1024 * 1024;
const CONFIG: &[u8] = br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#;

pub(in crate::update::build::release::review) fn append_cache(
    tar: &mut tar::Builder<File>,
    lock: &[u8],
) -> io::Result<()> {
    export(tar, lock, &super::registry().map_err(io::Error::other)?)
}

fn export(tar: &mut tar::Builder<File>, lock: &[u8], registry: &Bundle) -> io::Result<()> {
    let cache = open_dir(&open_dir(&registry.0, "cache")?, STORE)?;
    let dest = PathBuf::from("home/cargo/registry");
    let index = dest.join("index").join(STORE);
    let archives = dest.join("cache").join(STORE);
    let mut budget = LIMIT;
    let mut write = |path: PathBuf, bytes: &[u8]| {
        budget = budget
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("Cargo cache export too large"))?;
        append(tar, &path, bytes, 0o644)
    };
    write(index.join("config.json"), CONFIG)?;
    let mut previous = String::new();
    for ((name, version), checksum) in cargo_archives(lock).map_err(io::Error::other)? {
        let key = name.to_ascii_lowercase();
        let parts = index_parts(&key).map_err(io::Error::other)?;
        if key != previous {
            let mut path = index.join(".cache");
            path.extend(parts);
            write(
                path.join(&key),
                &index_bytes(registry, &name).map_err(io::Error::other)?,
            )?;
            previous = key;
        }
        let filename = format!("{name}-{version}.crate");
        let input = match read_file(
            &cache,
            &filename,
            128 * 1024 * 1024,
            "crate archive too large",
        ) {
            Ok(input) => input,
            // Cargo decides which target-specific packages are needed under --frozen.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if digest(&input.bytes) != format!("sha256:{checksum}") {
            return Err(io::Error::other("cached crate checksum mismatch"));
        }
        write(archives.join(filename), &input.bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::bundle::archive;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn transfer_is_limited_to_expected_crates_and_rejects_tampering() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let cache = dir.join("cache").join(STORE);
        let index = dir.join("index").join(STORE).join(".cache/it/oa");
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(&index).unwrap();
        let registry = Bundle::open(dir).unwrap();
        fs::write(index.join("itoa"), b"local").unwrap();
        fs::write(cache.join("other-1.0.0.crate"), b"unrelated").unwrap();
        let data = b"test crate";
        let lock = format!(
            r#"version = 4
[[package]]
name = "itoa"
version = "1.0.17"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{}"

[[package]]
name = "local"
version = "1.2.3"
"#,
            &digest(data)[7..]
        );
        let write = |lock: &str| archive(|tar| export(tar, lock.as_bytes(), &registry));
        // Optional archives may be absent, but never follow links or accept stale bytes.
        assert!(write(&lock).is_ok());
        let filename = cache.join("itoa-1.0.17.crate");
        fs::write(&filename, data).unwrap();
        let mut tar = tar::Archive::new(write(&lock).unwrap());
        let names: Vec<_> = tar
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().into_owned())
            .collect();
        assert_eq!(names.len(), 3);
        assert!(names[0].ends_with("config.json"));
        assert!(names[1].ends_with(".cache/it/oa/itoa"));
        assert!(names[2].ends_with("itoa-1.0.17.crate"));
        assert!(write(&lock.replace("itoa", "../itoa")).is_err());
        assert!(write(&lock.replace("1.0.17", "../1")).is_err());
        assert!(write(&lock.replace("github.com", "example.org")).is_err());
        symlink(&filename, cache.join("itoa-1.0.18.crate")).unwrap();
        assert!(write(&lock.replace("1.0.17", "1.0.18")).is_err());
        fs::write(filename, b"changed").unwrap();
        assert!(write(&lock).is_err());
    }
}
