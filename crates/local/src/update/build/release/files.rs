//! Descriptor-relative snapshot and content identity. Never follow input links.
use crate::{
    files::{Input, invalid, read_file},
    update::bundle::{Bundle, open_dir},
};
use concierge_core::{
    digest::{artifact_id, digest},
    release::Kind,
};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Dir, FileType},
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

pub type Files = BTreeMap<String, Input>;
#[derive(Clone, Copy, PartialEq)]
pub enum Scope {
    Source,
    Modules,
    Standalone,
    Assets,
}

pub fn read(root: &Path, scope: Scope) -> Result<Files, String> {
    if scope == Scope::Source {
        check_source_root(root)?;
    }
    read_dir(Bundle::open(root).map_err(|e| e.to_string())?, scope)
}

pub(super) fn check_source_root(root: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let private = |p: &Path| concierge_core::guard::paths::private(p.as_os_str().as_bytes());
    if private(root) || root.canonicalize().is_ok_and(|p| private(&p)) {
        return Err("cannot snapshot files: private source directory".into());
    }
    Ok(())
}

pub fn read_dir(dir: Bundle, scope: Scope) -> Result<Files, String> {
    let mut files = Files::new();
    let mut left = match scope {
        Scope::Modules => 640,
        Scope::Source => 64,
        _ => 160,
    } * 1024
        * 1024;
    walk(&dir.0, "", scope, &mut left, &mut files)
        .map_err(|e| format!("cannot snapshot files: {e}"))?;
    Ok(files)
}

fn walk(
    dir: &OwnedFd,
    prefix: &str,
    scope: Scope,
    left: &mut u64,
    files: &mut Files,
) -> io::Result<()> {
    if prefix.len() > 1024 || prefix.matches('/').count() > 48 {
        return Err(invalid("deep input tree"));
    }
    for item in Dir::read_from(dir)? {
        let entry = item?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| invalid("non UTF8 file"))?;
        if matches!(name, "." | ".." | ".DS_Store") {
            continue;
        }
        // Source is also used for signed builds. Refuse before descending,
        // rather than silently changing the set of files covered by a proof.
        if scope == Scope::Source && concierge_core::guard::paths::private(name.as_bytes()) {
            return Err(invalid("private source directory"));
        }
        if scope == Scope::Source
            && ((prefix.is_empty()
                && matches!(
                    name,
                    "target" | ".next" | "out" | "node_modules" | "dist" | "coverage" | ".git"
                ))
                || name.ends_with(".tsbuildinfo"))
        {
            continue;
        }
        if scope == Scope::Modules && name == ".bin" {
            continue;
        }
        if scope == Scope::Standalone
            && prefix == "node_modules/@img/"
            && name.starts_with("sharp-")
            && name.contains("-darwin-")
        {
            continue;
        }
        if name.starts_with(".env")
            || name.starts_with(".wh.")
            || matches!(
                name,
                ".npmrc"
                    | ".git"
                    | ".cargo"
                    | ".ssh"
                    | "credentials"
                    | "credentials.toml"
                    | "signing.key"
            )
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.chars().any(char::is_control)
        {
            return Err(invalid("unsafe input name"));
        }
        let path = format!("{prefix}{name}");
        let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => walk(
                &open_dir(dir, name)?,
                &format!("{path}/"),
                scope,
                left,
                files,
            )?,
            FileType::RegularFile if files.len() < 50000 => {
                let input = read_file(dir, name, *left, "input tree too large")?;
                if input.bytes.starts_with(b"OC-SEC01")
                    || input.bytes.starts_with(b"-----BEGIN PRIVATE KEY")
                {
                    return Err(invalid("private key in input"));
                }
                *left -= input.bytes.len() as u64;
                files.insert(path, input);
            }
            _ => return Err(invalid("link, special file or oversized tree")),
        }
    }
    Ok(())
}

pub fn fingerprint(files: &Files) -> String {
    let mut h = Sha256::new();
    h.update(b"osv-concierge/release/files/v1\0");
    for (path, file) in files {
        h.update((path.len() as u64).to_be_bytes());
        h.update(path.as_bytes());
        h.update(file.mode.to_be_bytes());
        h.update((file.bytes.len() as u64).to_be_bytes());
        h.update(&file.bytes);
    }
    artifact_id(&h.finalize().into())
}

pub fn materialize(files: &Files, dir: &Path) -> io::Result<()> {
    for (name, input) in files {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap())?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .mode(input.mode)
            .create_new(true)
            .open(path)?;
        file.write_all(&input.bytes)?;
    }
    Ok(())
}

pub struct Source {
    pub files: Files,
    pub hash: String,
    pub lock: String,
    pub overlays: Vec<super::npm::Overlay>,
    pub required_crates: Vec<String>,
    pub runtime_targets: Vec<String>,
}
impl Source {
    pub fn read(path: &Path, kind: Kind) -> Result<Self, String> {
        let files = read(path, Scope::Source)?;
        let (manifest, lock) = match kind {
            Kind::Next => ("package.json", "package-lock.json"),
            Kind::Rust => ("Cargo.toml", "Cargo.lock"),
        };
        if !files.contains_key(manifest) || !files.contains_key(lock) {
            return Err("manifest and lockfile required".into());
        }
        Ok(Self {
            overlays: vec![],
            required_crates: vec![],
            runtime_targets: vec![],
            hash: fingerprint(&files),
            lock: digest(&files[lock].bytes),
            files,
        })
    }
    pub fn deps(&self, dir: &Path, kind: Kind, copy: Option<&Path>) -> Result<String, String> {
        if kind == Kind::Rust {
            return Ok(self.lock.clone());
        }
        let mut modules = read(&dir.join("node_modules"), Scope::Modules)?;
        super::npm::Overlay::apply(&self.overlays, &mut modules)?;
        let json = |b: &[u8]| {
            serde_json::from_slice::<serde_json::Value>(b).map_err(|_| "invalid package metadata")
        };
        let lock = json(&self.files["package-lock.json"].bytes)?;
        if !self.overlays.is_empty() {
            super::npm::check_modules(&modules, &lock)?;
        }
        for name in ["next", "react", "react-dom", "typescript"] {
            let pkg = modules
                .get(&format!("{name}/package.json"))
                .ok_or("missing required Next.js dependency")?;
            let pkg = json(&pkg.bytes)?;
            if pkg["name"] != name
                || pkg["version"].as_str().is_none()
                || pkg["version"] != lock["packages"][format!("node_modules/{name}")]["version"]
            {
                return Err("installed version differs from lockfile".into());
            }
        }
        if let Some(dest) = copy {
            materialize(&modules, &dest.join("node_modules")).map_err(|e| e.to_string())?
        }
        Ok(fingerprint(&modules))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    const LOCK: &[u8] = b"version = 4\n";
    const PRIVATE: &str = "cannot snapshot files: private source directory";

    fn source_fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("Cargo.toml"), b"[workspace]\n").unwrap();
        fs::write(root.path().join("Cargo.lock"), LOCK).unwrap();
        root
    }

    #[test]
    fn source_refuses_private_paths_before_walking_their_contents() {
        for name in [
            "private_docs",
            "docs/nested/.private_docs",
            "docs/PRIVATE_DOCS",
        ] {
            let root = source_fixture();
            let private = root.path().join(name);
            fs::create_dir_all(&private).unwrap();
            // Traversing this directory would instead produce the unsafe-name error.
            fs::write(private.join(".env.fixture"), b"fixture\n").unwrap();
            assert_eq!(
                Source::read(&private, Kind::Rust).err().as_deref(),
                Some(PRIVATE)
            );
            assert_eq!(
                Source::read(root.path(), Kind::Rust).err().as_deref(),
                Some(PRIVATE)
            );
        }
    }

    #[test]
    fn source_never_follows_a_private_or_ordinary_link() {
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("external.txt"), b"fixture\n").unwrap();
        let ordinary_link_error = "cannot snapshot files: link, special file or oversized tree";
        for (name, expected) in [
            ("nested/.private_docs", PRIVATE),
            ("nested/link", ordinary_link_error),
        ] {
            let root = source_fixture();
            fs::create_dir(root.path().join("nested")).unwrap();
            symlink(outside.path(), root.path().join(name)).unwrap();
            assert_eq!(
                Source::read(root.path(), Kind::Rust).err().as_deref(),
                Some(expected)
            );
        }
    }

    #[test]
    fn source_retains_ordinary_files_and_ignores_build_outputs() {
        let root = source_fixture();
        fs::create_dir(root.path().join("docs")).unwrap();
        fs::write(
            root.path().join("docs/private_docs_example.md"),
            b"public example\n",
        )
        .unwrap();
        let initial = Source::read(root.path(), Kind::Rust).unwrap();
        assert_eq!(
            initial.files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["Cargo.lock", "Cargo.toml", "docs/private_docs_example.md"]
        );
        assert_eq!(initial.lock, digest(LOCK));

        let generated = root.path().join("target/.private_docs");
        fs::create_dir_all(&generated).unwrap();
        fs::write(generated.join("example.txt"), b"ignored build output\n").unwrap();
        let with_output = Source::read(root.path(), Kind::Rust).unwrap();
        assert_eq!(with_output.hash, initial.hash);
        assert_eq!(
            with_output.files["docs/private_docs_example.md"].bytes,
            b"public example\n"
        );
    }
}
