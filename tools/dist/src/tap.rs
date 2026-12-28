//! A relocatable local Git bundle containing only the formula, guide and pinned archive.
use crate::{VERSION, build::Platform};
use std::{env, fs, io, path::Path, process::Command};

pub(crate) fn formula(platform: &Platform, name: &str, checksum: &str) -> String {
    include_str!("../osv-concierge.rb.in")
        .replace("@VERSION@", VERSION)
        .replace("@OS@", platform.os)
        .replace("@ARCH@", platform.arch)
        .replace("@ARCHIVE@", name)
        .replace("@SHA256@", checksum)
}

fn git(dir: &Path, args: &[&str]) -> io::Result<()> {
    let output = Command::new("git")
        .current_dir(dir)
        .env_clear()
        .env("PATH", env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_DATE", "@0 +0000")
        .env("GIT_COMMITTER_DATE", "@0 +0000")
        .args([
            "-c",
            "user.name=osv-concierge release",
            "-c",
            "user.email=release@osv-concierge.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "pack.threads=1",
        ])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "git {} failed: {}",
            args[0],
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

pub(crate) fn bundle(name: &str, archive: &[u8], formula: &str) -> io::Result<Vec<u8>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    fs::create_dir(dir.join("Formula"))?;
    fs::create_dir(dir.join("archives"))?;
    fs::write(dir.join("archives").join(name), archive)?;
    fs::write(dir.join("Formula/osv-concierge.rb"), formula)?;
    fs::write(dir.join("INSTALL.md"), include_bytes!("../INSTALL.md"))?;
    git(dir, &["init", "--template=", "--initial-branch=main"])?;
    git(
        dir,
        &[
            "add",
            "--",
            "Formula/osv-concierge.rb",
            "archives",
            "INSTALL.md",
        ],
    )?;
    git(
        dir,
        &["commit", "-m", &format!("Package osv-concierge {VERSION}")],
    )?;
    git(
        dir,
        &["bundle", "create", "tap.bundle", "HEAD", "refs/heads/main"],
    )?;
    git(dir, &["bundle", "verify", "tap.bundle"])?;
    fs::read(dir.join("tap.bundle"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_formula_pins_the_native_archive_without_building_or_starting_services() {
        let p = Platform::native().unwrap();
        let checksum = crate::sha(b"example");
        let ruby = formula(&p, "binary.tar.gz", &checksum);
        for value in [
            p.os,
            p.arch,
            VERSION,
            &checksum,
            "binary.tar.gz",
            "bin.install",
            "osv-concierge setup",
        ] {
            assert!(ruby.contains(value));
        }
        for forbidden in [
            "@ARCH",
            "@VERSION",
            "@OS@",
            "@SHA",
            "cargo build",
            "post_install",
            "https://",
            "system ",
        ] {
            assert!(!ruby.contains(forbidden));
        }
    }

    #[test]
    fn bundles_are_stable_and_contain_only_declared_files() {
        let one = bundle("sample.tar.gz", b"archive", "recipe").unwrap();
        assert_eq!(one, bundle("sample.tar.gz", b"archive", "recipe").unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("sample.bundle"), one).unwrap();
        git(dir, &["clone", "--template=", "sample.bundle", "tap"]).unwrap();
        let tap = dir.join("tap");
        assert_eq!(fs::read_dir(&tap).unwrap().count(), 4);
        assert_eq!(
            fs::read(tap.join("Formula/osv-concierge.rb")).unwrap(),
            b"recipe"
        );
        assert_eq!(
            fs::read(tap.join("archives/sample.tar.gz")).unwrap(),
            b"archive"
        );
    }
}
