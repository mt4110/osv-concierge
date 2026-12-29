use super::*;

struct Fixture {
    root: tempfile::TempDir,
    signer: String,
}

impl Fixture {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        assert!(
            Command::new("/usr/bin/ssh-keygen")
                .current_dir(root.path())
                .args(["-q", "-t", "ed25519", "-N", "", "-f", "test"])
                .status()?
                .success()
        );
        let signer = format!(
            "mt4110 {}",
            fs::read_to_string(root.path().join("test.pub"))?
        );
        Ok(Self { root, signer })
    }

    fn sign(&self, body: &str) -> Result<Vec<u8>> {
        let mut child = Command::new("/usr/bin/ssh-keygen")
            .current_dir(self.root.path())
            .args([
                "-Y",
                "sign",
                "-q",
                "-f",
                "test",
                "-n",
                "osv-concierge-lts",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(body.as_bytes())?;
        let result = child.wait_with_output()?;
        assert!(result.status.success());
        Ok(result.stdout)
    }

    fn run(&self, signer: &str, body: &str, archive: &[u8], now: u64) -> Result<()> {
        let signature = self.sign(body)?;
        update(self.root.path(), signer, now, |url, out, _| {
            let name = format!("lts-{}.txt", target()?);
            if url == format!("{REPO}/latest/download/{name}") {
                fs::write(out, body)?;
            } else if url == format!("{REPO}/latest/download/{name}.sig") {
                fs::write(out, &signature)?;
            } else {
                let v = body.split(' ').nth(1).unwrap();
                assert_eq!(
                    url,
                    format!(
                        "{REPO}/download/v{v}/osv-concierge-{v}-{}.tar.gz",
                        target()?
                    )
                );
                fs::write(out, archive)?;
            }
            Ok(())
        })
    }
}

fn archive(v: &str) -> Result<Vec<u8>> {
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        Default::default(),
    ));
    let script = format!("#!/bin/sh\necho osv-concierge {v}\n");
    let mut header = tar::Header::new_ustar();
    header.set_size(script.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    tar.append_data(&mut header, "osv-concierge", script.as_bytes())?;
    Ok(tar.into_inner()?.finish()?)
}

fn approval(version: &str, archive: &[u8]) -> String {
    format!(
        "lts-v1 {version} {} {} {} 100 200\n",
        target().unwrap(),
        "a".repeat(40),
        checksum(archive)
    )
}

#[test]
fn lts_only_moves_forward_and_recovers() -> Result<()> {
    let f = Fixture::new()?;
    let current = f.root.path().join("bin/osv-concierge");
    let a = archive("1.0.9")?;
    let first = approval("1.0.9", &a);
    f.run(&f.signer, &first, &a, 100)?;
    let old = fs::read_link(&current)?;
    let b = archive("1.0.10")?;
    let next = approval("1.0.10", &b);
    f.run(&f.signer, &first, &a, 110)?;
    assert!(f.run(&f.signer, &next, &a, 110).is_err());
    assert!(f.run(&f.signer, &approval("1.0.10", &a), &a, 110).is_err());
    assert!(f.run(&f.signer, &approval("1.0.9", &b), &b, 110).is_err());
    assert!(
        update(f.root.path(), &f.signer, 110, |_, _, _| Err(
            "offline".into()
        ))
        .is_err()
    );
    assert_eq!(fs::read_link(&current)?, old);
    let saved = f.root.path().join(format!("1.0.10-{}", checksum(&b)));
    fs::create_dir(&saved)?;
    fs::write(
        saved.join("osv-concierge"),
        "#!/bin/sh\necho osv-concierge 1.0.10\n",
    )?;
    fs::set_permissions(
        saved.join("osv-concierge"),
        fs::Permissions::from_mode(0o700),
    )?;
    f.run(&f.signer, &next, &b, 110)?;
    assert!(f.run(&f.signer, &first, &a, 110).is_err());
    assert_eq!(
        fs::canonicalize(&current)?,
        fs::canonicalize(saved.join("osv-concierge"))?
    );
    assert!(current.parent().unwrap().join(old).is_file());
    Ok(())
}

#[test]
fn reject_unapproved_updates_before_installing() -> Result<()> {
    let f = Fixture::new()?;
    let a = archive("1.0.0")?;
    let body = approval("1.0.0", &a);
    assert!(f.run(SIGNERS, &body, &a, 100).is_err());
    for now in [99, 200] {
        assert!(f.run(&f.signer, &body, &a, now).is_err());
    }
    for bad in [
        body.replace(target()?, "other"),
        body.replace(" 200", " 9999999"),
        approval("1.0.0-rc.1", &a),
    ] {
        assert!(f.run(&f.signer, &bad, &a, 100).is_err());
    }
    assert!(!f.root.path().join("bin/osv-concierge").exists());
    let lock = File::create(f.root.path().join("lock"))?;
    lock.lock()?;
    assert!(
        update(f.root.path(), &f.signer, 100, |_, _, _| panic!(
            "concurrent fetch"
        ))
        .is_err()
    );
    Ok(())
}

#[test]
fn ci_manifest_matches_updater_and_excludes_rc() -> Result<()> {
    let f = Fixture::new()?;
    let data = archive("2.1.3")?;
    let host = target()?;
    fs::write(
        f.root
            .path()
            .join(format!("osv-concierge-2.1.3-{host}.tar.gz")),
        &data,
    )?;
    let issue = |tag: &str| {
        Command::new("/bin/bash")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(["--noprofile", "--norc"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../ci/lts-manifest.sh"
            ))
            .args([tag, host, &"a".repeat(40)])
            .current_dir(f.root.path())
            .status()
    };
    assert!(!issue("v2.1.3-rc.1")?.success());
    assert!(issue("v2.1.3")?.success());
    let body = fs::read_to_string(f.root.path().join(format!("lts-{host}.txt")))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    f.run(&f.signer, &body, &data, now)?;
    assert!(f.root.path().join("bin/osv-concierge").is_file());
    Ok(())
}

#[test]
fn only_retry_busy_before_starting() {
    use io::ErrorKind::{ExecutableFileBusy, PermissionDenied};
    let mut calls = 0;
    let recovered = retry_busy(|| {
        calls += 1;
        if calls < 2 {
            Err(ExecutableFileBusy.into())
        } else {
            Ok(())
        }
    });
    assert!(recovered.is_ok());
    assert_eq!(calls, 2);
    for (kind, expected) in [(PermissionDenied, 1), (ExecutableFileBusy, 4)] {
        calls = 0;
        let error = retry_busy::<()>(|| {
            calls += 1;
            Err(kind.into())
        })
        .unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(calls, expected);
    }
}
