//! Scheduled companion, never called by a scan. Only manages its own private bin directory.
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SIGNERS: &str = include_str!("../../ci/allowed_signers");
const REPO: &str = "https://github.com/mt4110/osv-concierge/releases";
const MAX_ARCHIVE: u64 = 64 << 20;
const MAX_CLI: u64 = 128 << 20;

fn target() -> Result<&'static str> {
    match (env::consts::OS, env::consts::ARCH) {
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("linux", "x86_64") if cfg!(target_env = "gnu") => Ok("x86_64-unknown-linux-gnu"),
        _ => Err("unsupported LTS platform".into()),
    }
}

fn version(s: &str) -> Result<[u32; 3]> {
    let mut v = [0; 3];
    let mut parts = s.split('.');
    for n in &mut v {
        let part = parts.next().ok_or("missing version field")?;
        *n = part.parse()?;
        if n.to_string() != part || part.len() > 9 {
            return Err("non-canonical LTS version".into());
        }
    }
    if parts.next().is_some() {
        return Err("unexpected version suffix".into());
    }
    Ok(v)
}

fn fetch(url: &str, out: &Path, limit: u64) -> Result<()> {
    let status = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--proto",
            "=https",
            "-fsSL",
            "--max-redirs",
            "5",
            "--max-time",
            "120",
            "--max-filesize",
            &limit.to_string(),
            "-o",
        ])
        .arg(out)
        .arg(url)
        .status()?;
    if !status.success() || fs::metadata(out)?.len() > limit {
        return Err("LTS download failed or oversized".into());
    }
    Ok(())
}

fn verify(dir: &Path, signers: &str) -> Result<String> {
    fs::write(dir.join("signers"), signers)?;
    let body = fs::read(dir.join("manifest"))?;
    let mut child = Command::new("/usr/bin/ssh-keygen")
        .current_dir(dir)
        .args([
            "-Y",
            "verify",
            "-f",
            "signers",
            "-I",
            "mt4110",
            "-n",
            "osv-concierge-lts",
            "-s",
            "manifest.sig",
        ])
        .stdin(Stdio::piped())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .ok_or("signature verifier")?
        .write_all(&body);
    if !child.wait()?.success() {
        return Err("untrusted LTS signature".into());
    }
    written?;
    Ok(String::from_utf8(body)?)
}

fn checksum(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        write!(hex, "{b:02x}").unwrap();
    }
    hex
}

fn valid_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// A concurrently spawning child can briefly inherit a writable descriptor on Linux.
// Retry only a refused exec, never a process that started and returned an error.
fn retry_busy<T>(mut start: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for delay in [10, 30, 100] {
        match start() {
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
            result => return result,
        }
    }
    start()
}

fn update(
    root: &Path,
    signers: &str,
    now: u64,
    download: impl Fn(&str, &Path, u64) -> Result<()>,
) -> Result<()> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("lock"))?;
    lock.try_lock()?;
    let stage = tempfile::tempdir_in(root)?;
    let dir = stage.path();
    let platform = target()?;
    let base = format!("{REPO}/latest/download/lts-{platform}.txt");
    download(&base, &dir.join("manifest"), 1024)?;
    download(&format!("{base}.sig"), &dir.join("manifest.sig"), 4096)?;
    let body = verify(dir, signers)?;
    let fields: Vec<_> = body.trim_end().split(' ').collect();
    let ["lts-v1", release, host, commit, digest, start, end] = fields[..] else {
        return Err("invalid LTS approval".into());
    };
    let (from, until) = (start.parse::<u64>()?, end.parse::<u64>()?);
    if host != platform
        || !valid_hex(commit, 40)
        || !valid_hex(digest, 64)
        || !(from..until).contains(&now)
        || until - from > 30 * 86400
    {
        return Err("LTS approval expired, premature or for another platform".into());
    }
    let next = version(release)?;
    let bin = root.join("bin");
    fs::create_dir_all(&bin)?;
    let current = bin.join("osv-concierge");
    let id = format!("{release}-{digest}");
    match fs::read_link(&current) {
        Ok(link) => {
            let prev = link
                .parent()
                .and_then(Path::file_name)
                .and_then(|s| s.to_str())
                .ok_or("invalid installed LTS")?;
            let (old, hash) = prev.split_once('-').ok_or("invalid installed version")?;
            if !valid_hex(hash, 64) || link != Path::new("..").join(prev).join("osv-concierge") {
                return Err("unmanaged binary".into());
            }
            if prev == id && current.is_file() {
                println!("LTS {release} already installed");
                return Ok(());
            }
            if next <= version(old)? {
                return Err("LTS rollback or version reuse".into());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let file = format!("osv-concierge-{release}-{platform}.tar.gz");
    let archive = dir.join("archive");
    download(
        &format!("{REPO}/download/v{release}/{file}"),
        &archive,
        MAX_ARCHIVE,
    )?;
    let bytes = fs::read(archive)?;
    if checksum(&bytes) != digest {
        return Err("archive digest mismatch".into());
    }
    // Never unpack remote paths, links or permissions.
    let generation = dir.join("generation");
    fs::create_dir(&generation)?;
    let executable = generation.join("osv-concierge");
    let mut tar = tar::Archive::new(GzDecoder::new(bytes.as_slice()).take(MAX_CLI + (32 << 20)));
    for item in tar.entries()? {
        let mut entry = item?;
        if entry.path_bytes().as_ref() == b"osv-concierge" {
            if !entry.header().entry_type().is_file() || entry.size() > MAX_CLI {
                return Err("invalid binary entry".into());
            }
            let mut output = File::create_new(&executable)?;
            if io::copy(&mut entry, &mut output)? != entry.size() {
                return Err("short binary".into());
            }
            output.set_permissions(fs::Permissions::from_mode(0o700))?;
            output.sync_all()?;
        }
    }
    let probe = retry_busy(|| Command::new(&executable).arg("--version").output())?;
    if !probe.status.success() || probe.stdout != format!("osv-concierge {release}\n").as_bytes() {
        return Err("LTS executable version mismatch".into());
    }
    let dest = root.join(&id);
    if dest.try_exists()? {
        // Resume after interruption between saving the generation and switching the link.
        if fs::read(dest.join("osv-concierge"))? != fs::read(&executable)? {
            return Err("damaged saved generation".into());
        }
    } else {
        fs::rename(generation, &dest)?;
    }
    symlink(
        Path::new("..").join(id).join("osv-concierge"),
        dir.join("next"),
    )?;
    fs::rename(dir.join("next"), current)?;
    println!("LTS {release} installed ({commit})");
    Ok(())
}

fn main() -> Result<()> {
    let exe = env::current_exe()?;
    let root = exe.parent().ok_or("missing install directory")?;
    if exe.file_name().and_then(|s| s.to_str()) != Some("update-lts")
        || root.metadata()?.permissions().mode() & 0o077 != 0
    {
        return Err("install update-lts in a private directory first".into());
    }
    update(
        root,
        SIGNERS,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        fetch,
    )
}

#[cfg(test)]
#[path = "lts_update/tests.rs"]
mod tests;
