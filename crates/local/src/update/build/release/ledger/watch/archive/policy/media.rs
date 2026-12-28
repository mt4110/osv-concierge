//! Use descriptors rooted on the enrolled filesystem for every media write.
use super::*;
use std::os::unix::fs::MetadataExt;
const MEDIA_DOMAIN: &[u8] = b"osv-concierge/archive-medium/v1\0";
const MEMBERS: [&str; 4] = [
    "checkpoint.json",
    "checkpoint.sig",
    "index.bin",
    "history.gz",
];

fn device(dir: &Bundle) -> Result<u64, String> {
    Ok(File::from(rustix::io::dup(&dir.0).map_err(err)?)
        .metadata()
        .map_err(err)?
        .dev())
}
fn mount(path: &Path) -> Result<Option<Bundle>, String> {
    let parent = path.parent().ok_or("absolute mount point required")?;
    if !path.is_absolute() || parent.canonicalize().map_err(err)? != parent {
        return Err("canonical mount parent required".into());
    }
    let dir = match Bundle::open(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(err(e)),
    };
    if device(&dir)? == std::fs::metadata(parent).map_err(err)?.dev() {
        return Ok(None);
    }
    Ok(Some(dir))
}
fn project(id: &str) -> Result<String, String> {
    Ok(format!(
        "osv-concierge-{}",
        id.strip_prefix("sha256:").ok_or("invalid config digest")?
    ))
}
fn open(parent: &Bundle, name: &str) -> Result<Bundle, String> {
    Ok(Bundle(open_dir(&parent.0, name).map_err(err)?))
}
fn mkdir(parent: &Bundle, name: &str) -> Result<Bundle, String> {
    fs::mkdirat(&parent.0, name, Mode::RWXU).map_err(err)?;
    open(parent, name)
}
fn private(dir: &Bundle) -> Result<File, String> {
    let fd = File::from(rustix::io::dup(&dir.0).map_err(err)?);
    if fd.metadata().map_err(err)?.permissions().mode() & 0o077 != 0 {
        return Err("archive medium project directory must be private".into());
    }
    Ok(fd)
}
fn staging_name() -> Result<String, String> {
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(err)?;
    Ok(digest(&nonce))
}
fn publish(from: &Bundle, name: &str, to: &Bundle, target: &str) -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fs::renameat_with(&from.0, name, &to.0, target, fs::RenameFlags::NOREPLACE).map_err(err)?;
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        match fs::statat(&to.0, target, fs::AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => (),
            _ => return Err("archive medium target occupied".into()),
        }
        fs::renameat(&from.0, name, &to.0, target).map_err(err)?;
    }
    fs::fsync(&to.0).map_err(err)?;
    fs::fsync(&from.0).map_err(err)
}
fn ensure_distinct(dir: &Bundle, ctx: &Context) -> Result<(), String> {
    let id = device(dir)?;
    for live in roots(ctx)
        .into_iter()
        .flatten()
        .chain([ctx.root.to_owned()])
    {
        if std::fs::metadata(live).map_err(err)?.dev() == id {
            return Err("archive medium must be a different filesystem from live stores".into());
        }
    }
    Ok(())
}
pub fn enroll(config: &Path, anchor: &Path, path: &Path) -> Result<Value, String> {
    let ctx = Context::open(config, anchor)?;
    let root = mount(path)?.ok_or("archive medium is not mounted")?;
    ensure_distinct(&root, &ctx)?;
    let nonce = staging_name()?;
    let name = format!(".enroll-{}", nonce.trim_start_matches("sha256:"));
    let stage = mkdir(&root, &name)?;
    let body =
        serde_json::to_vec(&json!({"schema":1,"config":ctx.id,"nonce":nonce})).map_err(err)?;
    let sig = sign(&ctx.signer()?, MEDIA_DOMAIN, &body)?;
    store(&stage, "media.json", body.as_slice()).map_err(err)?;
    store(&stage, "media.sig", sig.as_slice()).map_err(err)?;
    mkdir(&stage, "pending")?;
    mkdir(&stage, "generations")?;
    fs::fsync(&stage.0).map_err(err)?;
    publish(&root, &name, &root, &project(&ctx.id)?)?;
    Ok(json!({"action":"enrolled","media_pin":digest(&body),"media_head":FIRST}))
}
pub(super) struct Mirrored {
    pub head: String,
    pub copied: usize,
    pub abandoned: usize,
    pub device: u64,
    pub base: PathBuf,
}
pub(super) fn sync(ctx: &Context, p: &Policy, expected: &str) -> Result<Option<Mirrored>, String> {
    let mount_path = Path::new(&p.mount);
    let Some(root) = mount(mount_path)? else {
        return Ok(None);
    };
    ensure_distinct(&root, ctx)?;
    let component = project(&ctx.id)?;
    let project = open(&root, &component)?;
    if device(&root)? != device(&project)? {
        return Err("archive project crosses a mount boundary".into());
    }
    let lock = private(&project)?;
    lock.try_lock().map_err(|_| "archive medium is busy")?;
    let body = project.read("media.json").map_err(err)?;
    pin(&digest(&body), &p.media_pin)?;
    signature::verify(
        &project,
        "media.sig",
        &ctx.public,
        &[MEDIA_DOMAIN, &body].concat(),
    )?;
    let value: Value = serde_json::from_slice(&body).map_err(err)?;
    if value["schema"] != 1 || value["config"] != ctx.id {
        return Err("archive medium belongs to another configuration".into());
    }
    let staging = open(&project, "pending")?;
    let chain = Chain::from_bundle(open(&project, "generations")?)?;
    if device(&staging)? != device(&project)? || device(&chain.root)? != device(&project)? {
        return Err("archive directories cross a mount boundary".into());
    }
    let mut mirrored = Catalog::empty();
    mirrored.read_chain(&chain, &ctx.id, &ctx.public)?;
    if !mirrored.supports(expected) {
        return Err("archive medium is behind its independently pinned head".into());
    }
    let have = mirrored.generations.len();
    if ctx.catalog.head_at(have) != Some(&mirrored.head) {
        return Err("archive medium and live generations diverged".into());
    }
    // Only unpublished files created by this project can be removed here.
    let abandoned = clear_pending(&staging, false)?;
    let total = ctx.catalog.generations.len();
    if have == total {
        fs::fsync(&chain.root.0).map_err(err)?;
        fs::fsync(&staging.0).map_err(err)?;
    } else {
        let local = Chain::open(&ctx.root.join("generations"))?;
        for i in have..total {
            let seal = &ctx.catalog.generations[i];
            let src = local.entry(seal.generation)?;
            let name = staging_name()?.trim_start_matches("sha256:").to_owned();
            let stage = mkdir(&staging, &name)?;
            copy(&src, &stage, &project, p.staging_reserve_bytes)?;
            fs::fsync(&stage.0).map_err(err)?;
            mirrored.push(&stage, &ctx.id, &ctx.public)?;
            pin(
                &mirrored.head,
                ctx.catalog
                    .head_at(i + 1)
                    .ok_or("missing local generation")?,
            )?;
            publish(
                &staging,
                &name,
                &chain.root,
                &format!("{:012}", seal.generation),
            )?;
        }
    }
    Ok(Some(Mirrored {
        head: mirrored.head,
        copied: total - have,
        abandoned,
        device: device(&project)?,
        base: mount_path.join(component).join("generations"),
    }))
}
fn copy(src: &Bundle, stage: &Bundle, media: &Bundle, reserve: u64) -> Result<(), String> {
    for name in MEMBERS {
        let limit = if name == "history.gz" {
            MAX_RAW
        } else {
            MAX_INPUT
        };
        let (file, _) = crate::files::open_regular(&src.0, name, limit, "oversized archive member")
            .map_err(err)?;
        let bytes = file.metadata().map_err(err)?.len();
        if free(media)?.saturating_sub(reserve) < bytes.saturating_add(64 * 1024) {
            return Err("archive medium has insufficient staging capacity".into());
        }
        store(stage, name, std::io::Read::take(file, limit + 1)).map_err(err)?;
    }
    Ok(())
}

pub(super) fn clear_local(anchor: &Path) -> Result<(), String> {
    let parent = Bundle::open(anchor).map_err(err)?;
    let staging = open(&parent, LOCAL_STAGING)?;
    let _private = private(&staging)?;
    if device(&parent)? != device(&staging)? {
        return Err("local archive staging crosses a mount boundary".into());
    }
    clear_pending(&staging, true)?;
    Ok(())
}
fn clear_pending(staging: &Bundle, local: bool) -> Result<usize, String> {
    let mut cleared = 0;
    for entry in Dir::read_from(&staging.0).map_err(err)? {
        let entry = entry.map_err(err)?;
        let name = entry.file_name().to_str().map_err(err)?;
        if matches!(name, "." | "..") {
            continue;
        }
        if name.len() != 64
            || !name.bytes().all(|b| {
                if local {
                    b.is_ascii_alphanumeric()
                } else {
                    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
                }
            })
        {
            return Err("unknown entry in media staging area".into());
        }
        let stage = open(staging, name)?;
        let _private = private(&stage)?;
        if device(&stage)? != device(staging)? {
            return Err("unexpected mount under media staging".into());
        }
        let mut files = Vec::new();
        for file in Dir::read_from(&stage.0).map_err(err)? {
            let file = file.map_err(err)?;
            let member = file.file_name().to_str().map_err(err)?;
            if matches!(member, "." | "..") {
                continue;
            }
            if !MEMBERS.contains(&member) {
                return Err("unknown member in media staging area".into());
            }
            let stat = fs::statat(&stage.0, member, fs::AtFlags::SYMLINK_NOFOLLOW).map_err(err)?;
            if !fs::FileType::from_raw_mode(stat.st_mode).is_file() || stat.st_nlink != 1 {
                return Err("unexpected file type in media staging area".into());
            }
            files.push(member.to_owned());
        }
        for member in files {
            fs::unlinkat(&stage.0, member.as_str(), fs::AtFlags::empty()).map_err(err)?;
        }
        fs::unlinkat(&staging.0, name, fs::AtFlags::REMOVEDIR).map_err(err)?;
        cleared += 1;
    }
    if cleared > 0 {
        fs::fsync(&staging.0).map_err(err)?;
    }
    Ok(cleared)
}
