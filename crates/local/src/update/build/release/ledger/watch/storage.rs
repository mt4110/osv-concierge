//! A private signed intent is durable before publication. The final rename
//! publishes both external pins and the optional notification in one operation.
use super::*;
use std::{
    fs::{File, TryLockError},
    os::unix::fs::MetadataExt,
};
pub(super) const DOMAIN: &[u8] = b"osv-concierge/local-receipt/v1\0";
fn sync(path: &Path) -> Result<(), String> {
    File::open(path).and_then(|d| d.sync_all()).map_err(err)
}
pub(super) fn publish(from: &Path, to: &Path) -> Result<(), String> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fs::renameat_with(fs::CWD, from, fs::CWD, to, fs::RenameFlags::NOREPLACE).map_err(err)?;
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        if to.try_exists().map_err(err)? {
            return Err("destination occupied".into());
        }
        std::fs::rename(from, to).map_err(err)?;
    }
    sync(to.parent().ok_or("missing parent")?)?;
    sync(from.parent().ok_or("missing parent")?)
}

pub(super) fn lock(root: &Path) -> Result<File, String> {
    let dir = File::from(Bundle::open(root).map_err(err)?.0);
    if dir.metadata().map_err(err)?.mode() & 0o077 != 0 {
        return Err("watch anchor must be private".into());
    }
    dir.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => ANCHOR_BUSY.to_owned(),
        TryLockError::Error(error) => format!("{ANCHOR_BUSY}: {error}"),
    })?;
    Ok(dir)
}
pub(super) fn stage(prepared: &Prepared, root: &Path, database: bool) -> Result<Stage, String> {
    let parent = root.parent().ok_or("missing store parent")?;
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .prefix(".oc-stage-")
        .tempdir_in(parent)
        .map_err(err)?;
    let dir = Bundle::open(tmp.path()).map_err(err)?;
    prepared.write(&dir)?;
    sync(tmp.path())?;
    sync(parent)?;
    Ok(Stage {
        name: tmp
            .keep()
            .file_name()
            .ok_or("missing stage name")?
            .to_string_lossy()
            .into_owned(),
        sequence: prepared.chain.count + 1,
        database,
        files: prepared
            .files
            .iter()
            .map(|(k, b)| (k.clone(), digest(b)))
            .collect(),
    })
}
pub(super) fn install(c: &Config, s: &Stage) -> Result<(), String> {
    let root = Path::new(if s.database { &c.database } else { &c.journal });
    if !s.name.starts_with(".oc-stage-") || s.name.contains('/') {
        return Err("invalid staged path".into());
    }
    let src = root.parent().ok_or("missing store parent")?.join(&s.name);
    let dst = root.join(format!("{:012}", s.sequence));
    let present = dst.try_exists().map_err(err)?;
    if present == src.try_exists().map_err(err)? {
        return Err("missing or conflicting pending transaction".into());
    }
    let dir = Bundle::open(if present { &dst } else { &src }).map_err(err)?;
    for (file, pin) in &s.files {
        let limit = if file == "database.zip" {
            DATABASE_LIMIT
        } else {
            MAX_INPUT
        };
        let data = read_file(&dir.0, file, limit, "oversize staged file").map_err(err)?;
        if digest(&data.bytes) != *pin {
            return Err("staged content changed".into());
        }
    }
    if !present {
        publish(&src, &dst)?;
    }
    Ok(())
}

pub(super) fn prepare(
    root: &Path,
    r: &mut Receipt,
    signer: &SigningKey,
    events: Vec<Value>,
) -> Result<(), String> {
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .prefix(".receipt-")
        .tempdir_in(root)
        .map_err(err)?;
    let dir = Bundle::open(tmp.path()).map_err(err)?;
    if !events.is_empty() {
        let notice = json!({"schema":1,"number":r.number,"at":r.checked_at,"service":r.service,"last_scan_status":r.last_scan_status,"last_scan_at":r.last_scan_at,"journal_head":r.journal_head,"database_head":r.database_head,"events":events});
        let bytes = serde_json::to_vec_pretty(&notice).map_err(err)?;
        if bytes.len() as u64 > MAX_INPUT {
            return Err("notification too large".into());
        }
        store(&dir, "notification.json", bytes.as_slice()).map_err(err)?;
        r.notification = Some(digest(&bytes));
    }
    let bytes = serde_json::to_vec_pretty(&r).map_err(err)?;
    let signature = sign(signer, DOMAIN, &bytes)?;
    store(&dir, "receipt.json", bytes.as_slice()).map_err(err)?;
    store(&dir, "receipt.sig", signature.as_slice()).map_err(err)?;
    sync(tmp.path())?;
    publish(&tmp.keep(), &root.join("pending"))
}
pub(super) fn read(
    dir: &Bundle,
    ctx: &Context,
    n: u64,
    prev: &str,
) -> Result<(Receipt, String), String> {
    let bytes = dir.read("receipt.json").map_err(err)?;
    ctx.catalog
        .verify(Stream::Receipts, n, dir, &bytes, &ctx.public)?;
    let r = Receipt::parse(&bytes)?;
    if r.schema != 1 || r.number != n || r.previous != prev || r.config != ctx.id {
        return Err("watch receipt missing, reordered or configuration changed".into());
    }
    if let Some(head) = &r.archive_head {
        ctx.catalog.require_head(head)?;
    }
    if let Some(hash) = &r.notification {
        pin(&digest(&dir.read("notification.json").map_err(err)?), hash)?;
    }
    for item in Dir::read_from(&dir.0).map_err(err)? {
        let entry = item.map_err(err)?;
        match entry.file_name().to_str().map_err(err)? {
            "." | ".." | "receipt.json" | "receipt.sig" => (),
            "notification.json" if r.notification.is_some() => (),
            _ => return Err("unsigned file in watch record".into()),
        }
    }
    Ok((r, digest(&bytes)))
}

pub(super) struct Cursor {
    pub last: Option<Receipt>,
    pub head: String,
    pub pending: Option<Receipt>,
}
pub(super) fn published(ctx: &Context) -> Result<Cursor, String> {
    let chain = Chain::open(&ctx.root.join("records"))?;
    ctx.catalog.require(Stream::Receipts, chain.count)?;
    let mut last = None;
    let mut head = FIRST.to_owned();
    for n in 1..=chain.count {
        let (r, h) = read(&chain.entry(n)?, ctx, n, &head)?;
        head = h;
        last = Some(r);
    }
    Ok(Cursor {
        last,
        head,
        pending: None,
    })
}
pub(super) fn load(ctx: &Context) -> Result<Cursor, String> {
    let Cursor { last, head, .. } = published(ctx)?;
    let count = last.as_ref().map_or(0, |r| r.number);
    let path = ctx.root.join("pending");
    let pending = if path.try_exists().map_err(err)? {
        Some(read(&Bundle::open(&path).map_err(err)?, ctx, count + 1, &head)?.0)
    } else {
        None
    };
    Ok(Cursor {
        last,
        head,
        pending,
    })
}
pub(super) fn finalize(root: &Path, r: &Receipt) -> Result<(), String> {
    publish(
        &root.join("pending"),
        &root.join("records").join(format!("{:012}", r.number)),
    )
}
