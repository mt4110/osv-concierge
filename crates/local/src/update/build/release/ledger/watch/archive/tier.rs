//! Reclaim payloads only after a verified copy exists and the cutoff is durable.
mod reader;
use super::*;
use concierge_core::update::rescan::archive::Retirement;
pub(in crate::update::build::release::ledger) use reader::Payloads;
use std::io::Write;

const DOMAIN: &[u8] = b"osv-concierge/watch-retirement/v1\0";
const MARKER: &str = "retired";
const TIERS: [Stream; 3] = [Stream::Database, Stream::Journal, Stream::Inbox];

impl Catalog {
    pub(in crate::update::build::release::ledger::watch) fn load_retirement(
        &mut self,
        anchor: &Path,
        id: &str,
        key: &VerifyingKey,
    ) -> Result<(), String> {
        let dir = Bundle::open(anchor).map_err(err)?;
        let bytes = match dir.read(MARKER) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(err(e)),
        };
        let (sig, body) = bytes
            .split_at_checked(64)
            .ok_or("truncated retirement marker")?;
        let sig = ed25519_dalek::Signature::from_slice(sig).map_err(err)?;
        key.verify_strict(&[DOMAIN, body].concat(), &sig)
            .map_err(err)?;
        let retired = Retirement::parse(body, id)?;
        let number = usize::try_from(retired.generation).map_err(err)?;
        let generation = self
            .generations
            .get(number - 1)
            .ok_or("missing retirement generation")?;
        let hash = self
            .generations
            .get(number)
            .map_or(self.head.as_str(), |g| g.previous.as_str());
        pin(hash, &retired.checkpoint)?;
        for k in Stream::ALL {
            let i = k as usize;
            if retired.through[i] > generation.through[i]
                || (!TIERS.contains(&k) && retired.through[i] != 0)
            {
                return Err("invalid retirement range".into());
            }
        }
        self.retirement = Some(retired);
        Ok(())
    }
}
pub(super) fn copy_generations(src: &Path, dest: &Path, count: u64) -> Result<(), String> {
    let chain = Chain::open(src)?;
    for n in 1..=count {
        let from = chain.entry(n)?;
        let to = output(&dest.join(format!("{n:012}")))?;
        for name in [
            "checkpoint.json",
            "checkpoint.sig",
            "index.bin",
            "history.gz",
        ] {
            let max = if name == "history.gz" {
                MAX_RAW
            } else {
                MAX_INPUT
            };
            let (file, _) =
                crate::files::open_regular(&from.0, name, max, "oversized generation member")
                    .map_err(err)?;
            store(&to, name, std::io::Read::take(file, max + 1)).map_err(err)?;
        }
        fs::fsync(&to.0).map_err(err)?;
    }
    fs::fsync(Bundle::open(dest).map_err(err)?.0).map_err(err)
}
pub fn export(config: &Path, base: &Path, expected: &str, dest: &Path) -> Result<Value, String> {
    let bytes = input(config)?;
    let c = Config::parse(&bytes)?;
    let (public, id) = identity(&c, &bytes)?;
    let source = base.canonicalize().map_err(err)?;
    let parent = dest.parent().ok_or("missing export parent")?;
    if !dest.is_absolute()
        || parent.canonicalize().map_err(err)? != parent
        || dest.try_exists().map_err(err)?
    {
        return Err("new absolute export destination with canonical parent required".into());
    }
    separate(dest, &source)?;
    if source.file_name().is_some_and(|name| name == "generations")
        && let Some(anchor) = source.parent().filter(|p| p.join("records").exists())
    {
        separate(dest, anchor)?;
    }
    for live in [
        Some(c.database.as_str()),
        Some(c.journal.as_str()),
        Some(c.proof.as_str()),
        c.plan.as_deref(),
        c.delivery.as_ref().map(|d| d.outbox.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        separate(dest, Path::new(live))?;
    }
    let catalog = Catalog::open(&source, &id, &public)?;
    pin(&catalog.head, expected)?;
    if catalog.generations.is_empty() {
        return Err("no archive generations to export".into());
    }
    let tmp = tempfile::Builder::new()
        .prefix(".archive-copy-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(err)?;
    copy_generations(&source, tmp.path(), catalog.generations.len() as u64)?;
    pin(&Catalog::open(tmp.path(), &id, &public)?.head, expected)?;
    storage::publish(tmp.path(), dest)?;
    Ok(json!({"action":"exported","archive_head":expected,"generations":catalog.generations.len()}))
}
fn separate(a: &Path, b: &Path) -> Result<(), String> {
    if a.starts_with(b) || b.starts_with(a) {
        Err("backup overlaps existing evidence store".into())
    } else {
        Ok(())
    }
}
fn eligibility(ctx: &Context, paths: &Roots) -> Result<Position, String> {
    let last = storage::load(ctx)?.last.ok_or("watch not initialized")?;
    let mut through = [0; STREAMS];
    for k in [Stream::Database, Stream::Journal] {
        let i = k as usize;
        let chain = Chain::open(paths[i].as_deref().ok_or("missing live stream")?)?;
        through[i] = ctx.catalog.count(k).min(chain.count.saturating_sub(1));
    }
    if let Some(q) = last.queue {
        let i = Stream::Inbox as usize;
        let chain = Chain::open(paths[i].as_deref().ok_or("missing live inbox")?)?;
        for n in 1..=ctx
            .catalog
            .count(Stream::Inbox)
            .min(chain.count.saturating_sub(1))
        {
            let dir = chain.entry(n)?;
            let bytes = dir.read("entry.json").map_err(err)?;
            ctx.catalog
                .verify(Stream::Inbox, n, &dir, &bytes, &ctx.public)?;
            let row: concierge_core::update::rescan::queue::Entry =
                serde_json::from_slice(&bytes).map_err(err)?;
            if row.sequence > q.through {
                break;
            }
            through[i] = n;
        }
    }
    Ok(through)
}
pub fn retire(cfg: &Path, anchor: &Path, expected: &str, backup: &Path) -> Result<Value, String> {
    retire_with_limit(cfg, anchor, expected, backup, None)
}
pub(super) fn retire_with_limit(
    cfg: &Path,
    anchor: &Path,
    expected: &str,
    backup: &Path,
    limit: Option<(Position, u64)>,
) -> Result<Value, String> {
    // Verify the separate copy before taking any monitor or intake locks.
    let bytes = input(cfg)?;
    let config = Config::parse(&bytes)?;
    let (public, id) = identity(&config, &bytes)?;
    let backup = backup.canonicalize().map_err(err)?;
    separate(&backup, anchor)?;
    let copy = if let Some((_, device)) = limit {
        use std::os::unix::fs::MetadataExt;
        let dir = Bundle::open(&backup).map_err(err)?;
        let fd = File::from(rustix::io::dup(&dir.0).map_err(err)?);
        if fd.metadata().map_err(err)?.dev() != device
            || std::fs::metadata(anchor).map_err(err)?.dev() == device
        {
            return Err("archive medium detached before retirement".into());
        }
        let mut copy = Catalog::empty();
        copy.read_chain(&Chain::from_bundle(dir)?, &id, &public)?;
        copy
    } else {
        Catalog::open(&backup, &id, &public)?
    };
    pin(&copy.head, expected)?;

    let anchor_lock = storage::lock(anchor)?;
    let mut ctx = Context::open(cfg, anchor)?;
    pin(&ctx.id, &id)?;
    let held = locks(&ctx)?;
    pin(&ctx.catalog.head, expected)?;
    if ctx.catalog.generations.is_empty() {
        return Err("no archive generations to retire".into());
    }
    let paths = roots(&ctx);
    for path in paths
        .iter()
        .flatten()
        .map(PathBuf::as_path)
        .chain([anchor, Path::new(&ctx.config.proof)])
    {
        separate(&backup, path)?;
    }
    // Acquire a separate lock to serialize reclamation after releasing monitor locks.
    let gate = anchor.join("archive-maintenance");
    if !gate.try_exists().map_err(err)? {
        output(&gate)?;
        fs::fsync(Bundle::open(anchor).map_err(err)?.0).map_err(err)?;
    }
    let _reclamation = storage::lock(&gate)?;
    ctx.catalog.full = true;
    audit(&ctx)?;
    let mut through = eligibility(&ctx, &paths)?;
    if let Some((limit, _)) = limit {
        for (i, n) in through.iter_mut().enumerate() {
            let prior = ctx.catalog.retirement.as_ref().map_or(0, |r| r.through[i]);
            *n = (*n).min(limit[i]).max(prior);
        }
    }
    if let Some(old) = &ctx.catalog.retirement
        && old.through.iter().zip(through).any(|(&a, b)| a > b)
    {
        return Err("retirement would roll back".into());
    }
    if through.iter().all(|&n| n == 0) {
        return Ok(
            json!({"action":"unchanged","archive_head":expected,"reclaimed_files":0,"cutoffs":through}),
        );
    }
    if ctx
        .catalog
        .retirement
        .as_ref()
        .is_none_or(|r| r.through != through || r.checkpoint != expected)
    {
        let marker = Retirement {
            schema: 1,
            config: ctx.id.clone(),
            checkpoint: expected.into(),
            generation: ctx.catalog.generations.len() as u64,
            through,
        };
        let bytes = serde_json::to_vec(&marker).map_err(err)?;
        let sig = sign(&ctx.signer()?, DOMAIN, &bytes)?;
        let mut stage = tempfile::NamedTempFile::new_in(anchor).map_err(err)?;
        stage.write_all(&sig).map_err(err)?;
        stage.write_all(&bytes).map_err(err)?;
        stage.as_file().sync_all().map_err(err)?;
        stage.persist(anchor.join(MARKER)).map_err(err)?;
    }
    fs::fsync(Bundle::open(anchor).map_err(err)?.0).map_err(err)?;
    ctx.catalog.load_retirement(anchor, &ctx.id, &ctx.public)?;
    if ctx
        .catalog
        .retirement
        .as_ref()
        .is_none_or(|r| r.through != through || r.checkpoint != expected)
    {
        return Err("retirement marker not durable".into());
    }
    drop(held);
    drop(anchor_lock);

    let files = reclaim(&ctx, &paths, through)?;
    Ok(
        json!({"action":"retired","archive_head":expected,"reclaimed_files":files,"cutoffs":through}),
    )
}
fn reclaim(ctx: &Context, paths: &Roots, through: Position) -> Result<u64, String> {
    let mut files = 0;
    for k in TIERS {
        let i = k as usize;
        if through[i] == 0 {
            continue;
        }
        let chain = Chain::open(paths[i].as_deref().ok_or("missing live payload stream")?)?;
        let mut archive = Payloads::new(Some(&ctx.catalog), k);
        for n in 1..=through[i] {
            let dir = chain.entry(n)?;
            let members = match k {
                Stream::Journal => {
                    let bytes = dir.read("segment.json").map_err(err)?;
                    ctx.catalog.verify(k, n, &dir, &bytes, &ctx.public)?;
                    Segment::parse(&bytes)?
                        .files
                        .into_iter()
                        .collect::<Vec<_>>()
                }
                Stream::Database => {
                    let key = signature::trusted(ctx.config.database_public.as_ref())?;
                    let (release, _, _) = database::authenticate(&dir, &key)?;
                    vec![("database.zip".into(), release.sha256)]
                }
                Stream::Inbox => {
                    let bytes = dir.read("entry.json").map_err(err)?;
                    ctx.catalog.verify(k, n, &dir, &bytes, &ctx.public)?;
                    let entry: concierge_core::update::rescan::queue::Entry =
                        serde_json::from_slice(&bytes).map_err(err)?;
                    vec![("capture.json".into(), entry.sha256)]
                }
                _ => return Err("invalid retirement stream".into()),
            };
            let mut count = 0;
            for (name, expected) in members {
                if name == codec::meta(k) || name.ends_with(".sig") {
                    return Err("cannot retire signature metadata".into());
                }
                pin(&digest(&archive.read(&dir, n, &name)?), &expected)?;
                match fs::unlinkat(&dir.0, name.as_str(), fs::AtFlags::empty()) {
                    Ok(()) => count += 1,
                    Err(rustix::io::Errno::NOENT) => (),
                    Err(e) => return Err(err(e)),
                }
            }
            if count > 0 {
                fs::fsync(&dir.0).map_err(err)?;
            }
            files += count;
            if count > 0 && n % 16 == 0 {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
    Ok(files)
}
