//! Each generation signs a bounded compressed delta and a recorder signature index.
mod catalog;
mod codec;
mod policy;
mod restore;
pub use policy::{Maintenance, enroll_media, maintain};
mod tier;
use super::*;
pub(in crate::update::build::release::ledger) use catalog::Catalog;
use concierge_core::update::rescan::archive::{MAX_RAW, MAX_RECORDS, Position, STREAMS, Seal};
pub use restore::recover;
use sha2::{Digest, Sha256};
use std::{fs::File, path::PathBuf};
pub(in crate::update::build::release::ledger) use tier::Payloads;
pub use tier::{export, retire};

type Roots = [Option<PathBuf>; STREAMS];
fn roots(ctx: &Context) -> Roots {
    let c = &ctx.config;
    [
        Some(PathBuf::from(&c.database)),
        Some(PathBuf::from(&c.journal)),
        Some(ctx.root.join("records")),
        (c.schema >= 2).then(|| ctx.root.join("inbox")),
        c.delivery
            .as_ref()
            .map(|d| Path::new(&d.outbox).join("records")),
        c.delivery.as_ref().map(|_| ctx.root.join("guards")),
    ]
}
fn positions(paths: &Roots, ctx: &Context) -> Result<(Position, [String; STREAMS]), String> {
    let mut pos = [0; STREAMS];
    let mut heads = std::array::from_fn(|_| FIRST.to_owned());
    for k in Stream::ALL {
        let i = k as usize;
        if let Some(path) = &paths[i] {
            if k == Stream::Source {
                (pos[i], heads[i]) = delivery::frames(ctx, u64::MAX, |_| Ok(()))?;
                continue;
            }
            let chain = Chain::open(path)?;
            pos[i] = chain.count;
            if chain.count > 0 {
                heads[i] = digest(
                    &chain
                        .entry(chain.count)?
                        .read(codec::meta(k))
                        .map_err(err)?,
                );
            }
        }
    }
    Ok((pos, heads))
}
fn audit(ctx: &Context) -> Result<Value, String> {
    let cursor = storage::load(ctx)?;
    if cursor.pending.is_some() {
        return Err("recover pending watch operation before archival".into());
    }
    let last = cursor.last.ok_or("watch not initialized")?;
    let state = ctx.inspect(&last)?;
    if ctx.config.delivery.is_some() {
        delivery::audit(ctx, &last, state.queue.as_ref().ok_or("missing inbox")?)?;
    }
    let c = &ctx.catalog;
    Ok(
        json!({"verified":true,"mode":if c.full{"full"}else{"incremental"},
        "archive_head":c.head,"generations":c.generations.len(),"receipt_head":cursor.head,
        "journal_head":last.journal_head,"database_head":last.database_head,
        "rounds":state.last.map_or(0,|s|s.total_rounds),"recorder_signatures_verified":c.verified.get(),
        "recorder_signatures_reused":c.reused.get()}),
    )
}
fn locks(ctx: &Context) -> Result<Vec<File>, String> {
    let mut held = Vec::new();
    if ctx.config.schema >= 2 {
        held.push(storage::lock(&ctx.root.join("inbox"))?);
    }
    if let Some(p) = &ctx.config.delivery {
        held.push(storage::lock(Path::new(&p.outbox))?);
        held.push(storage::lock(&ctx.root.join("guards"))?);
    }
    Ok(held)
}
pub fn list(config: &Path, base: &Path, expected: &str) -> Result<Value, String> {
    let bytes = input(config)?;
    let config = Config::parse(&bytes)?;
    let (public, id) = identity(&config, &bytes)?;
    let catalog = Catalog::open(base, &id, &public)?;
    pin(&catalog.head, expected)?;
    Ok(
        json!({"archive_head":catalog.head,"streams":Stream::ALL.map(Stream::path),"generations":catalog.generations}),
    )
}
pub fn check(config: &Path, anchor: &Path, expected: &str, full: bool) -> Result<Value, String> {
    let _anchor = storage::lock(anchor)?;
    let mut ctx = Context::open(config, anchor)?;
    let _held = locks(&ctx)?;
    pin(&ctx.catalog.head, expected)?;
    ctx.catalog.full = full;
    audit(&ctx)
}

pub fn seal(config: &Path, anchor: &Path, expected: &str) -> Result<Value, String> {
    let _anchor = storage::lock(anchor)?;
    let mut ctx = Context::open(config, anchor)?;
    let _held = locks(&ctx)?;
    pin(&ctx.catalog.head, expected)?;
    write_generation(&mut ctx, None, MAX_RAW)
}
fn write_generation(
    ctx: &mut Context,
    schedule: Option<concierge_core::update::rescan::archive::policy::Stamp>,
    budget: u64,
) -> Result<Value, String> {
    let anchor = ctx.root;
    let paths = roots(ctx);
    let (through, heads) = positions(&paths, ctx)?;
    let from = ctx.catalog.positions();
    let expected = ctx.catalog.head.clone();
    let changes = through
        .iter()
        .zip(from)
        .map(|(&b, a)| b.saturating_sub(a))
        .sum::<u64>();
    if changes > MAX_RECORDS {
        return Err("too many new records for one generation".into());
    }
    ctx.catalog.full = true;
    audit(ctx)?;
    if changes == 0 {
        return Ok(
            json!({"action":"unchanged","archive_head":expected,"generations":ctx.catalog.generations.len()}),
        );
    }
    let base = anchor.join("generations");
    if !base.try_exists().map_err(err)? {
        output(&base)?;
        File::open(anchor).and_then(|f| f.sync_all()).map_err(err)?;
    }
    let generation = ctx.catalog.generations.len() as u64 + 1;
    let mut seal = Seal {
        schema: 1,
        config: ctx.id.clone(),
        generation,
        previous: expected,
        from,
        through,
        heads,
        raw_bytes: 0,
        compressed_bytes: 0,
        archive_sha256: String::new(),
        index_sha256: String::new(),
        schedule,
    };
    let mut builder = tempfile::Builder::new();
    builder.permissions(std::fs::Permissions::from_mode(0o700));
    let managed = anchor.join(policy::LOCAL_STAGING);
    let parent = if seal.schedule.is_some() {
        builder.prefix("").rand_bytes(64);
        &managed
    } else {
        builder.prefix(".generation-");
        anchor
    };
    let tmp = builder.tempdir_in(parent).map_err(err)?;
    let dir = Bundle::open(tmp.path()).map_err(err)?;
    codec::pack(&dir, &paths, &mut seal, ctx, budget)?;
    catalog::issue(&dir, &ctx.signer()?, &seal)?;
    fs::fsync(&dir.0).map_err(err)?;
    ctx.catalog.push(&dir, &ctx.id, &ctx.public)?;
    if positions(&paths, ctx)? != (seal.through, seal.heads.clone()) {
        return Err("history changed during sealing".into());
    }
    // Recheck the delta as actually serialized before the exclusive rename.
    codec::unpack(&dir, &seal, &paths, Some(ctx))?;
    storage::publish(&tmp.keep(), &base.join(format!("{generation:012}")))?;
    Ok(
        json!({"action":"sealed","archive_head":ctx.catalog.head,"checkpoint":seal,"records_added":changes}),
    )
}
