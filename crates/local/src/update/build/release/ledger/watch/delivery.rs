//! A collector never needs the recorder's secret. Sending and checking
//! progress never create a collector heartbeat or advance a monitor tick.
mod guard;
mod space;
pub use guard::capacity;
mod source;
use super::*;
use concierge_core::update::rescan::delivery::{Guard, Item, Policy, Pulse, Source};
pub use guard::{check, verify};
pub use source::Intake;
pub(super) use source::frames;
pub use source::{
    batch, check as collector_check, collect, export, ingest, init, restore, retire, seal,
};
const SOURCE: &[u8] = b"osv-concierge/collector/v1\0";
pub(super) const GUARD: &[u8] = b"osv-concierge/watchdog/v1\0";

fn policy(c: &Config) -> Result<&Policy, String> {
    c.delivery
        .as_ref()
        .ok_or_else(|| "delivery requires watch schema 3".into())
}

fn publish(
    root: &Path,
    n: u64,
    domain: &[u8],
    key: &SigningKey,
    bytes: &[u8],
    data: Option<&[u8]>,
) -> Result<(), String> {
    let parent = root.parent().ok_or("missing records parent")?;
    let tmp = tempfile::Builder::new()
        .prefix(".delivery-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(err)?;
    let dir = Bundle::open(tmp.path()).map_err(err)?;
    if let Some(raw) = data {
        store(&dir, "capture.json", raw).map_err(err)?;
    }
    let sig = sign(key, domain, bytes)?;
    store(&dir, "record.json", bytes).map_err(err)?;
    store(&dir, "record.sig", sig.as_slice()).map_err(err)?;
    fs::fsync(&dir.0).map_err(err)?;
    storage::publish(&tmp.keep(), &root.join(format!("{n:012}")))
}
fn read(
    chain: &Chain,
    n: u64,
    domain: &[u8],
    key: &VerifyingKey,
    catalog: Option<&archive::Catalog>,
) -> Result<Vec<u8>, String> {
    let dir = chain.entry(n)?;
    for entry in Dir::read_from(&dir.0).map_err(err)? {
        let entry = entry.map_err(err)?;
        match entry.file_name().to_str().map_err(err)? {
            "." | ".." | "record.json" | "record.sig" => (),
            "capture.json" if domain == SOURCE => (),
            _ => return Err("unexpected file in signed delivery record".into()),
        }
    }
    let bytes = dir.read("record.json").map_err(err)?;
    if let Some(c) = catalog {
        c.verify(Stream::Guards, n, &dir, &bytes, key)?;
    } else {
        signature::verify(&dir, "record.sig", key, &[domain, &bytes].concat())?;
    }
    Ok(bytes)
}
fn compare(
    p: &Policy,
    ctx: &Context,
    last: &Receipt,
    q: &concierge_core::update::rescan::queue::Index,
    now: u64,
) -> Result<source::Outbox, String> {
    let out = source::load(p, &ctx.id, ctx.catalog.full())?;
    ctx.catalog
        .require(Stream::Source, out.state.last()?.number)?;
    if let Some(head) = ctx.catalog.source_head() {
        pin(out.hash(ctx.catalog.count(Stream::Source))?, head)?;
    }
    let pulse = out.state.last()?;
    if pulse.service != last.service || pulse.at > now || last.checked_at > now {
        return Err("service or clock differs from signed progress".into());
    }
    out.state.reconcile(q)?;
    Ok(out)
}

pub(super) fn audit(
    ctx: &Context,
    r: &Receipt,
    q: &concierge_core::update::rescan::queue::Index,
) -> Result<(), String> {
    let out = compare(policy(&ctx.config)?, ctx, r, q, u64::MAX)?;
    guard::prior(ctx, &out, r, u64::MAX)?;
    Ok(())
}

/// Replay at most one batch. A lost acknowledgement is safe to retry.
pub fn send(config: &Path, root: &Path, now: u64) -> Result<Value, String> {
    let inbox_path = root.join("inbox");
    let _lock = storage::lock(&inbox_path)?;
    let ctx = Context::open(config, root)?;
    let p = policy(&ctx.config)?;
    let cursor = storage::published(&ctx)?;
    let last = cursor.last.ok_or("watch not initialized")?;
    let mut q = inbox::load(&ctx, &last)?;
    let out = compare(p, &ctx, &last, &q, now)?;
    guard::prior(&ctx, &out, &last, now)?;
    let stored = out.state.stored();
    let before = q.highest();
    let chain = Chain::open(&inbox_path)?;
    source::replay(
        p,
        &ctx.id,
        &out,
        before as usize..stored.min(before + 64) as usize,
        |seq, bytes| {
            let ack = inbox::append(&ctx, &last, &q, seq, bytes, now)?;
            let entry = chain.entry(seq)?.read("entry.json").map_err(err)?;
            if ack["entry_sha256"] != digest(&entry) {
                return Err("inbox changed during delivery".into());
            }
            q.accept(&ctx.id, &entry, last.queue.as_ref().ok_or("missing queue")?)?;
            Ok(())
        },
    )?;
    Ok(
        json!({"action":"sent","planned":out.state.last()?.planned,"stored":stored,"sent":q.highest()-before,
        "received":q.highest(),"confirmed":q.progress.through}),
    )
}
