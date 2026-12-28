//! Arrival order is signed at intake. Processing uses producer sequence numbers.
//! The intake lock is separate from the long-running scan lock.
use super::*;
use concierge_core::update::rescan::queue::{Entry, Index};

pub(super) const DOMAIN: &[u8] = b"osv-concierge/queue-entry/v1\0";

fn capture(
    chain: &Chain,
    e: &Entry,
    payloads: &mut archive::Payloads<'_>,
) -> Result<Vec<u8>, String> {
    let data = payloads.read(&chain.entry(e.arrival)?, e.arrival, "capture.json")?;
    if digest(&data) != e.sha256 {
        return Err("queued observation digest mismatch".into());
    }
    Ok(data)
}

pub(super) fn load(ctx: &Context, r: &Receipt) -> Result<Index, String> {
    let old = r
        .queue
        .as_ref()
        .ok_or("watch configuration requires queue mode")?;
    let chain = Chain::open(&ctx.root.join("inbox"))?;
    ctx.catalog.require(Stream::Inbox, chain.count)?;
    let mut q = Index::new(old);
    let mut payloads = archive::Payloads::new(Some(&ctx.catalog), Stream::Inbox);
    for n in 1..=chain.count {
        let dir = chain.entry(n)?;
        let bytes = dir.read("entry.json").map_err(err)?;
        ctx.catalog
            .verify(Stream::Inbox, n, &dir, &bytes, &ctx.public)?;
        let e = q.accept(&ctx.id, &bytes, old)?;
        capture(&chain, e, &mut payloads)?;
    }
    q.check(old)?;
    Ok(q)
}

pub fn enqueue(
    config: &Path,
    root: &Path,
    sequence: u64,
    file: &Path,
    now: u64,
) -> Result<Value, String> {
    let _guard = storage::lock(&root.join("inbox"))?;
    let ctx = Context::open(config, root)?;
    if ctx.config.schema != 2 {
        return Err("watch-put requires schema 2".into());
    }
    let receipts = storage::load(&ctx)?;
    let last = receipts
        .pending
        .or(receipts.last)
        .ok_or("watch not initialized")?;
    let q = load(&ctx, &last)?;
    append(&ctx, &last, &q, sequence, input(file)?, now)
}
pub(super) fn append(
    ctx: &Context,
    last: &Receipt,
    q: &Index,
    sequence: u64,
    bytes: Vec<u8>,
    now: u64,
) -> Result<Value, String> {
    let root = ctx.root;
    let inbox = root.join("inbox");
    let hash = digest(&bytes);
    if let Some(prior) = q.get(sequence) {
        if prior.sha256 != hash {
            return Err("sequence already bound to different bytes".into());
        }
        let chain = Chain::open(&inbox)?;
        let entry = chain
            .entry(prior.arrival)?
            .read("entry.json")
            .map_err(err)?;
        if entry != serde_json::to_vec(prior).map_err(err)? {
            return Err("queue entry changed".into());
        }
        return Ok(
            json!({"action":"duplicate","sequence":sequence,"arrival":prior.arrival,"entry_sha256":digest(&entry)}),
        );
    }
    let at = observed(&last.service, q.progress.floor, &bytes)?;
    if at > now {
        return Err("future queued observation".into());
    }
    q.validate(sequence, at, &hash)?;
    let arrival = q.progress.received + 1;
    let e = Entry {
        schema: 1,
        config: ctx.id.clone(),
        previous: q.progress.tail.clone(),
        arrival,
        sequence,
        observed: at,
        sha256: hash,
    };
    let entry = serde_json::to_vec(&e).map_err(err)?;
    let sig = sign(&ctx.signer()?, DOMAIN, &entry)?;
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .prefix(".incoming-")
        .tempdir_in(root)
        .map_err(err)?;
    let dir = Bundle::open(tmp.path()).map_err(err)?;
    store(&dir, "capture.json", bytes.as_slice()).map_err(err)?;
    store(&dir, "entry.json", entry.as_slice()).map_err(err)?;
    store(&dir, "entry.sig", sig.as_slice()).map_err(err)?;
    fs::fsync(&dir.0).map_err(err)?;
    storage::publish(&tmp.keep(), &inbox.join(format!("{arrival:012}")))?;
    Ok(
        json!({"action":"queued","sequence":sequence,"arrival":arrival,"entry_sha256":digest(&entry)}),
    )
}

pub(super) fn drain(
    ctx: &Context,
    state: &VerifiedState,
    last: &Receipt,
    next: &mut Receipt,
    events: &mut Vec<Value>,
    q: Index,
) -> Result<&'static str, String> {
    let now = next.last_tick;
    let c = &ctx.config;
    let db = &state.release;
    if now < db.published {
        return Err("watch clock predates database".into());
    }
    if now >= db.expires || now - db.published > c.max_database_age {
        tick::health(next, events, "database_expired");
        return Ok("waiting");
    }
    let start = q.progress.through + 1;
    let mut end = q.batch_end();
    let mut observed = state.last.as_ref().map(|s| s.observed);
    if end >= start {
        let chain = Chain::open(&ctx.root.join("inbox"))?;
        let tmp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .prefix("concierge-batch-")
            .tempdir()
            .map_err(err)?;
        let dir = Bundle::open(tmp.path()).map_err(err)?;
        let mut payloads = archive::Payloads::new(Some(&ctx.catalog), Stream::Inbox);
        let mut rounds = Vec::new();
        let mut budget = 64 * 1024 * 1024usize;
        for seq in start..=end {
            let e = q.get(seq).ok_or("queue gap")?;
            if e.observed > now {
                return Err("future queued capture".into());
            }
            let file = format!("capture-{seq}.json");
            let data = capture(&chain, e, &mut payloads)?;
            let Some(left) = budget.checked_sub(data.len()) else {
                end = seq - 1;
                break;
            };
            budget = left;
            store(&dir, &file, data.as_slice()).map_err(err)?;
            rounds.push(
                json!({"at":now,"sequence":seq,"database":"database.zip","database_at":db.published,
                "database_sha256":db.sha256,"capture":file,"capture_sha256":e.sha256}),
            );
            observed = Some(e.observed);
        }
        let h = json!({"schema":2,"as_of":now,"max_age":c.max_age,"max_database_age":c.max_database_age,"rounds":rounds});
        store(
            &dir,
            "history.json",
            serde_json::to_vec(&h).map_err(err)?.as_slice(),
        )
        .map_err(err)?;
        tick::prepare(ctx, state, last, next, events, tmp.path())?;
        next.queue.as_mut().ok_or("missing queue cursor")?.through = end;
    }
    let health = if let Some(missing) = q.progress.missing {
        if last.queue.as_ref().and_then(|p| p.missing) != Some(missing)
            || last.health != "queue_gap"
        {
            events.push(json!({"type":"queue_gap","missing":missing,"highest":q.highest()}));
        }
        "queue_gap"
    } else if end < q.highest() {
        "backlog"
    } else if observed.is_none() {
        "capture_missing"
    } else if now.saturating_sub(observed.unwrap_or(0)) > c.max_age {
        "capture_stale"
    } else if end < start
        && state
            .last
            .as_ref()
            .is_some_and(|s| s.release_sha256 != last.database_head)
    {
        "awaiting_new_capture"
    } else {
        "ready"
    };
    tick::health(next, events, health);
    Ok(if end >= start { "scanned" } else { "waiting" })
}
