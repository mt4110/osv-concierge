//! Read only committed receipts. Never wait on the long-running scan lock.
use super::*;

pub(super) fn prior(
    ctx: &Context,
    out: &source::Outbox,
    r: &Receipt,
    now: u64,
) -> Result<(Option<Guard>, String), String> {
    let (prev, head) = history(ctx, now)?;
    if let Some(g) = &prev {
        if g.source_number > out.state.last()?.number || g.receipt_number > r.number {
            return Err("collector or monitor rolled back".into());
        }
        pin(out.hash(g.source_number)?, &g.source_head)?;
        let records = Chain::open(&ctx.root.join("records"))?;
        pin(
            &digest(
                &records
                    .entry(g.receipt_number)?
                    .read("receipt.json")
                    .map_err(err)?,
            ),
            &g.receipt_head,
        )?;
    }
    Ok((prev, head))
}
pub fn capacity(cfg: &Path, root: &Path, expected: &str, now: u64) -> Result<Value, String> {
    let ctx = Context::open(cfg, root)?;
    let (prev, head) = history(&ctx, now)?;
    pin(&head, expected)?;
    Ok(json!({"guard_head":head,"capacity":space::sample(&ctx,now,prev.as_ref())?}))
}
fn history(ctx: &Context, now: u64) -> Result<(Option<Guard>, String), String> {
    let chain = Chain::open(&ctx.root.join("guards"))?;
    ctx.catalog.require(Stream::Guards, chain.count)?;
    let mut prev = None;
    let mut head = FIRST.to_owned();
    for n in 1..=chain.count {
        let bytes = read(&chain, n, GUARD, &ctx.public, Some(&ctx.catalog))?;
        let row = Guard::parse(&bytes)?;
        if row.config != ctx.id
            || row.schema != 1
            || row.previous != head
            || row.number != n
            || row.at > now
            || prev.as_ref().is_some_and(|old: &Guard| old.at > row.at)
        {
            return Err("watchdog history or clock changed".into());
        }
        head = digest(&bytes);
        prev = Some(row);
    }
    Ok((prev, head))
}

pub fn check(config: &Path, root: &Path, now: u64) -> Result<Value, String> {
    evaluate(config, root, now, None)
}
pub fn verify(config: &Path, root: &Path, head: &str, now: u64) -> Result<Value, String> {
    evaluate(config, root, now, Some(head))
}
fn evaluate(config: &Path, root: &Path, now: u64, expected: Option<&str>) -> Result<Value, String> {
    let path = root.join("guards");
    let _guard = storage::lock(&path)?;
    let ctx = Context::open(config, root)?;
    let p = policy(&ctx.config)?;
    let cursor = storage::published(&ctx)?;
    let last = cursor.last.ok_or("watch not initialized")?;
    let q = inbox::load(&ctx, &last)?;
    let out = compare(p, &ctx, &last, &q, now)?;
    let (prev, head) = prior(&ctx, &out, &last, now)?;
    let health = out
        .state
        .assess(p, q.highest(), q.progress.through, last.last_tick, now)?;
    if let Some(expected) = expected {
        pin(&head, expected)?;
        let signed = prev.ok_or("no signed watchdog history")?;
        return Ok(
            json!({"action":"verified","guard_head":head,"number":signed.number,"last_signed":signed.health,"delivery":health,"monitor_health":last.health}),
        );
    }
    let mut g = Guard {
        schema: 1,
        config: ctx.id.clone(),
        number: prev.as_ref().map_or(1, |v| v.number + 1),
        previous: head,
        at: now,
        source_number: out.state.last()?.number,
        source_head: out.head,
        receipt_number: last.number,
        receipt_head: cursor.head,
        capacity: space::sample(&ctx, now, prev.as_ref())?,
        health,
        raised: Vec::new(),
        recovered: Vec::new(),
    };
    g.transitions(prev.as_ref());
    let bytes = serde_json::to_vec_pretty(&g).map_err(err)?;
    publish(&path, g.number, GUARD, &ctx.signer()?, &bytes, None)?;
    let notice =
        (!g.raised.is_empty() || !g.recovered.is_empty() || g.capacity.iter().any(|v| v.changed))
            .then(|| format!("guards/{:012}/record.json", g.number));
    Ok(
        json!({"action":"checked","capacity":g.capacity,"delivery":g.health,"raised":g.raised,"recovered":g.recovered,"notification":notice,
        "guard_head":digest(&bytes),"number":g.number,"monitor_health":last.health}),
    )
}
