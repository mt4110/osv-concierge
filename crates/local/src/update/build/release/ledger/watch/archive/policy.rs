//! One maintenance cycle. Watchers can be scheduled independently of media I/O.
mod media;
use super::*;
use concierge_core::update::rescan::archive::policy::{Policy, Stamp};
pub use media::enroll as enroll_media;

pub(super) const LOCAL_STAGING: &str = "archive-staging";
const FILESYSTEM_OVERHEAD: u64 = 1024 * 1024;
pub(super) fn free(dir: &Bundle) -> Result<u64, String> {
    let volume = fs::fstatvfs(&dir.0).map_err(err)?;
    let unit = if volume.f_frsize == 0 {
        volume.f_bsize
    } else {
        volume.f_frsize
    };
    volume
        .f_bavail
        .checked_mul(unit)
        .ok_or_else(|| "filesystem size overflow".into())
}
fn available(paths: &Roots, anchor: &Path) -> Result<u64, String> {
    paths
        .iter()
        .flatten()
        .map(PathBuf::as_path)
        .chain([anchor])
        .try_fold(u64::MAX, |available, path| {
            let dir = Bundle::open(path).map_err(err)?;
            Ok(available.min(free(&dir)?))
        })
}
fn cutoff(catalog: &Catalog, now: u64, seconds: u64) -> Option<&Seal> {
    catalog.generations.iter().rev().find(|g| {
        g.schedule
            .as_ref()
            .is_some_and(|s| now.saturating_sub(s.at) >= seconds)
    })
}
fn local(
    ctx: &mut Context,
    policy: &Policy,
    hash: &str,
    expected: &str,
    now: u64,
) -> Result<Value, String> {
    let now_of_last = ctx.catalog.last_scheduled_at;
    if now_of_last.is_some_and(|t| t > now) {
        return Err("archive clock moved backwards".into());
    }
    if ctx.catalog.head != expected {
        // A missing acknowledgement may leave one completed successor. Only
        // adopt a locally audited successor from this exact policy.
        let next = ctx
            .catalog
            .generations
            .last()
            .ok_or("local archive rolled back")?;
        if next.previous != expected || next.schedule.as_ref().is_none_or(|s| s.policy != hash) {
            return Err("local archive head changed or rolled back".into());
        }
        ctx.catalog.full = true;
        audit(ctx)?;
        fs::fsync(Bundle::open(&ctx.root.join("generations")).map_err(err)?.0).map_err(err)?;
        fs::fsync(Bundle::open(ctx.root).map_err(err)?.0).map_err(err)?;
        return Ok(json!({"state":"recovered","generation":next.generation}));
    }
    let paths = roots(ctx);
    let (through, _) = positions(&paths, ctx)?;
    let mut changes = 0;
    for (end, from) in through.into_iter().zip(ctx.catalog.positions()) {
        changes += end.checked_sub(from).ok_or("live history rolled back")?;
    }
    let remaining = available(&paths, ctx.root)?;
    let reason = policy.reason(changes, remaining, now_of_last, now)?;
    let Some(reason) = reason else {
        return Ok(
            json!({"state":"waiting","records_unsealed":changes,"min_available_bytes":remaining}),
        );
    };
    let staging = ctx.root.join(LOCAL_STAGING);
    if staging.try_exists().map_err(err)? {
        media::clear_local(ctx.root)?;
    }
    let overhead = FILESYSTEM_OVERHEAD.saturating_add(changes.saturating_mul(32));
    let budget = free(&Bundle::open(ctx.root).map_err(err)?)?
        .saturating_sub(policy.staging_reserve_bytes)
        .saturating_sub(overhead)
        .min(MAX_RAW);
    if budget == 0 {
        return Ok(
            json!({"state":"deferred_capacity","reason":reason,"records_unsealed":changes,"min_available_bytes":remaining}),
        );
    }
    if !staging.try_exists().map_err(err)? {
        output(&staging)?;
        fs::fsync(Bundle::open(ctx.root).map_err(err)?.0).map_err(err)?;
    }
    match write_generation(
        ctx,
        Some(Stamp {
            at: now,
            policy: hash.into(),
        }),
        budget,
    ) {
        Ok(result) => Ok(
            json!({"state":result["action"],"reason":reason,"records_unsealed":0,
            "min_available_bytes":remaining,"records_added":result["records_added"]}),
        ),
        Err(e) if e.contains("archive staging budget exhausted") => Ok(
            json!({"state":"deferred_capacity","reason":reason,"records_unsealed":changes,"min_available_bytes":remaining}),
        ),
        Err(e) => Err(e),
    }
}
pub struct Maintenance<'a> {
    pub config: &'a Path,
    pub anchor: &'a Path,
    pub policy: &'a Path,
    pub expected: &'a str,
    pub media_expected: &'a str,
    pub now: u64,
    pub compact: bool,
}
pub fn maintain(req: Maintenance<'_>) -> Result<Value, String> {
    for head in [req.expected, req.media_expected] {
        if head != FIRST && !concierge_core::digest::valid_digest(head) {
            return Err("archive heads must be init or SHA-256 digests".into());
        }
    }
    let bytes = input(req.policy)?;
    let policy = Policy::parse(&bytes)?;
    let (ctx, local_result) = {
        let _anchor = storage::lock(req.anchor)?;
        let mut ctx = Context::open(req.config, req.anchor)?;
        let _locks = locks(&ctx)?;
        let result = local(&mut ctx, &policy, &digest(&bytes), req.expected, req.now)?;
        (ctx, result)
    };
    let hot = cutoff(&ctx.catalog, req.now, policy.hot_seconds);
    let archive = cutoff(&ctx.catalog, req.now, policy.archive_min_seconds);
    let retention = json!({"hot_eligible_generation":hot.map_or(0,|g|g.generation),
        "minimum_archive_age_elapsed_through":archive.map_or(0,|g|g.generation),
        "archived_generations_removed":0});
    let (backup, compaction, media_head) = match media::sync(&ctx, &policy, req.media_expected) {
        Ok(Some(m)) => {
            let compaction = match (req.compact, hot) {
                (true, Some(g)) => match tier::retire_with_limit(
                    req.config,
                    req.anchor,
                    &ctx.catalog.head,
                    &m.base,
                    Some((g.through, m.device)),
                ) {
                    Ok(value) => value,
                    Err(e) => json!({"action":"deferred","error":e}),
                },
                (true, None) => json!({"action":"waiting_for_retention_age"}),
                (false, _) => json!({"action":"disabled"}),
            };
            (
                json!({"state":"synced","generations_added":m.copied,"abandoned_stages":m.abandoned}),
                compaction,
                m.head,
            )
        }
        Ok(None) => (
            json!({"state":"offline"}),
            json!({"action":"deferred"}),
            req.media_expected.into(),
        ),
        Err(e) => (
            json!({"state":"blocked","error":e}),
            json!({"action":"deferred"}),
            req.media_expected.into(),
        ),
    };
    Ok(
        json!({"local":local_result,"archive_head":ctx.catalog.head,"media_head":media_head,
        "backup":backup,"retention":retention,"compaction":compaction}),
    )
}
