use super::*;
use concierge_core::update::rescan::delivery::space::{Store, Volume};
use std::{collections::BTreeMap, os::unix::fs::MetadataExt};
pub(super) fn sample(ctx: &Context, at: u64, prev: Option<&Guard>) -> Result<Vec<Volume>, String> {
    let c = &ctx.config;
    let p = policy(c)?;
    let limits = p.capacity.unwrap_or_default();
    let mut devices = BTreeMap::new();
    for (store, root) in [
        (Store::Anchor, ctx.root),
        (Store::Outbox, Path::new(&p.outbox)),
        (Store::Journal, Path::new(&c.journal)),
        (Store::Database, Path::new(&c.database)),
    ] {
        let dir = std::fs::File::from(Bundle::open(root).map_err(err)?.0);
        let dev = dir.metadata().map_err(err)?.dev();
        devices
            .entry(dev)
            .or_insert_with(|| (dir, Vec::new()))
            .1
            .push(store);
    }
    let mut volumes = vec![];
    for (device, (dir, stores)) in devices {
        let info = fs::fstatvfs(&dir).map_err(err)?;
        let unit = if info.f_frsize == 0 {
            info.f_bsize
        } else {
            info.f_frsize
        };
        let bytes = |n: u64| n.checked_mul(unit).ok_or("volume size overflow");
        let old = prev.and_then(|g| g.capacity.iter().find(|v| v.device == device));
        volumes.push(limits.assess(
            device,
            stores,
            bytes(info.f_blocks)?,
            bytes(info.f_bavail)?,
            at,
            old,
        ));
    }
    Ok(volumes)
}
