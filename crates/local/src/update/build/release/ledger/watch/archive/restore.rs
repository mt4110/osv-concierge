use super::*;

/// Reconstruct a clean snapshot under a new directory. The original
/// configuration identity is retained even when the live drives are offline.
pub fn recover(
    config: &Path,
    base: &Path,
    expected: &str,
    dest: Option<&Path>,
    selected: Option<u64>,
) -> Result<Value, String> {
    let bytes = input(config)?;
    let mut c = Config::parse(&bytes)?;
    let (public, id) = identity(&c, &bytes)?;
    let mut catalog = Catalog::open(base, &id, &public)?;
    pin(&catalog.head, expected)?;
    if let Some(n) = selected {
        if n == 0 || n > catalog.generations.len() as u64 || dest.is_none() {
            return Err("unknown archive generation".into());
        }
        let pinned = catalog
            .generations
            .get(n as usize)
            .map_or(expected, |next| next.previous.as_str());
        let chain = Chain::open(base)?;
        let mut prefix = Catalog::empty();
        for i in 1..=n {
            prefix.push(&chain.entry(i)?, &id, &public)?;
        }
        pin(&prefix.head, pinned)?;
        catalog = prefix;
    }
    let latest = catalog.generations.last().ok_or("empty archive")?;
    let expected_position = (latest.through, latest.heads.clone());
    let mut builder = tempfile::Builder::new();
    builder
        .prefix(".restore-")
        .permissions(std::fs::Permissions::from_mode(0o700));
    let tmp = if let Some(path) = dest {
        if !path.is_absolute() || path.try_exists().map_err(err)? {
            return Err("new absolute restore destination required".into());
        }
        let parent = path
            .parent()
            .ok_or("invalid destination")?
            .canonicalize()
            .map_err(err)?;
        if parent.starts_with(base.canonicalize().map_err(err)?)
            || parent != path.parent().ok_or("missing parent")?
        {
            return Err("restore outside archive with canonical parent".into());
        }
        for live in [
            Some(c.database.as_str()),
            Some(&c.journal),
            Some(&c.proof),
            c.plan.as_deref(),
            c.delivery.as_ref().map(|p| p.outbox.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            if parent.starts_with(live) {
                return Err("restore outside live data".into());
            }
        }
        if base.file_name().is_some_and(|v| v == "generations")
            && base
                .canonicalize()
                .map_err(err)?
                .parent()
                .is_some_and(|a| parent.starts_with(a) && a.join("records").exists())
        {
            return Err("restore outside live anchor".into());
        }
        builder.tempdir_in(parent)
    } else {
        builder.tempdir()
    }
    .map_err(err)?;
    let root = tmp.path().canonicalize().map_err(err)?;
    let anchor = root.join("anchor");
    output(&anchor)?;
    c.database = root.join("db").to_str().ok_or("invalid path")?.into();
    c.journal = root.join("journal").to_str().ok_or("invalid path")?.into();
    if let Some(p) = &mut c.delivery {
        let path = root.join("outbox");
        output(&path)?;
        p.outbox = path.to_str().ok_or("invalid path")?.into();
    }
    catalog.full = true;
    let ctx = Context {
        root: &anchor,
        config: c,
        id,
        public,
        catalog,
    };
    let paths = roots(&ctx);
    for dir in paths.iter().flatten() {
        output(dir)?;
    }
    let chain = Chain::open(base)?;
    for seal in &ctx.catalog.generations {
        let dir = chain.entry(seal.generation)?;
        codec::authenticate(&dir, seal)?;
        codec::unpack(&dir, seal, &paths, None)?;
    }
    if positions(&paths, &ctx)? != expected_position {
        return Err("restored heads differ from checkpoint".into());
    }
    let mut result = audit(&ctx)?;
    result["validated_latest"] = json!(expected);
    if let Some(dest) = dest {
        // Include the authenticated catalog referenced by restored receipts.
        let restored = anchor.join("generations");
        output(&restored)?;
        tier::copy_generations(base, &restored, ctx.catalog.generations.len() as u64)?;
        pin(
            &Catalog::open(&restored, &ctx.id, &ctx.public)?.head,
            &ctx.catalog.head,
        )?;
        for dir in paths
            .iter()
            .flatten()
            .chain([&anchor, &root.join("outbox"), &root])
        {
            if dir.exists() {
                File::open(dir).and_then(|f| f.sync_all()).map_err(err)?;
            }
        }
        storage::publish(&tmp.keep(), dest)?;
        result["restored"] = json!(dest);
    }
    Ok(result)
}
