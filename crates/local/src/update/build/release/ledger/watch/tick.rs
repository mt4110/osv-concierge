use super::*;

pub(super) fn health(next: &mut Receipt, events: &mut Vec<Value>, current: &str) {
    if next.health != current {
        events.push(json!({"type":"monitor","from":next.health,"to":current}));
        next.health = current.into();
    }
}
pub(super) fn scan(
    ctx: &Context,
    state: &VerifiedState,
    last: &Receipt,
    next: &mut Receipt,
    events: &mut Vec<Value>,
) -> Result<&'static str, String> {
    let c = &ctx.config;
    let r = &state.release;
    let now = next.last_tick;
    if now < r.published {
        return Err("watch clock predates database".into());
    }
    if now >= r.expires || now - r.published > c.max_database_age {
        health(next, events, "database_expired");
        return Ok("waiting");
    }
    let path = Path::new(&c.capture);
    if !path.try_exists().map_err(err)? {
        health(next, events, "capture_missing");
        return Ok("waiting");
    }
    let bytes = input(path)?;
    // The service comes from the signed enrollment. journal::prepare
    // revalidates the original proof and build time before every new scan.
    let at = observed(&last.service, 0, &bytes)?;
    if at > now {
        return Err("future ECS capture".into());
    }
    let hash = digest(&bytes);
    if let Some(prior) = &state.last {
        if at < prior.observed {
            return Err("ECS capture rollback".into());
        }
        if at == prior.observed {
            let prev = state.report["checks"]
                .as_array()
                .and_then(|a| a.last())
                .ok_or("missing previous check")?;
            if prev["capture_sha256"] != hash {
                return Err("conflicting capture for observed timestamp".into());
            }
            let reason = if now - at > c.max_age {
                "capture_stale"
            } else if prior.release_sha256 != last.database_head {
                "awaiting_new_capture"
            } else {
                "ready"
            };
            health(next, events, reason);
            return Ok("unchanged");
        }
    }
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .prefix("concierge-tick-")
        .tempdir()
        .map_err(err)?;
    let dir = Bundle::open(tmp.path()).map_err(err)?;
    let history = json!({"schema":1,"as_of":now,"max_age":c.max_age,"max_database_age":c.max_database_age,
        "rounds":[{"at":now,"database":"database.zip","database_at":r.published,"database_sha256":r.sha256,
        "capture":"capture.json","capture_sha256":hash}]});
    store(
        &dir,
        "history.json",
        serde_json::to_vec(&history).map_err(err)?.as_slice(),
    )
    .map_err(err)?;
    store(&dir, "capture.json", bytes.as_slice()).map_err(err)?;
    prepare(ctx, state, last, next, events, tmp.path())?;
    health(
        next,
        events,
        if now - at > c.max_age {
            "capture_stale"
        } else {
            "ready"
        },
    );
    Ok("scanned")
}

pub(super) fn prepare(
    ctx: &Context,
    state: &VerifiedState,
    last: &Receipt,
    next: &mut Receipt,
    events: &mut Vec<Value>,
    history: &Path,
) -> Result<(), String> {
    let c = &ctx.config;
    let now = next.last_tick;
    let spec = Rescan {
        proof: c.proof.as_ref(),
        pin: &c.proof_sha256,
        key: c.build_public.as_ref(),
        history,
        out: c.journal.as_ref(),
        socket: &c.socket,
        plan: c.plan.as_deref().map(Path::new),
    };
    let (prepared, _) = journal::prepare(
        spec,
        &last.journal_head,
        ctx.database(last),
        c.signing_key.as_ref(),
        now,
        c.schema >= 2,
        Some(&ctx.catalog),
    )?;
    let report = &prepared.summary["report"];
    next.last_scan_at = Some(now);
    next.last_scan_status = report["status"].as_str().map(str::to_owned);
    events.extend(changes(&state.report, report));
    next.journal_head = prepared.summary["journal_head"]
        .as_str()
        .ok_or("missing new head")?
        .into();
    next.stage = Some(storage::stage(&prepared, c.journal.as_ref(), false)?);
    Ok(())
}
