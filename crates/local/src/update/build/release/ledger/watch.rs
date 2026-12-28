//! Offline scheduler adapter. No OS service installation or network sink.
pub mod archive;
pub mod delivery;
mod inbox;
mod storage;
pub use inbox::enqueue;
mod tick;
use super::super::{remediation::verified, rescan::Rescan};
use super::*;
use concierge_core::update::rescan::watch::{Config, Receipt, Stage, changes, observed};
use std::os::unix::fs::PermissionsExt;

pub const ANCHOR_BUSY: &str = "watch anchor locked or locking unavailable";

pub enum Action<'a> {
    Init {
        database: &'a str,
        journal: &'a str,
    },
    Status,
    Tick(u64),
    Update {
        bundle: &'a Path,
        pin: &'a str,
        now: u64,
    },
}

struct Context<'a> {
    root: &'a Path,
    config: Config,
    id: String,
    public: VerifyingKey,
    catalog: archive::Catalog,
}

fn input(path: &Path) -> Result<Vec<u8>, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Bundle::open(parent)
        .map_err(err)?
        .read(
            path.file_name()
                .and_then(|s| s.to_str())
                .ok_or("invalid input file")?,
        )
        .map_err(err)
}
impl<'a> Context<'a> {
    fn open(path: &Path, root: &'a Path) -> Result<Self, String> {
        let bytes = input(path)?;
        let config = Config::parse(&bytes)?;
        let c = &config;
        let stores = [Path::new(&c.database), Path::new(&c.journal), root];
        let keys = [&c.database_public, &c.log_public, &c.build_public];
        for (i, s) in stores.iter().enumerate() {
            if !s.is_absolute() || s.canonicalize().map_err(err)? != *s {
                return Err("use canonical absolute store paths".into());
            }
            for other in stores.iter().skip(i + 1) {
                outside(s, other)?;
                outside(other, s)?;
            }
            for k in keys {
                if !Path::new(k).is_absolute() {
                    return Err("use absolute key paths".into());
                }
                outside(Path::new(k), s)?;
            }
            for p in [Some(&c.proof), c.plan.as_ref()].into_iter().flatten() {
                if !Path::new(p).is_absolute() {
                    return Err("use absolute proof and plan paths".into());
                }
                outside(s, Path::new(p))?;
            }
        }
        if (c.schema == 1 && !Path::new(&c.capture).is_absolute())
            || !Path::new(&c.socket).is_absolute()
        {
            return Err("use absolute capture and socket paths".into());
        }
        if let Some(p) = &c.delivery {
            let out = Path::new(&p.outbox);
            if out.parent().and_then(|p| p.canonicalize().ok()).as_deref() != out.parent()
                || out.file_name().is_none()
            {
                return Err("canonical outbox path required".into());
            }
            for dir in stores
                .into_iter()
                .chain([Path::new(&c.proof)])
                .chain(c.plan.as_deref().map(Path::new))
            {
                let real = dir.canonicalize().map_err(err)?;
                if out.starts_with(&real) || real.starts_with(out) {
                    return Err("outbox overlaps watch store".into());
                }
            }
            for path in [Path::new(&p.collector_public), Path::new(&p.collector_key)] {
                if stores.iter().any(|s| path.starts_with(s)) || path.starts_with(out) {
                    return Err("collector keys must be outside stores".into());
                }
            }
        }
        let (public, id) = identity(c, &bytes)?;
        let mut catalog = archive::Catalog::open(&root.join("generations"), &id, &public)?;
        catalog.load_retirement(root, &id, &public)?;
        Ok(Self {
            catalog,
            root,
            config,
            id,
            public,
        })
    }
    fn signer(&self) -> Result<SigningKey, String> {
        let c = &self.config;
        let secret = Path::new(&c.signing_key);
        if c.delivery
            .as_ref()
            .is_some_and(|p| secret.starts_with(&p.outbox))
        {
            return Err("watch key inside outbox".into());
        }
        if !secret.is_absolute() {
            return Err("absolute signing key required".into());
        }
        for p in [
            Some(&c.proof),
            Some(&c.database),
            Some(&c.journal),
            c.plan.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            outside(secret, Path::new(p))?;
        }
        let key = signature::load(secret, self.root)?;
        if key.verifying_key() != self.public {
            return Err("watch signing key mismatch".into());
        }
        Ok(key)
    }
}
fn identity(c: &Config, bytes: &[u8]) -> Result<(VerifyingKey, String), String> {
    let public = signature::trusted(c.log_public.as_ref())?;
    let db = signature::trusted(c.database_public.as_ref())?;
    let build = signature::trusted(c.build_public.as_ref())?;
    if public == db || public == build || db == build {
        return Err("three independent watch keys required".into());
    }
    let collector = if let Some(p) = &c.delivery {
        let key = signature::trusted(p.collector_public.as_ref())?;
        if [public, db, build].contains(&key) {
            return Err("independent collector key required".into());
        }
        Some(key)
    } else {
        None
    };
    let id = digest(
        &[
            public.as_bytes().as_slice(),
            db.as_bytes(),
            build.as_bytes(),
            collector
                .as_ref()
                .map_or(&[][..], |k| k.as_bytes().as_slice()),
            bytes,
        ]
        .concat(),
    );
    Ok((public, id))
}
impl Context<'_> {
    fn database<'b>(&'b self, r: &'b Receipt) -> Database<'b> {
        Database {
            root: self.config.database.as_ref(),
            head: &r.database_head,
            public: self.config.database_public.as_ref(),
        }
    }
    fn inspect(&self, r: &Receipt) -> Result<VerifiedState, String> {
        let c = &self.config;
        let db = self
            .database(r)
            .open_with_archive(true, Some(&self.catalog))?;
        let release = db.feed.latest()?.clone();
        self.catalog.require(Stream::Database, release.serial)?;
        if self.catalog.count(Stream::Database) > 0 {
            self.catalog.check_tip(
                Stream::Database,
                &Chain::open(Path::new(&c.database))?,
                "release.json",
            )?;
        }
        let j = Journal {
            root: c.journal.as_ref(),
            head: &r.journal_head,
            database: self.database(r),
        };
        let queue = r.queue.as_ref().map(|_| inbox::load(self, r)).transpose()?;
        let last = j
            .open(&db, &self.public, queue.as_ref(), Some(&self.catalog))?
            .prior;
        if last.as_ref().and_then(|s| s.queue_last).unwrap_or(0)
            != r.queue.as_ref().map_or(0, |q| q.through)
        {
            return Err("signed queue cursor does not match journal".into());
        }
        let mut report = Value::Null;
        if let Some(s) = &last {
            if s.proof_sha256 != c.proof_sha256
                || s.max_age != c.max_age
                || s.max_database_age != c.max_database_age
            {
                return Err("watch policy or proof differs from existing journal".into());
            }
            let dir = Bundle::open(&j.root.join(format!("{:012}", s.sequence))).map_err(err)?;
            let bytes = dir.read("report.json").map_err(err)?;
            pin(
                &digest(&bytes),
                s.files.get("report.json").ok_or("missing report")?,
            )?;
            report = serde_json::from_slice(&bytes).map_err(err)?;
        }
        Ok(VerifiedState {
            queue,
            release,
            last,
            report,
        })
    }
}
struct VerifiedState {
    queue: Option<concierge_core::update::rescan::queue::Index>,
    release: Release,
    last: Option<Segment>,
    report: Value,
}

fn summary(ctx: &Context, r: &Receipt, action: &str) -> Value {
    let mut result = json!({"action":action,"interval":ctx.config.interval,"number":r.number,"database_head":r.database_head,
        "journal_head":r.journal_head,"last_tick":r.last_tick,"health":r.health,
        "service":r.service,"last_scan_status":r.last_scan_status,"last_scan_at":r.last_scan_at,
        "notification":r.notification.as_ref().filter(|_|action!="not_due").map(|_|format!("records/{:012}/notification.json",r.number))});
    if let Some(q) = &r.queue {
        result["queue"] = json!(q);
    }
    if let Some(head) = ctx.catalog.pin() {
        result["archive_head"] = json!(head);
    }
    result
}
fn finish(ctx: &Context, r: &Receipt) -> Result<(), String> {
    if let Some(stage) = &r.stage {
        storage::install(&ctx.config, stage)?;
    }
    ctx.inspect(r)?;
    storage::finalize(ctx.root, r)
}

pub fn run(config: &Path, root: &Path, action: Action<'_>) -> Result<Value, String> {
    if matches!(action, Action::Init { .. }) {
        let c = Config::parse(&input(config)?)?;
        for dir in [
            Some(&c.database),
            Some(&c.journal),
            Some(&c.proof),
            c.plan.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            super::super::check_destination(Path::new(dir), root)?;
        }
        let parent = root
            .parent()
            .ok_or("missing anchor parent")?
            .canonicalize()
            .map_err(err)?;
        if root.parent() != Some(parent.as_path()) {
            return Err("use a canonical absolute anchor path".into());
        }
        if let Some(p) = &c.delivery {
            let out = Path::new(&p.outbox);
            if out.starts_with(root) || root.starts_with(out) || out.try_exists().map_err(err)? {
                return Err("new separate outbox required".into());
            }
        }
        let tmp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .prefix(".oc-init-")
            .tempdir_in(parent)
            .map_err(err)?;
        let staged = tmp.path().join("anchor");
        let result = execute(config, &staged, action)?;
        storage::publish(&staged, root)?;
        return Ok(result);
    }
    execute(config, root, action)
}
fn execute(config: &Path, root: &Path, action: Action<'_>) -> Result<Value, String> {
    if matches!(action, Action::Init { .. }) {
        output(root)?;
        output(&root.join("records"))?;
        let schema = Config::parse(&input(config)?)?.schema;
        if schema == 3 {
            output(&root.join("guards"))?;
        }
        if schema >= 2 {
            output(&root.join("inbox"))?;
        }
    }
    let _guard = storage::lock(root)?;
    let ctx = Context::open(config, root)?;
    let c = &ctx.config;
    let cursor = storage::load(&ctx)?;
    if let Some(r) = cursor.pending {
        if matches!(action, Action::Status) {
            return Err("interrupted watch operation: run watch-once".into());
        }
        finish(&ctx, &r)?;
        if matches!(action, Action::Update { .. }) {
            return Err(
                "previous operation recovered; check heads before retrying database update".into(),
            );
        }
        return Ok(summary(&ctx, &r, "recovered"));
    }
    let signer = if matches!(action, Action::Status) {
        None
    } else {
        Some(ctx.signer()?)
    };
    let mut events = Vec::new();
    let (mut next, label) = match action {
        Action::Init { database, journal } => {
            let r = Receipt {
                schema: 1,
                number: 1,
                previous: FIRST.into(),
                config: ctx.id.clone(),
                database_head: database.into(),
                journal_head: journal.into(),
                archive_head: None,
                last_tick: 0,
                checked_at: 0,
                service: String::new(),
                last_scan_at: None,
                last_scan_status: None,
                health: "ready".into(),
                notification: None,
                queue: None,
                stage: None,
            };
            let proof = verified(c.proof.as_ref(), &c.proof_sha256, c.build_public.as_ref())?;
            let state = ctx.inspect(&r)?;
            if proof.proof.candidate.kind != state.release.kind {
                return Err("wrong database ecosystem".into());
            }
            let mut r = r;
            if c.schema >= 2 {
                r.queue = Some(concierge_core::update::rescan::queue::Progress::empty(
                    state
                        .last
                        .as_ref()
                        .map_or(proof.proof.candidate.built_at.saturating_sub(1), |s| {
                            s.observed
                        }),
                ));
            }
            r.service = proof.proof.candidate.service;
            r.last_scan_status = state.report["status"].as_str().map(str::to_owned);
            if let Some(s) = state.last {
                r.last_scan_at = Some(s.as_of);
                r.last_tick = s.as_of;
                r.checked_at = s.as_of;
            }
            (r, "initialized")
        }
        _ => {
            let last = cursor.last.ok_or("watch is not initialized")?;
            let mut state = ctx.inspect(&last)?;
            let queue = state.queue.take();
            let mut next = last.clone();
            if let Some(q) = &queue {
                next.queue = Some(q.progress.clone());
            }
            next.archive_head = ctx.catalog.pin();
            next.number += 1;
            next.previous = cursor.head;
            next.notification = None;
            next.stage = None;
            let label = match action {
                Action::Tick(now) => {
                    if !last.due(now, c.interval)? {
                        return Ok(summary(
                            &ctx,
                            &Receipt {
                                queue: next.queue,
                                ..last
                            },
                            "not_due",
                        ));
                    }
                    next.checked_at = now;
                    next.last_tick = now;
                    if let Some(queue) = queue {
                        inbox::drain(&ctx, &state, &last, &mut next, &mut events, queue)?
                    } else {
                        tick::scan(&ctx, &state, &last, &mut next, &mut events)?
                    }
                }
                Action::Update { bundle, pin, now } => {
                    if now < last.checked_at {
                        return Err("clock moved backwards".into());
                    }
                    let prepared = database::prepare(
                        ctx.database(&last),
                        state.release.kind,
                        bundle,
                        pin,
                        now,
                        Some(&ctx.catalog),
                    )?;
                    next.stage = Some(storage::stage(&prepared, c.database.as_ref(), true)?);
                    next.database_head = pin.into();
                    next.checked_at = now;
                    "database_updated"
                }
                _ => {
                    return Ok(summary(
                        &ctx,
                        &Receipt {
                            queue: next.queue,
                            ..last
                        },
                        "verified",
                    ));
                }
            };
            (next, label)
        }
    };
    storage::prepare(root, &mut next, &signer.ok_or("missing signer")?, events)?;
    finish(&ctx, &next)?;
    Ok(summary(&ctx, &next, label))
}
