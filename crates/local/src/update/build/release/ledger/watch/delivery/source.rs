use super::*;

mod ingest;
pub use ingest::{Intake, ingest};
mod pack;
mod retire;
use pack::{Row, scan};
pub use pack::{check, seal};
pub use retire::{export, restore, retire};
pub(super) struct Outbox {
    pub state: Source,
    pub hashes: Vec<String>,
    pub head: String,
    checkpoint: String,
    checkpoints: Vec<(String, u64)>,
    sealed: u64,
    generation: u64,
    retired: u64,
}
impl Outbox {
    pub fn hash(&self, n: u64) -> Result<&str, String> {
        n.checked_sub(1)
            .and_then(|i| self.hashes.get(i as usize))
            .map(String::as_str)
            .ok_or_else(|| "missing collector record".into())
    }
    fn new() -> Self {
        Self {
            state: Source::default(),
            hashes: vec![],
            head: FIRST.into(),
            checkpoint: FIRST.into(),
            checkpoints: vec![],
            sealed: 0,
            generation: 0,
            retired: 0,
        }
    }
    fn accept(
        &mut self,
        id: &str,
        n: u64,
        row: &Row,
        key: &VerifyingKey,
        full: bool,
    ) -> Result<(), String> {
        if full {
            row.verify(key)?;
        }
        let pulse = Pulse::parse(&row.body)?;
        match (&pulse.item, &row.capture) {
            (Some(i), Some(data)) => pin(&digest(data), &i.sha256)?,
            (None, None) => (),
            _ => return Err("collector payload missing or unexpected".into()),
        }
        self.state.accept(pulse, id, &self.head, n)?;
        self.head = digest(&row.body);
        self.hashes.push(self.head.clone());
        Ok(())
    }
}
fn config(path: &Path) -> Result<(Config, String), String> {
    let bytes = input(path)?;
    let c = Config::parse(&bytes)?;
    let (_, id) = identity(&c, &bytes)?;
    Ok((c, id))
}
fn root(p: &Policy) -> Result<&Path, String> {
    let path = Path::new(&p.outbox);
    if path.canonicalize().map_err(err)? != path
        || std::fs::metadata(path).map_err(err)?.permissions().mode() & 0o077 != 0
    {
        return Err("use a private canonical outbox".into());
    }
    Ok(path)
}

pub(super) fn load(p: &Policy, id: &str, full: bool) -> Result<Outbox, String> {
    scan(p, id, full, |_, _| Ok(()))
}
fn key(p: &Policy, dir: &Path) -> Result<SigningKey, String> {
    let k = signature::load(p.collector_key.as_ref(), dir)?;
    if k.verifying_key() != signature::trusted(p.collector_public.as_ref())? {
        return Err("collector signer mismatch".into());
    }
    Ok(k)
}

pub fn init(config: &Path, anchor: &Path, now: u64) -> Result<Value, String> {
    let ctx = Context::open(config, anchor)?;
    let p = policy(&ctx.config)?;
    let _lock = storage::lock(anchor)?;
    let pos = storage::load(&ctx)?;
    let r = pos.last.ok_or("watch not initialized")?;
    let q = inbox::load(&ctx, &r)?;
    if pos.pending.is_some()
        || q.highest() != 0
        || Chain::open(&anchor.join("guards"))?.count != 0
        || now < r.checked_at
    {
        return Err("cannot reset collector".into());
    }
    let dest = Path::new(&p.outbox);
    let parent = dest.parent().ok_or("no outbox parent")?;
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .prefix(".collector-")
        .tempdir_in(parent)
        .map_err(err)?;
    let records = tmp.path().join("records");
    output(&records)?;
    let record = Pulse {
        schema: 1,
        config: ctx.id,
        previous: FIRST.into(),
        number: 1,
        at: now,
        planned: 0,
        service: r.service,
        floor: q.progress.floor,
        item: None,
    };
    let bytes = serde_json::to_vec(&record).map_err(err)?;
    publish(&records, 1, SOURCE, &key(p, tmp.path())?, &bytes, None)?;
    storage::publish(&tmp.keep(), dest)?;
    Ok(json!({"action":"initialized","source_head":digest(&bytes),"planned":0,"stored":0}))
}

/// A beat can announce a tail before the collector has the bytes.
pub fn collect(config: &Path, seq: u64, file: Option<&Path>, now: u64) -> Result<Value, String> {
    let bytes = input(config)?;
    let config = Config::parse(&bytes)?;
    let (_, id) = identity(&config, &bytes)?;
    let p = policy(&config)?;
    let dir = root(p)?;
    let _lock = storage::lock(dir)?;
    let mut out = load(p, &id, false)?;
    append(p, dir, &id, &mut out, seq, file, now)
}
fn append(
    p: &Policy,
    dir: &Path,
    id: &str,
    out: &mut Outbox,
    seq: u64,
    file: Option<&Path>,
    now: u64,
) -> Result<Value, String> {
    let last = out.state.last()?;
    if now < last.at || seq > 999_999_999_999 {
        return Err("invalid collector clock or sequence".into());
    }
    let raw = file.map(input).transpose()?;
    let stored = out.state.stored();
    let duplicate = json!({"action":"duplicate","source_head":out.head,"planned":last.planned,"stored":stored,"collector_at":last.at});
    let item = if let Some(data) = &raw {
        let hash = digest(data);
        if seq == 0 || seq > stored + 1 {
            return Err("store the next contiguous observation".into());
        }
        if seq <= stored {
            if out.state.items[seq as usize - 1].1.sha256 != hash {
                return Err("conflicting collected bytes".into());
            }
            return Ok(duplicate);
        }
        let at = observed(&last.service, last.floor, data)?;
        Some(Item {
            sequence: seq,
            observed: at,
            sha256: hash,
        })
    } else {
        if seq < last.planned {
            return Err("planned tail decreased".into());
        }
        if seq == last.planned && now == last.at {
            return Ok(duplicate);
        }
        None
    };
    let number = last.number + 1;
    let planned = seq.max(last.planned);
    let r = Pulse {
        schema: 1,
        config: id.to_owned(),
        previous: out.head.clone(),
        number,
        at: now,
        planned,
        service: last.service.clone(),
        floor: last.floor,
        item,
    };
    let bytes = serde_json::to_vec(&r).map_err(err)?;
    out.state.accept(r, id, &out.head, number)?;
    publish(
        &dir.join("records"),
        number,
        SOURCE,
        &key(p, dir)?,
        &bytes,
        raw.as_deref(),
    )?;
    out.head = digest(&bytes);
    Ok(
        json!({"action":if file.is_some(){"stored"}else{"heartbeat"},"planned":planned,"stored":out.state.stored(),"source_head":digest(&bytes),"collector_at":now}),
    )
}

pub(super) fn replay(
    p: &Policy,
    id: &str,
    out: &Outbox,
    range: std::ops::Range<usize>,
    mut send: impl FnMut(u64, Vec<u8>) -> Result<(), String>,
) -> Result<(), String> {
    let path = root(p)?;
    let mut pending = out.state.items[range].iter().peekable();
    if pending.peek().is_some_and(|(n, _)| *n <= out.sealed) {
        let k = signature::trusted(p.collector_public.as_ref())?;
        let packed = pack::visit(&path.join("packs"), id, &k, false, |index, row| {
            if let Some((_, item)) = pending.next_if(|(n, _)| *n == index) {
                let data = row.capture.as_deref().ok_or("missing packed capture")?;
                pin(&digest(data), &item.sha256)?;
                send(item.sequence, data.to_vec())?;
            }
            Ok(())
        })?;
        pin(&packed.checkpoint, &out.checkpoint)?;
    }
    for (n, item) in pending {
        let data = Bundle::open(&path.join(format!("records/{n:012}")))
            .map_err(err)?
            .read("capture.json")
            .map_err(err)?;
        pin(&digest(&data), &item.sha256)?;
        send(item.sequence, data)?;
    }
    Ok(())
}
// Supply logical records in the original six-stream framing without
// recreating thousands of raw directories on the monitor's disk.
pub(in crate::update::build::release::ledger::watch) fn frames(
    ctx: &Context,
    from: u64,
    mut emit: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(u64, String), String> {
    let p = policy(&ctx.config)?;
    let out = scan(p, &ctx.id, false, |n, row| {
        if n > from {
            emit(&(row.files().count() as u32).to_be_bytes())?;
            for (name, data) in row.files() {
                emit(&[name.len() as u8])?;
                emit(name.as_bytes())?;
                emit(&(data.len() as u64).to_be_bytes())?;
                emit(data)?;
            }
        }
        Ok(())
    })?;
    Ok((out.state.last()?.number, out.head))
}
pub fn batch(
    cfg: &Path,
    checkpoint: &str,
    head: &str,
    first: u64,
    count: u64,
    path: &Path,
    now: u64,
) -> Result<Value, String> {
    if first == 0 || !(1..=50000).contains(&count) || first > 999_999_999_999 - count + 1 {
        return Err("invalid collector batch".into());
    }
    let (c, id) = config(cfg)?;
    let p = policy(&c)?;
    let dir = root(p)?;
    let _lock = storage::lock(dir)?;
    let mut out = load(p, &id, false)?;
    pin(&out.checkpoint, checkpoint)?;
    pin(&out.head, head)?;
    let before = out.state.stored();
    for n in first..first + count {
        let path = path.join(format!("{n:012}.json"));
        append(p, dir, &id, &mut out, n, Some(&path), now)
            .map_err(|e| format!("batch stopped at {n}, last source_head {}: {e}", out.head))?;
    }
    Ok(
        json!({"action":"collected","source_head":out.head,"stored":out.state.stored(),"added":out.state.stored()-before,"checkpoint":checkpoint}),
    )
}
