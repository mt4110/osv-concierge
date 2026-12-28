//! Group commit for collectors that want bounded writes and resumable ingestion.
use super::*;
use concierge_core::update::rescan::delivery::checkpoint::{INTAKE_BYTES, INTAKE_ROWS};
use std::time::Duration;
const PAUSE: Duration = Duration::from_millis(100);
const MAX_COUNT: u64 = 50_000;

pub struct Intake<'a> {
    pub checkpoint: &'a str,
    pub head: &'a str,
    pub first: u64,
    pub count: u64,
    pub inputs: &'a Path,
    pub now: u64,
}

pub fn ingest(config_file: &Path, request: Intake<'_>) -> Result<Value, String> {
    let Intake {
        checkpoint,
        head,
        first,
        count,
        inputs,
        now: _,
    } = request;
    if first == 0 || !(1..=MAX_COUNT).contains(&count) || first > 999_999_999_999 - count + 1 {
        return Err("invalid intake range".into());
    }
    let end = first + count - 1;
    let (config, id) = config(config_file)?;
    let policy = policy(&config)?;
    let dir = root(policy)?;
    let _lock = storage::lock(dir)?;
    let mut out = load(policy, &id, false)?;
    let before = out.state.stored();
    if out.sealed != out.state.last()?.number {
        return Err("seal the live collector tail before grouped intake".into());
    }

    // The supplied pins identify the exact checkpoint at the start of the job.
    // When recovering a lost result, verify every intervening capture against
    // this request before writing any additional record.
    let (_, pinned) = out
        .checkpoints
        .iter()
        .find(|(hash, _)| hash == checkpoint)
        .ok_or("intake checkpoint missing or rolled back")?;
    pin(out.hash(*pinned)?, head)?;
    let pinned_stored = out
        .state
        .items
        .partition_point(|(number, _)| number <= pinned) as u64;
    if first > pinned_stored + 1
        || (*pinned < out.sealed && (before > end || out.sealed - pinned != before - pinned_stored))
    {
        return Err("intake range does not cover the committed suffix".into());
    }
    for seq in first..=end.min(before) {
        let data = read_capture(inputs, seq)?;
        pin(
            &digest(&data),
            &out.state.items[(seq - 1) as usize].1.sha256,
        )?;
    }

    // A prior process may have died just after rename and before directory sync.
    fs::fsync(Bundle::open(&dir.join("packs")).map_err(err)?.0).map_err(err)?;
    fs::fsync(Bundle::open(dir).map_err(err)?.0).map_err(err)?;
    let signer = key(policy, dir)?;
    let mut next = first.max(before + 1);
    let mut groups = 0;
    while next <= end {
        let group_start = next;
        let published = commit_group(&signer, dir, &id, &mut out, &request, &mut next, end)
            .map_err(|e| format!("intake stopped at group starting {group_start}: {e}"))?;
        out.checkpoint = published.head;
        out.sealed = out.state.last()?.number;
        out.generation += 1;
        groups += 1;
        if next <= end {
            std::thread::sleep(PAUSE);
        }
    }
    Ok(
        json!({"action":"collected","checkpoint":out.checkpoint,"source_head":out.head,
        "stored":out.state.stored(),"added":out.state.stored()-before,"groups":groups}),
    )
}

fn read_capture(inputs: &Path, seq: u64) -> Result<Vec<u8>, String> {
    input(&inputs.join(format!("{seq:012}.json")))
}

fn commit_group(
    signer: &SigningKey,
    dir: &Path,
    id: &str,
    out: &mut Outbox,
    request: &Intake<'_>,
    next: &mut u64,
    end: u64,
) -> Result<pack::Published, String> {
    let mut raw = Vec::new();
    for _ in 0..INTAKE_ROWS {
        if *next > end {
            break;
        }
        let capture = read_capture(request.inputs, *next)?;
        let prior = out.state.last()?;
        let item = Item {
            sequence: *next,
            observed: observed(&prior.service, prior.floor, &capture)?,
            sha256: digest(&capture),
        };
        let n = prior
            .number
            .checked_add(1)
            .filter(|n| *n <= 999_999_999_999)
            .ok_or("collector number exhausted")?;
        let pulse = Pulse {
            schema: 1,
            config: id.into(),
            previous: out.head.clone(),
            number: n,
            at: request.now,
            planned: prior.planned.max(*next),
            service: prior.service.clone(),
            floor: prior.floor,
            item: Some(item),
        };
        let body = serde_json::to_vec(&pulse).map_err(err)?;
        let frame_size = 72 + body.len() + capture.len();
        if !raw.is_empty() && raw.len() + frame_size > INTAKE_BYTES as usize {
            break;
        }
        let row = Row {
            sig: sign(signer, SOURCE, &body)?.to_vec(),
            body,
            capture: Some(capture),
        };
        out.state.accept(pulse, id, &out.head, n)?;
        out.head = digest(&row.body);
        row.encode(&mut raw);
        *next += 1;
    }
    pack::publish_pack(
        signer,
        dir,
        id,
        out,
        pack::Pack {
            schema: 2,
            through: out.state.last()?.number,
            head: &out.head,
            raw: &raw,
        },
    )
}
