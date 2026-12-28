//! Collector-owned, signed gzip chunks. A signature covers the exact embedded
//! metadata, original signatures and observations, independently of the recorder.
use super::*;
use concierge_core::update::rescan::delivery::checkpoint::{Checkpoint, MAX_BYTES, MAX_ROWS};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
};

const DOMAIN: &[u8] = b"osv-concierge/collector-checkpoint/v1\0";
pub(super) const FILES: [&str; 3] = ["checkpoint.json", "checkpoint.sig", "records.gz"];
pub(super) const LIMIT: u64 = MAX_BYTES + 1024 * 1024;
pub(super) struct Row {
    pub body: Vec<u8>,
    pub(super) sig: Vec<u8>,
    pub capture: Option<Vec<u8>>,
}
impl Row {
    pub fn files(&self) -> impl Iterator<Item = (&'static str, &[u8])> {
        [
            ("record.json", self.body.as_slice()),
            ("record.sig", self.sig.as_slice()),
        ]
        .into_iter()
        .chain(self.capture.as_deref().map(|b| ("capture.json", b)))
    }
    fn read(dir: &Bundle) -> Result<Self, String> {
        let mut capture = None;
        for e in Dir::read_from(&dir.0).map_err(err)? {
            match e.map_err(err)?.file_name().to_bytes() {
                b"." | b".." | b"record.json" | b"record.sig" => (),
                b"capture.json" => capture = Some(dir.read("capture.json").map_err(err)?),
                _ => return Err("unexpected collector file".into()),
            }
        }
        Ok(Self {
            body: dir.read("record.json").map_err(err)?,
            sig: read_file(&dir.0, "record.sig", 64, "invalid signature")
                .map_err(err)?
                .bytes,
            capture,
        })
    }
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), String> {
        let sig = ed25519_dalek::Signature::from_slice(&self.sig).map_err(err)?;
        key.verify_strict(&[SOURCE, &self.body].concat(), &sig)
            .map_err(|_| "collector signature changed".into())
    }
    pub(super) fn encode(&self, v: &mut Vec<u8>) {
        v.extend((self.body.len() as u32).to_be_bytes());
        v.extend((self.capture.as_ref().map_or(0, Vec::len) as u32).to_be_bytes());
        v.extend(&self.sig);
        v.extend(&self.body);
        if let Some(bytes) = &self.capture {
            v.extend(bytes);
        }
    }
    fn decode(data: &mut &[u8]) -> Result<Self, String> {
        let mut field = || {
            let mut buf = [0; 4];
            data.read_exact(&mut buf).map_err(err)?;
            let n = u32::from_be_bytes(buf);
            if u64::from(n) > MAX_INPUT {
                return Err("oversized collector member".into());
            }
            Ok::<usize, String>(n as usize)
        };
        let n = field()?;
        let m = field()?;
        if data.len() < 64 + n + m {
            return Err("truncated collector data".into());
        }
        let sig = data[..64].to_vec();
        let body = data[64..64 + n].to_vec();
        let capture = (m > 0).then(|| data[64 + n..64 + n + m].to_vec());
        *data = &data[64 + n + m..];
        Ok(Self { sig, body, capture })
    }
}

pub(super) fn checkpoint(
    dir: &Bundle,
    id: &str,
    key: &VerifyingKey,
    out: &Outbox,
) -> Result<(Checkpoint, String, Vec<u8>), String> {
    for e in Dir::read_from(&dir.0).map_err(err)? {
        let e = e.map_err(err)?;
        let name = e.file_name().to_str().map_err(err)?;
        if !matches!(name, "." | "..") && !FILES.contains(&name) {
            return Err("unexpected checkpoint member".into());
        }
    }
    let body = dir.read("checkpoint.json").map_err(err)?;
    signature::verify(dir, "checkpoint.sig", key, &[DOMAIN, &body].concat())?;
    let c = Checkpoint::parse(&body, id, out.generation + 1, &out.checkpoint, out.sealed)?;
    let gz = read_file(&dir.0, "records.gz", LIMIT, "oversized collector pack")
        .map_err(err)?
        .bytes;
    pin(&digest(&gz), &c.gzip_sha256)?;
    let mut reader = GzDecoder::new(&gz[..]).take(c.raw_bytes + 1);
    let mut data = Vec::new();
    reader.read_to_end(&mut data).map_err(err)?;
    if reader.limit() != 1 || !reader.into_inner().into_inner().is_empty() {
        return Err("collector length or trailing data".into());
    }
    Ok((c, digest(&body), data))
}

pub(super) fn visit(
    base: &Path,
    id: &str,
    key: &VerifyingKey,
    full: bool,
    mut f: impl FnMut(u64, &Row) -> Result<(), String>,
) -> Result<Outbox, String> {
    visit_with_format(base, id, key, full, |n, row, _| f(n, row))
}
fn visit_with_format(
    base: &Path,
    id: &str,
    key: &VerifyingKey,
    full: bool,
    mut f: impl FnMut(u64, &Row, bool) -> Result<(), String>,
) -> Result<Outbox, String> {
    let mut out = Outbox::new();
    let chain = Chain::open(base)?;
    for g in 1..=chain.count {
        let (c, head, data) = checkpoint(&chain.entry(g)?, id, key, &out)?;
        let mut bytes = data.as_slice();
        for n in c.from + 1..=c.through {
            let row = Row::decode(&mut bytes)?;
            out.accept(id, n, &row, key, full)?;
            f(n, &row, c.schema == 2)?;
        }
        if !bytes.is_empty() {
            return Err("trailing collector records".into());
        }
        pin(&out.head, &c.source_head)?;
        out.generation = g;
        out.checkpoints.push((head.clone(), c.through));
        out.checkpoint = head;
        out.sealed = c.through;
    }
    Ok(out)
}
pub(super) fn scan(
    p: &Policy,
    id: &str,
    full: bool,
    mut f: impl FnMut(u64, &Row) -> Result<(), String>,
) -> Result<Outbox, String> {
    let path = root(p)?;
    let chain = Chain::open(&path.join("records"))?;
    let key = signature::trusted(p.collector_public.as_ref())?;
    let mut live = BTreeSet::new();
    for entry in Dir::read_from(&chain.root.0).map_err(err)? {
        let entry = entry.map_err(err)?;
        let name = entry.file_name().to_str().map_err(err)?;
        if !matches!(name, "." | "..") {
            let n = name.parse::<u64>().map_err(err)?;
            if n == 0 || name != format!("{n:012}") || !live.insert(n) {
                return Err("invalid collector record name".into());
            }
        }
    }
    let base = path.join("packs");
    let retired = retire::cutoff(path, id, &key)?;
    let mut out = if base.try_exists().map_err(err)? {
        visit_with_format(&base, id, &key, full, |n, row, packed_only| {
            if live.remove(&n) {
                retire::compare(&chain.entry(n)?, row, n <= retired.0, false)?;
            } else if n > retired.0 && !packed_only {
                return Err("missing unretired collector record".into());
            }
            f(n, row)
        })?
    } else {
        Outbox::new()
    };
    out.retired = retired.0;
    if out.retired > 0 {
        pin(out.hash(out.retired)?, &retired.1)?;
    }
    for n in live {
        if n != out.hashes.len() as u64 + 1 {
            return Err("collector gap".into());
        }
        let row = Row::read(&chain.entry(n)?)?;
        out.accept(id, n, &row, &key, true)?;
        f(n, &row)?;
    }
    out.state.last()?;
    Ok(out)
}
pub fn check(path: &Path, previous: &str, head: &str, full: bool) -> Result<Value, String> {
    let (c, id) = config(path)?;
    let p = policy(&c)?;
    let _lock = storage::lock(root(p)?)?;
    let out = load(p, &id, full)?;
    pin(&out.checkpoint, previous)?;
    pin(&out.head, head)?;
    let count = out.state.last()?.number;
    let reused = if full { 0 } else { out.sealed };
    Ok(
        json!({"verified":true,"checkpoint":out.checkpoint,"source_head":out.head,"stored":out.state.stored(),"pulses":count,"retired":out.retired,"signatures_verified":count-reused,"signatures_reused":reused}),
    )
}
pub fn seal(path: &Path, previous: &str, head: &str) -> Result<Value, String> {
    let (c, id) = config(path)?;
    let p = policy(&c)?;
    let dir = root(p)?;
    let _lock = storage::lock(dir)?;
    let out = load(p, &id, false)?;
    pin(&out.checkpoint, previous)?;
    pin(&out.head, head)?;
    if out.sealed == out.state.last()?.number {
        return Ok(json!({"action":"unchanged","checkpoint":previous,"source_head":head}));
    }
    let chain = Chain::open(&dir.join("records"))?;
    let signer = key(p, dir)?;
    let public = signer.verifying_key();
    let mut raw = vec![];
    let mut end = out.sealed;
    for n in out.sealed + 1..=out.state.last()?.number.min(out.sealed + MAX_ROWS) {
        let row = Row::read(&chain.entry(n)?)?;
        row.verify(&public)?;
        pin(&digest(&row.body), out.hash(n)?)?;
        match (Pulse::parse(&row.body)?.item, &row.capture) {
            (Some(i), Some(b)) => pin(&digest(b), &i.sha256)?,
            (None, None) => (),
            _ => return Err("collector changed during seal".into()),
        }
        let len = raw.len();
        row.encode(&mut raw);
        if raw.len() as u64 > MAX_BYTES {
            raw.truncate(len);
            break;
        }
        end = n;
    }
    let g = out.generation + 1;
    let tip = out.hash(end)?;
    let published = publish_pack(
        &signer,
        dir,
        &id,
        &out,
        Pack {
            schema: 1,
            through: end,
            head: tip,
            raw: &raw,
        },
    )?;
    Ok(
        json!({"action":"sealed","checkpoint":published.head,"source_head":head,"generation":g,"through":end,"remaining":out.state.last()?.number-end,"raw_bytes":raw.len(),"compressed_bytes":published.bytes}),
    )
}
pub(super) struct Pack<'a> {
    pub schema: u32,
    pub through: u64,
    pub head: &'a str,
    pub raw: &'a [u8],
}
pub(super) struct Published {
    pub head: String,
    bytes: usize,
}
pub(super) fn publish_pack(
    signer: &SigningKey,
    dir: &Path,
    id: &str,
    out: &Outbox,
    pack: Pack<'_>,
) -> Result<Published, String> {
    let base = dir.join("packs");
    if !base.try_exists().map_err(err)? {
        output(&base)?;
        fs::fsync(Bundle::open(dir).map_err(err)?.0).map_err(err)?;
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(pack.raw).map_err(err)?;
    let compressed = gz.finish().map_err(err)?;
    let g = out.generation + 1;
    let seal = Checkpoint {
        schema: pack.schema,
        config: id.to_owned(),
        generation: g,
        previous: out.checkpoint.clone(),
        from: out.sealed,
        through: pack.through,
        source_head: pack.head.to_owned(),
        raw_bytes: pack.raw.len() as u64,
        gzip_sha256: digest(&compressed),
    };
    let bytes = serde_json::to_vec(&seal).map_err(err)?;
    let tmp = tempfile::Builder::new()
        .prefix(".packing-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)
        .map_err(err)?;
    let staged = Bundle::open(tmp.path()).map_err(err)?;
    store(&staged, "checkpoint.json", &bytes[..]).map_err(err)?;
    store(
        &staged,
        "checkpoint.sig",
        sign(signer, DOMAIN, &bytes)?.as_slice(),
    )
    .map_err(err)?;
    store(&staged, "records.gz", &compressed[..]).map_err(err)?;
    fs::fsync(&staged.0).map_err(err)?;
    let (_, head, decoded) = checkpoint(&staged, id, &signer.verifying_key(), out)?;
    if decoded != pack.raw {
        return Err("checkpoint write mismatch".into());
    }
    storage::publish(tmp.path(), &base.join(format!("{g:012}")))?;
    Ok(Published {
        head,
        bytes: compressed.len(),
    })
}

#[test]
fn reject_truncated_and_oversized_packed_frames() {
    let mut bytes = vec![];
    Row {
        body: vec![1; 128],
        sig: vec![2; 64],
        capture: Some(vec![3; 100]),
    }
    .encode(&mut bytes);
    for i in 0..bytes.len() {
        assert!(Row::decode(&mut &bytes[..i]).is_err())
    }
    assert!(Row::decode(&mut bytes.as_slice()).is_ok());
    bytes[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(Row::decode(&mut bytes.as_slice()).is_err());
}
