//! Publish an authenticated cutoff before reclaiming any duplicate bytes.
//! Only exact members of independently verified checkpoints are eligible.
use super::*;
use concierge_core::update::rescan::delivery::checkpoint::Retirement;
use std::io::Write;
const DOMAIN: &[u8] = b"osv-concierge/collector-retirement/v1\0";

pub(super) fn cutoff(
    path: &Path,
    id: &str,
    public: &VerifyingKey,
) -> Result<(u64, String), String> {
    if !path.join("retired").try_exists().map_err(err)? {
        return Ok((0, FIRST.into()));
    }
    let bytes = Bundle::open(path)
        .map_err(err)?
        .read("retired")
        .map_err(err)?;
    let (sig, body) = bytes.split_at_checked(64).ok_or("short retirement")?;
    public
        .verify_strict(
            &[DOMAIN, body].concat(),
            &ed25519_dalek::Signature::from_slice(sig).map_err(err)?,
        )
        .map_err(err)?;
    let m = Retirement::parse(body, id)?;
    Ok((m.through, m.source_head))
}
pub(super) fn compare(dir: &Bundle, row: &Row, partial: bool, reclaim: bool) -> Result<(), String> {
    let mut names = vec![];
    for e in Dir::read_from(&dir.0).map_err(err)? {
        let e = e.map_err(err)?;
        let name = e.file_name().to_str().map_err(err)?;
        if matches!(name, "." | "..") {
            continue;
        }
        let (file, expected) = row
            .files()
            .find(|(k, _)| *k == name)
            .ok_or("unknown original file")?;
        if dir.read(file).map_err(err)? != expected {
            return Err("original differs from signed collector pack".into());
        }
        names.push(file);
    }
    if !partial && names.len() != row.files().count() {
        return Err("incomplete unretired original".into());
    }
    if reclaim {
        for file in names {
            fs::unlinkat(&dir.0, file, fs::AtFlags::empty()).map_err(err)?;
        }
        fs::fsync(&dir.0).map_err(err)?;
    }
    Ok(())
}
fn independent(base: &Path, p: &Policy) -> Result<(), String> {
    let canon = base.canonicalize().map_err(err)?;
    let live = Path::new(&p.outbox);
    if canon != base || canon.starts_with(live) || live.starts_with(&canon) {
        return Err("backup must be separate from live collector".into());
    }
    Ok(())
}
fn staging(dest: &Path, p: &Policy) -> Result<tempfile::TempDir, String> {
    let parent = dest.parent().ok_or("no output parent")?;
    if !dest.is_absolute()
        || parent.canonicalize().map_err(err)? != parent
        || dest.starts_with(&p.outbox)
        || dest.try_exists().map_err(err)?
    {
        return Err("new canonical absolute destination outside outbox required".into());
    }
    tempfile::Builder::new()
        .prefix(".collector-copy-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(err)
}
fn copy(base: &Path, target: &Path) -> Result<(), String> {
    let src = Chain::open(base)?;
    for n in 1..=src.count {
        let dir = src.entry(n)?;
        let d = output(&target.join(format!("{n:012}")))?;
        for file in pack::FILES {
            let b = read_file(
                &dir.0,
                file,
                if file == "records.gz" {
                    pack::LIMIT
                } else {
                    MAX_INPUT
                },
                "oversized backup",
            )
            .map_err(err)?;
            store(&d, file, b.bytes.as_slice()).map_err(err)?;
        }
        fs::fsync(&d.0).map_err(err)?;
    }
    fs::fsync(Bundle::open(target).map_err(err)?.0).map_err(err)
}
fn audit(base: &Path, p: &Policy, id: &str, pin_head: &str) -> Result<Outbox, String> {
    let public = signature::trusted(p.collector_public.as_ref())?;
    let out = pack::visit(base, id, &public, true, |_, _| Ok(()))?;
    out.state.last()?;
    pin(&out.checkpoint, pin_head)?;
    Ok(out)
}
pub fn export(cfg: &Path, head: &str, dest: &Path) -> Result<Value, String> {
    let (c, id) = config(cfg)?;
    let p = policy(&c)?;
    let dir = root(p)?;
    let _lock = storage::lock(dir)?;
    let out = load(p, &id, true)?;
    pin(&out.checkpoint, head)?;
    let tmp = staging(dest, p)?;
    copy(&dir.join("packs"), tmp.path())?;
    let saved = audit(tmp.path(), p, &id, head)?;
    storage::publish(tmp.path(), dest)?;
    Ok(
        json!({"action":"exported","through":saved.sealed,"checkpoint":head,"source_head":saved.head}),
    )
}
pub(super) fn write_row(parent: &Path, n: u64, row: &Row) -> Result<(), String> {
    let dir = output(&parent.join(format!("{n:012}")))?;
    for (name, bytes) in row.files() {
        store(&dir, name, bytes).map_err(err)?;
    }
    fs::fsync(&dir.0).map_err(err)
}
pub fn restore(cfg: &Path, base: &Path, head: &str, dest: &Path) -> Result<Value, String> {
    let (c, id) = config(cfg)?;
    let p = policy(&c)?;
    independent(base, p)?;
    if dest.starts_with(base) {
        return Err("restore outside backup".into());
    }
    let tmp = staging(dest, p)?;
    let records = tmp.path().join("records");
    let packs = tmp.path().join("packs");
    let dir = output(&records)?;
    output(&packs)?;
    audit(base, p, &id, head)?;
    copy(base, &packs)?;
    let key = signature::trusted(p.collector_public.as_ref())?;
    let out = pack::visit(&packs, &id, &key, true, |n, row| {
        write_row(&records, n, row)
    })?;
    pin(&out.checkpoint, head)?;
    let restored = Chain::open(&records)?;
    pack::visit(&packs, &id, &key, false, |n, row| {
        compare(&restored.entry(n)?, row, false, false)
    })?;
    fs::fsync(&dir.0).map_err(err)?;
    fs::fsync(Bundle::open(tmp.path()).map_err(err)?.0).map_err(err)?;
    storage::publish(tmp.path(), dest)?;
    Ok(
        json!({"action":"restored","checkpoint":head,"source_head":out.head,"stored":out.state.stored(),"through":out.sealed}),
    )
}
pub fn retire(cfg: &Path, head: &str, backup: &Path) -> Result<Value, String> {
    let (c, id) = config(cfg)?;
    let p = policy(&c)?;
    let dir = root(p)?;
    let _lock = storage::lock(dir)?;
    independent(backup, p)?;
    let out = load(p, &id, true)?;
    pin(&out.checkpoint, head)?;
    let saved = audit(backup, p, &id, head)?;
    pin(out.hash(saved.sealed)?, &saved.head)?;
    let signer = key(p, dir)?;
    if out.retired < saved.sealed {
        let m = Retirement {
            config: id.clone(),
            through: saved.sealed,
            source_head: saved.head,
        };
        let body = serde_json::to_vec(&m).map_err(err)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(err)?;
        tmp.write_all(&sign(&signer, DOMAIN, &body)?).map_err(err)?;
        tmp.write_all(&body).map_err(err)?;
        tmp.as_file().sync_all().map_err(err)?;
        tmp.persist(dir.join("retired")).map_err(err)?;
    }
    fs::fsync(Bundle::open(dir).map_err(err)?.0).map_err(err)?;
    let checked = load(p, &id, true)?;
    pin(&checked.checkpoint, head)?;
    if checked.retired != saved.sealed {
        return Err("retirement not durable".into());
    }
    let chain = Chain::open(&dir.join("records"))?;
    let mut reclaimed = 0u64;
    let mut live = std::collections::BTreeSet::new();
    for e in Dir::read_from(&chain.root.0).map_err(err)? {
        let e = e.map_err(err)?;
        let name = e.file_name().to_str().map_err(err)?;
        if !matches!(name, "." | "..") {
            live.insert(name.parse::<u64>().map_err(err)?);
        }
    }
    let verified = pack::visit(
        &dir.join("packs"),
        &id,
        &signer.verifying_key(),
        true,
        |n, row| {
            if n <= saved.sealed && live.contains(&n) {
                compare(&chain.entry(n)?, row, true, true)?;
                fs::unlinkat(&chain.root.0, format!("{n:012}"), fs::AtFlags::REMOVEDIR)
                    .map_err(err)?;
                reclaimed += 1;
            }
            Ok(())
        },
    )?;
    fs::fsync(&chain.root.0).map_err(err)?;
    pin(&verified.checkpoint, head)?;
    let after = load(p, &id, true)?;
    pin(&out.head, &after.head)?;
    Ok(
        json!({"action":"retired","checkpoint":head,"through":saved.sealed,"reclaimed_records":reclaimed,"source_head":after.head,"live_tail":after.state.last()?.number-saved.sealed}),
    )
}
