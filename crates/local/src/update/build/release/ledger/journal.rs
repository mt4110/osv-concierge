use super::super::{
    remediation::verified,
    rescan::{self, Rescan},
};
use super::*;
use concierge_core::update::rescan::{ledger::Recorded, queue::Index};

pub struct Journal<'a> {
    pub root: &'a Path,
    pub head: &'a str,
    pub database: Database<'a>,
}

pub(super) struct Tail {
    chain: Chain,
    pub(super) prior: Option<Segment>,
    checkpoint: Option<Checkpoint>,
    gaps: u64,
}
fn read_segment(
    dir: &Bundle,
    s: &Segment,
    payloads: &mut watch::archive::Payloads<'_>,
) -> Result<(History, Checkpoint, Recorded), String> {
    for name in ["report.json", "history.json", "checkpoint.json"] {
        if !s.files.contains_key(name) {
            return Err("missing mandatory journal file".into());
        }
    }
    for entry in rustix::fs::Dir::read_from(&dir.0).map_err(err)? {
        let entry = entry.map_err(err)?;
        let name = entry.file_name().to_str().map_err(err)?;
        if !matches!(name, "." | ".." | "segment.json" | "segment.sig")
            && !s.files.contains_key(name)
        {
            return Err("unsigned file in signed history".into());
        }
    }
    let mut report = None;
    let mut history = None;
    let mut checkpoint = None;
    for (name, hash) in &s.files {
        let bytes = payloads.read(dir, s.sequence, name)?;
        if digest(&bytes) != *hash {
            return Err(format!("modified signed file: {name}"));
        }
        match name.as_str() {
            "report.json" => report = Some(Recorded::parse(&bytes)?),
            "history.json" => history = Some(History::parse_signed(&bytes, 0)?),
            "checkpoint.json" => checkpoint = Some(Checkpoint::decode(&bytes)?),
            _ => (),
        }
    }
    let state = checkpoint.ok_or("missing checkpoint")?;
    if state.observed() != s.observed {
        return Err("observation checkpoint mismatch".into());
    }
    Ok((
        history.ok_or("missing history")?,
        state,
        report.ok_or("missing report")?,
    ))
}
impl Journal<'_> {
    pub(super) fn open(
        &self,
        db: &database::Store,
        key: &VerifyingKey,
        inbox: Option<&Index>,
        catalog: Option<&watch::archive::Catalog>,
    ) -> Result<Tail, String> {
        if db.signer() == digest(key.as_bytes()) {
            return Err("use separate database and journal keys".into());
        }
        let chain = Chain::open(self.root)?;
        if let Some(c) = catalog {
            c.require(Stream::Journal, chain.count)?;
        }
        let mut gaps = 0;
        let mut head = FIRST.to_owned();
        let mut prior = None;
        let mut checkpoint = None;
        let mut payloads = watch::archive::Payloads::new(catalog, Stream::Journal);
        for n in 1..=chain.count {
            let dir = chain.entry(n)?;
            let bytes = dir.read("segment.json").map_err(err)?;
            if let Some(c) = catalog {
                c.verify(Stream::Journal, n, &dir, &bytes, key)?;
            } else {
                signature::verify(&dir, "segment.sig", key, &[LOG, &bytes].concat())?;
            }
            let segment = Segment::parse(&bytes)?;
            let (history, state, report) = read_segment(&dir, &segment, &mut payloads)?;
            segment.check(prior.as_ref(), &head, &db.feed, &history)?;
            if let Some(index) = inbox {
                index.audit(&history)?;
            }
            gaps += report.audit(prior.as_ref(), &segment, &history)?;
            prior = Some(segment);
            checkpoint = Some(state);
            head = digest(&bytes);
        }
        pin(&head, self.head)?;
        Ok(Tail {
            chain,
            prior,
            checkpoint,
            gaps,
        })
    }
}

pub fn verify_history(spec: Journal<'_>, public: &Path) -> Result<Value, String> {
    outside(public, spec.root)?;
    outside(public, spec.database.root)?;
    outside(spec.database.public, spec.root)?;
    let db = spec.database.open(true)?;
    let key = signature::trusted(public)?;
    let tail = spec.open(&db, &key, None, None)?;
    let last = tail.prior.ok_or("no signed history")?;
    Ok(
        json!({"verified":true,"observation_gap_count":tail.gaps,"journal_head":spec.head,"journal_signer":digest(key.as_bytes()),
        "segments":last.sequence,"rounds":last.total_rounds,"proof_sha256":last.proof_sha256,"as_of":last.as_of,
        "database_head":spec.database.head,"database_signer":db.signer(),"last_scanned_release":last.release_sha256}),
    )
}

pub fn append(
    spec: Rescan<'_>,
    head: &str,
    database: Database<'_>,
    secret: &Path,
    now: u64,
) -> Result<(Value, Status), String> {
    let (prepared, status) = prepare(spec, head, database, secret, now, false, None)?;
    Ok((prepared.commit()?, status))
}
pub(super) fn prepare(
    spec: Rescan<'_>,
    head: &str,
    database: Database<'_>,
    secret: &Path,
    now: u64,
    queued: bool,
    catalog: Option<&watch::archive::Catalog>,
) -> Result<(Prepared, Status), String> {
    let journal = Journal {
        root: spec.out,
        head,
        database,
    };
    let db = &journal.database;
    for dir in [
        Some(spec.proof),
        Some(spec.history),
        spec.plan,
        Some(db.root),
        Some(spec.out),
    ]
    .into_iter()
    .flatten()
    {
        outside(secret, dir)?;
        outside(spec.key, dir)?;
        outside(db.public, dir)?;
        if dir != spec.out {
            outside(spec.out, dir)?;
        }
    }
    let v = verified(spec.proof, spec.pin, spec.key)?;
    let store_db = db.open_with_archive(false, catalog)?;
    let key = signature::load(secret, spec.history)?;
    let public = key.verifying_key();
    let build = &v.proof.candidate.signer_sha256;
    if *build == store_db.signer() || *build == digest(public.as_bytes()) {
        return Err("build key cannot sign databases or history".into());
    }
    let tail = journal.open(&store_db, &public, None, catalog)?;
    let release = store_db.feed.latest()?;
    if release.kind != v.proof.candidate.kind {
        return Err("wrong database for signed proof".into());
    }
    let history_bytes = Bundle::open(spec.history)
        .map_err(err)?
        .read("history.json")
        .map_err(err)?;
    let h = if queued {
        History::parse_signed(&history_bytes, v.proof.candidate.built_at)?
    } else {
        History::parse(&history_bytes, v.proof.candidate.built_at)?
    };
    let prior = tail.prior.as_ref();
    let n = tail.chain.count + 1;
    let rounds = prior.map_or(0, |s| s.total_rounds);
    let mut segment = Segment {
        schema: 1,
        sequence: n,
        previous: head.into(),
        proof_sha256: spec.pin.into(),
        database_serial: release.serial,
        release_sha256: db.head.into(),
        queue_last: h.rounds.last().and_then(|r| r.sequence),
        total_rounds: rounds + h.rounds.len() as u64,
        as_of: now,
        max_age: h.max_age,
        max_database_age: h.max_database_age,
        observed: now,
        files: Default::default(),
    };
    segment.check(prior, head, &store_db.feed, &h)?;
    if let Some(prev) = prior
        && prev.release_sha256 != db.head
        && release.sha256 == v.original_database()
    {
        return Err("rollback to original build database".into());
    }
    let trusted = rescan::Authenticated {
        database: store_db.current()?,
        prior: tail.checkpoint,
        sequence: n,
        start: rounds + 1,
        release: db.head.into(),
    };
    let mut result = rescan::scan(&spec, &v, &h, &history_bytes, Some(trusted))?;
    segment.observed = result.snapshot.observed();
    result.files.insert("history.json".into(), history_bytes);
    result.files.insert(
        "checkpoint.json".into(),
        serde_json::to_vec(&result.snapshot).map_err(err)?,
    );
    for (name, bytes) in &result.files {
        if bytes.len() as u64 > MAX_INPUT {
            return Err("signed file exceeds size limit".into());
        }
        segment.files.insert(name.clone(), digest(bytes));
    }
    segment.check(prior, head, &store_db.feed, &h)?;
    Recorded::parse(&result.files["report.json"])?.audit(prior, &segment, &h)?;
    let bytes = serde_json::to_vec(&segment).map_err(err)?;
    let sig = sign(&key, LOG, &bytes)?;
    result.files.insert("segment.json".into(), bytes.clone());
    result.files.insert("segment.sig".into(), sig.to_vec());
    let summary = json!({"journal_head":digest(&bytes),"segments":n,"rounds":segment.total_rounds,
        "database_head":db.head,"report":result.report});
    Ok((
        Prepared {
            chain: tail.chain,
            files: result.files,
            summary,
        },
        result.status,
    ))
}
