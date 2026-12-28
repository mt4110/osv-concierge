use super::*;

pub struct Database<'a> {
    pub root: &'a Path,
    pub head: &'a str,
    pub public: &'a Path,
}

fn zip(dir: &Bundle, name: &str, release: &Release) -> Result<Vec<u8>, String> {
    let data = read_file(&dir.0, name, DATABASE_LIMIT, "database too large")
        .map_err(err)?
        .bytes;
    validate_zip(&data, release)?;
    Ok(data)
}
fn validate_zip(data: &[u8], release: &Release) -> Result<(), String> {
    if !data.starts_with(b"PK\x03\x04") || digest(data) != release.sha256 {
        return Err("invalid ZIP or database digest mismatch".into());
    }
    Ok(())
}
pub fn issue_database(
    release: Release,
    path: &Path,
    out: &Path,
    secret: &Path,
) -> Result<Value, String> {
    release.validate()?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid ZIP path")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let data = zip(&Bundle::open(parent).map_err(err)?, name, &release)?;
    let key = signature::load(secret, path)?;
    let bytes = serde_json::to_vec(&release).map_err(err)?;
    let sig = sign(&key, DB, &bytes)?;
    let dir = output(out)?;
    write(&dir, &data, &bytes, &sig)?;
    Ok(
        json!({"release_sha256":digest(&bytes),"release":release,"signer_sha256":digest(key.verifying_key().as_bytes())}),
    )
}
fn write(dir: &Bundle, data: &[u8], bytes: &[u8], sig: &[u8]) -> Result<(), String> {
    store(dir, "database.zip", data).map_err(err)?;
    store(dir, "release.json", bytes).map_err(err)?;
    store(dir, "release.sig", sig).map_err(err)
}

pub(super) fn authenticate(
    dir: &Bundle,
    key: &VerifyingKey,
) -> Result<(Release, Vec<u8>, Vec<u8>), String> {
    let bytes = read_file(&dir.0, "release.json", 4096, "oversize release")
        .map_err(err)?
        .bytes;
    let sig = signature::verify(dir, "release.sig", key, &[DB, &bytes].concat())?;
    Ok((Release::parse(&bytes)?, bytes, sig))
}
pub(super) struct Store {
    chain: Chain,
    key: VerifyingKey,
    pub feed: Feed,
}
impl Database<'_> {
    pub(super) fn open(&self, audit: bool) -> Result<Store, String> {
        self.open_with_archive(audit, None)
    }
    pub(super) fn open_with_archive(
        &self,
        audit: bool,
        catalog: Option<&watch::archive::Catalog>,
    ) -> Result<Store, String> {
        outside(self.public, self.root)?;
        let key = signature::trusted(self.public)?;
        let chain = Chain::open(self.root)?;
        let mut head = FIRST.to_owned();
        let mut feed = Feed::default();
        let mut payloads = watch::archive::Payloads::new(catalog, Stream::Database);
        for n in 1..=chain.count {
            let dir = chain.entry(n)?;
            let (r, bytes, _) = authenticate(&dir, &key)?;
            if audit {
                validate_zip(&payloads.read(&dir, n, "database.zip")?, &r)?;
            }
            head = digest(&bytes);
            feed.accept(head.clone(), r)?;
        }
        pin(&head, self.head)?;
        Ok(Store { chain, feed, key })
    }
}
impl Store {
    pub(super) fn current(&self) -> Result<Vec<u8>, String> {
        let r = self.feed.latest()?;
        zip(&self.chain.entry(r.serial)?, "database.zip", r)
    }
    pub(super) fn signer(&self) -> String {
        digest(self.key.as_bytes())
    }
}
pub fn update_database(
    db: Database<'_>,
    kind: Kind,
    bundle: &Path,
    expected: &str,
    now: u64,
) -> Result<Value, String> {
    prepare(db, kind, bundle, expected, now, None)?.commit()
}
pub(super) fn prepare(
    db: Database<'_>,
    kind: Kind,
    bundle: &Path,
    expected: &str,
    now: u64,
    catalog: Option<&watch::archive::Catalog>,
) -> Result<Prepared, String> {
    outside(db.public, bundle)?;
    outside(db.root, bundle)?;
    let mut state = db.open_with_archive(false, catalog)?;
    let source = Bundle::open(bundle).map_err(err)?;
    let (r, bytes, sig) = authenticate(&source, &state.key)?;
    if r.kind != kind {
        return Err("database ecosystem mismatch".into());
    }
    r.valid_at(now)?;
    pin(&digest(&bytes), expected)?;
    let data = zip(&source, "database.zip", &r)?;
    state.feed.accept(expected.into(), r)?;
    let summary = json!({"database_head":expected,"release":state.feed.latest()?,"signer_sha256":state.signer()});
    Ok(Prepared {
        chain: state.chain,
        files: [
            ("database.zip".into(), data),
            ("release.json".into(), bytes),
            ("release.sig".into(), sig),
        ]
        .into(),
        summary,
    })
}
