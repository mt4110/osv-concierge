//! Only recorder signatures may be reused. DB and collector keys are independent.
use super::*;
use std::{cell::Cell, collections::BTreeSet};
const DOMAIN: &[u8] = b"osv-concierge/archive-checkpoint/v1\0";

pub(super) fn role(kind: Stream) -> Option<(&'static str, &'static [u8])> {
    match kind {
        Stream::Journal => Some(("segment.sig", LOG)),
        Stream::Receipts => Some(("receipt.sig", storage::DOMAIN)),
        Stream::Inbox => Some(("entry.sig", inbox::DOMAIN)),
        Stream::Guards => Some(("record.sig", delivery::GUARD)),
        _ => None,
    }
}
pub(super) fn fingerprint(key: &VerifyingKey, domain: &[u8], body: &[u8], sig: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(key.as_bytes())
        .chain_update(domain)
        .chain_update(body)
        .chain_update(sig)
        .finalize()
        .into()
}
#[derive(Default)]
pub(in crate::update::build::release::ledger) struct Catalog {
    pub(super) generations: Vec<Seal>,
    pins: BTreeSet<String>,
    pub(super) head: String,
    pub(super) base: Option<PathBuf>,
    pub(super) last_scheduled_at: Option<u64>,
    pub(super) retirement: Option<concierge_core::update::rescan::archive::Retirement>,
    index: [Vec<[u8; 32]>; STREAMS],
    pub(super) full: bool,
    pub(super) reused: Cell<u64>,
    pub(super) verified: Cell<u64>,
}
impl Catalog {
    pub(super) fn empty() -> Self {
        Self {
            head: FIRST.to_owned(),
            ..Self::default()
        }
    }
    pub(super) fn push(
        &mut self,
        dir: &Bundle,
        id: &str,
        key: &VerifyingKey,
    ) -> Result<(), String> {
        for entry in Dir::read_from(&dir.0).map_err(err)? {
            let entry = entry.map_err(err)?;
            if !matches!(
                entry.file_name().to_bytes(),
                b"." | b".."
                    | b"checkpoint.json"
                    | b"checkpoint.sig"
                    | b"index.bin"
                    | b"history.gz"
            ) {
                return Err("unexpected generation file".into());
            }
        }
        let body = dir.read("checkpoint.json").map_err(err)?;
        signature::verify(dir, "checkpoint.sig", key, &[DOMAIN, &body].concat())?;
        let seal = Seal::parse(&body)?;
        seal.check(
            id,
            self.generations.len() as u64 + 1,
            &self.head,
            self.positions(),
        )?;
        if let Some(stamp) = &seal.schedule {
            if self.last_scheduled_at.is_some_and(|at| at > stamp.at) {
                return Err("archive schedule clock rolled back".into());
            }
            self.last_scheduled_at = Some(stamp.at);
        }
        let bytes = dir.read("index.bin").map_err(err)?;
        pin(&digest(&bytes), &seal.index_sha256)?;
        let mut entries = bytes.chunks_exact(32);
        if !entries.remainder().is_empty() {
            return Err("unaligned archive index".into());
        }
        for k in Stream::ALL {
            let i = k as usize;
            if let Some(last) = self.generations.last()
                && seal.from[i] == seal.through[i]
                && seal.heads[i] != last.heads[i]
            {
                return Err("archived stream fork".into());
            }
            if role(k).is_none() {
                continue;
            }
            for _ in seal.from[i]..seal.through[i] {
                self.index[i].push(
                    entries
                        .next()
                        .ok_or("short archive index")?
                        .try_into()
                        .map_err(err)?,
                );
            }
        }
        if entries.next().is_some() {
            return Err("trailing archive index".into());
        }
        codec::authenticate(dir, &seal)?;
        self.head = digest(&body);
        self.pins.insert(self.head.clone());
        self.generations.push(seal);
        Ok(())
    }
    pub(in crate::update::build::release::ledger::watch) fn open(
        path: &Path,
        id: &str,
        key: &VerifyingKey,
    ) -> Result<Self, String> {
        let mut c = Self::empty();
        if path.try_exists().map_err(err)? {
            c.base = Some(path.to_owned());
            let chain = Chain::open(path)?;
            c.read_chain(&chain, id, key)?;
        }
        Ok(c)
    }
    pub(super) fn read_chain(
        &mut self,
        chain: &Chain,
        id: &str,
        key: &VerifyingKey,
    ) -> Result<(), String> {
        for n in 1..=chain.count {
            self.push(&chain.entry(n)?, id, key)?;
        }
        Ok(())
    }
    pub(super) fn supports(&self, head: &str) -> bool {
        head == FIRST || self.pins.contains(head)
    }
    pub(super) fn head_at(&self, n: usize) -> Option<&str> {
        if n == 0 {
            Some(FIRST)
        } else if n == self.generations.len() {
            Some(&self.head)
        } else {
            self.generations.get(n).map(|next| next.previous.as_str())
        }
    }
    pub(super) fn positions(&self) -> Position {
        self.generations.last().map_or([0; STREAMS], |g| g.through)
    }
    pub(in crate::update::build::release::ledger::watch) fn count(&self, k: Stream) -> u64 {
        self.positions()[k as usize]
    }
    pub(in crate::update::build::release::ledger::watch) fn pin(&self) -> Option<String> {
        self.generations.last().map(|_| self.head.clone())
    }
    pub(in crate::update::build::release::ledger::watch) fn require_head(
        &self,
        h: &str,
    ) -> Result<(), String> {
        if !self.pins.contains(h) {
            return Err("archive generation rollback".into());
        }
        Ok(())
    }
    pub(in crate::update::build::release::ledger) fn require(
        &self,
        k: Stream,
        actual: u64,
    ) -> Result<(), String> {
        if actual < self.count(k) {
            return Err(format!("truncated archived {}", k.path()));
        }
        Ok(())
    }
    pub(in crate::update::build::release::ledger::watch) fn full(&self) -> bool {
        self.full
    }
    pub(in crate::update::build::release::ledger::watch) fn source_head(&self) -> Option<&str> {
        self.generations
            .last()
            .filter(|_| self.count(Stream::Source) > 0)
            .map(|g| g.heads[Stream::Source as usize].as_str())
    }
    pub(in crate::update::build::release::ledger::watch) fn check_tip(
        &self,
        k: Stream,
        chain: &Chain,
        file: &str,
    ) -> Result<(), String> {
        let n = self.count(k);
        if let Some(g) = self.generations.last()
            && n != 0
        {
            pin(
                &digest(&chain.entry(n)?.read(file).map_err(err)?),
                &g.heads[k as usize],
            )?;
        }
        Ok(())
    }
    pub(in crate::update::build::release::ledger) fn verify(
        &self,
        k: Stream,
        n: u64,
        dir: &Bundle,
        bytes: &[u8],
        key: &VerifyingKey,
    ) -> Result<(), String> {
        let (file, domain) = role(k).ok_or("invalid recorder stream")?;
        let cached = self.index[k as usize].get((n - 1) as usize);
        if self.full || cached.is_none() {
            let sig = signature::verify(dir, file, key, &[domain, bytes].concat())?;
            if cached.is_some_and(|hash| hash != &fingerprint(key, domain, bytes, &sig)) {
                return Err("signed prefix changed".into());
            }
            self.verified.set(self.verified.get() + 1);
        } else {
            let sig = read_file(&dir.0, file, 64, "invalid signature")
                .map_err(err)?
                .bytes;
            if sig.len() != 64 || cached != Some(&fingerprint(key, domain, bytes, &sig)) {
                return Err("signed prefix changed".into());
            }
            self.reused.set(self.reused.get() + 1);
        }
        Ok(())
    }
}
pub(super) fn issue(dir: &Bundle, key: &SigningKey, seal: &Seal) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(seal).map_err(err)?;
    let sig = sign(key, DOMAIN, &bytes)?;
    store(dir, "checkpoint.json", bytes.as_slice()).map_err(err)?;
    store(dir, "checkpoint.sig", sig.as_slice()).map_err(err)
}
