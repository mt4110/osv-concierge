//! Sequential, bounded reads of archived payloads. Numbered directories
//! continue to own the append position and original signature metadata.
use super::*;
use flate2::bufread::GzDecoder;
use std::io::{self, BufReader, Read, Take};

struct Frames {
    bytes: Take<GzDecoder<BufReader<File>>>,
    number: u64,
    files: u32,
    end: u64,
}
impl Frames {
    fn open(dir: &Bundle, seal: &Seal, kind: Stream) -> Result<Self, String> {
        let mut bytes = GzDecoder::new(BufReader::new(codec::file(dir)?)).take(seal.raw_bytes + 1);
        if &codec::take::<8>(&mut bytes)? != codec::MAGIC {
            return Err("invalid archived payload frames".into());
        }
        let index = kind as usize;
        for other in Stream::ALL.into_iter().take(index) {
            let i = other as usize;
            for _ in seal.from[i]..seal.through[i] {
                let files = file_count(&mut bytes)?;
                for _ in 0..files {
                    let (_, size) = header(&mut bytes, other)?;
                    skip(&mut bytes, size)?;
                }
            }
        }
        Ok(Self {
            bytes,
            number: seal.from[index],
            files: 0,
            end: seal.through[index],
        })
    }
    fn member(&mut self, kind: Stream, n: u64, member: &str) -> Result<Vec<u8>, String> {
        if n < self.number || n > self.end {
            return Err("archived payload requested out of order".into());
        }
        loop {
            if self.files == 0 {
                if self.number >= n {
                    return Err(format!("missing archived payload {n}/{member}"));
                }
                self.number += 1;
                self.files = file_count(&mut self.bytes)?;
            }
            let (name, size) = header(&mut self.bytes, kind)?;
            self.files -= 1;
            if self.number == n && name == member {
                let mut data = Vec::new();
                let read = (&mut self.bytes)
                    .take(size)
                    .read_to_end(&mut data)
                    .map_err(err)?;
                if read as u64 != size {
                    return Err("short archived payload".into());
                }
                return Ok(data);
            }
            skip(&mut self.bytes, size)?;
        }
    }
}
fn file_count(r: &mut impl Read) -> Result<u32, String> {
    let files = u32::from_be_bytes(codec::take(r)?);
    if !(1..=4096).contains(&files) {
        return Err("invalid archived record member count".into());
    }
    Ok(files)
}
fn header(r: &mut impl Read, k: Stream) -> Result<(String, u64), String> {
    let len = codec::take::<1>(r)?[0];
    let mut name = vec![0; usize::from(len)];
    r.read_exact(&mut name).map_err(err)?;
    let name = String::from_utf8(name).map_err(err)?;
    let size = u64::from_be_bytes(codec::take(r)?);
    if size > codec::limit(k, &name)? {
        return Err("archived member too large".into());
    }
    Ok((name, size))
}
fn skip(r: &mut impl Read, size: u64) -> Result<(), String> {
    if io::copy(&mut r.take(size), &mut io::sink()).map_err(err)? != size {
        return Err("short archived member".into());
    }
    Ok(())
}

/// Callers verify the returned bytes against the original DB publisher,
/// journal or intake signature. A remaining original must match as well.
pub(in crate::update::build::release::ledger) struct Payloads<'a> {
    catalog: Option<&'a Catalog>,
    kind: Stream,
    frames: Option<Frames>,
}
impl<'a> Payloads<'a> {
    pub(in crate::update::build::release::ledger) fn new(
        catalog: Option<&'a Catalog>,
        kind: Stream,
    ) -> Self {
        Self {
            catalog,
            kind,
            frames: None,
        }
    }
    pub(in crate::update::build::release::ledger) fn read(
        &mut self,
        dir: &Bundle,
        n: u64,
        name: &str,
    ) -> Result<Vec<u8>, String> {
        let hot = || {
            let limit = if self.kind == Stream::Database {
                DATABASE_LIMIT
            } else {
                MAX_INPUT
            };
            read_file(&dir.0, name, limit, "invalid live payload").map(|f| f.bytes)
        };
        let i = self.kind as usize;
        let Some(c) = self
            .catalog
            .filter(|c| c.retirement.as_ref().is_some_and(|r| n <= r.through[i]))
        else {
            return hot().map_err(err);
        };
        if self.frames.as_ref().is_none_or(|f| n > f.end) {
            let seal = c
                .generations
                .iter()
                .find(|s| s.from[i] < n && n <= s.through[i])
                .ok_or("retired payload has no generation")?;
            let base = Bundle::open(c.base.as_ref().ok_or("missing live archive directory")?)
                .map_err(err)?;
            let generation =
                Bundle(open_dir(&base.0, &format!("{:012}", seal.generation)).map_err(err)?);
            self.frames = Some(Frames::open(&generation, seal, self.kind)?);
        }
        let data = self
            .frames
            .as_mut()
            .ok_or("missing payload cursor")?
            .member(self.kind, n, name)?;
        match hot() {
            Ok(live) if live != data => Err("live payload differs from signed archive".into()),
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(err(e)),
            _ => Ok(data),
        }
    }
}
