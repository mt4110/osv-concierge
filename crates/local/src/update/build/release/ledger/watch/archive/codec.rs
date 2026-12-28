//! Bounded gzip frames. Directory names and record numbers come from the signed
//! ranges, never from the compressed input. No links, paths or archive modes.
use super::*;
use crate::files::open_regular;
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Read, Write},
};

const DATA: &str = "history.gz";
pub(super) const MAGIC: &[u8; 8] = b"OCGEN001";
pub(super) fn file(dir: &Bundle) -> Result<File, String> {
    Ok(open_regular(&dir.0, DATA, MAX_RAW, "oversized generation")
        .map_err(err)?
        .0)
}
fn hash_read(input: &mut impl Read, h: &mut Sha256) -> io::Result<u64> {
    let mut buf = [0u8; 32768];
    let mut total = 0;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            return Ok(total);
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
}
fn file_digest(dir: &Bundle) -> Result<(u64, String), String> {
    let mut h = Sha256::new();
    let n = hash_read(&mut file(dir)?.take(MAX_RAW + 1), &mut h).map_err(err)?;
    Ok((n, concierge_core::digest::artifact_id(&h.finalize().into())))
}
pub(super) fn authenticate(dir: &Bundle, seal: &Seal) -> Result<(), String> {
    let (n, hash) = file_digest(dir)?;
    if n != seal.compressed_bytes {
        return Err("archive length mismatch".into());
    }
    pin(&hash, &seal.archive_sha256)
}
pub(super) fn limit(k: Stream, name: &str) -> Result<u64, String> {
    let ok = match k {
        Stream::Database => matches!(name, "release.json" | "release.sig" | "database.zip"),
        Stream::Receipts => matches!(name, "receipt.json" | "receipt.sig" | "notification.json"),
        Stream::Journal => {
            name == "segment.sig" || name.ends_with(".json") || name.ends_with(".lock")
        }
        Stream::Inbox => matches!(name, "entry.json" | "entry.sig" | "capture.json"),
        Stream::Source => matches!(name, "record.json" | "record.sig" | "capture.json"),
        Stream::Guards => matches!(name, "record.json" | "record.sig"),
    };
    if !ok
        || name.len() > 255
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err("unexpected archive member".into());
    }
    Ok(if name == "database.zip" {
        DATABASE_LIMIT
    } else {
        MAX_INPUT
    })
}
pub(super) fn meta(k: Stream) -> &'static str {
    match k {
        Stream::Database => "release.json",
        Stream::Receipts => "receipt.json",
        Stream::Journal => "segment.json",
        Stream::Inbox => "entry.json",
        Stream::Source | Stream::Guards => "record.json",
    }
}

struct BudgetedFile {
    file: BufWriter<File>,
    remaining: u64,
}
impl Write for BudgetedFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "archive staging budget exhausted",
            ));
        }
        let n = self.file.write(bytes)?;
        self.remaining -= n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
struct Writer {
    gz: GzEncoder<BudgetedFile>,
    total: u64,
    index: Vec<u8>,
}
impl Writer {
    fn put(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.total += bytes.len() as u64;
        if self.total > MAX_RAW {
            return Err("generation exceeds 4 GiB".into());
        }
        self.gz.write_all(bytes).map_err(err)
    }
    fn record(&mut self, k: Stream, dir: &Bundle, key: &VerifyingKey) -> Result<(), String> {
        let mut files = Vec::new();
        for entry in Dir::read_from(&dir.0).map_err(err)? {
            let entry = entry.map_err(err)?;
            let name = entry.file_name().to_str().map_err(err)?;
            if matches!(name, "." | "..") {
                continue;
            }
            limit(k, name)?;
            if files.len() >= 4096 {
                return Err("too many generation files".into());
            }
            files.push(name.to_owned());
        }
        files.sort();
        self.put(&(files.len() as u32).to_be_bytes())?;
        let mut body = None;
        let mut signature = None;
        for name in files {
            let data = read_file(&dir.0, &name, limit(k, &name)?, "oversized member")
                .map_err(err)?
                .bytes;
            self.put(&[name.len() as u8])?;
            self.put(name.as_bytes())?;
            self.put(&(data.len() as u64).to_be_bytes())?;
            self.put(&data)?;
            if name == meta(k) {
                body = Some(data)
            } else if name.ends_with(".sig") {
                signature = Some(data)
            }
        }
        if let Some((_, domain)) = catalog::role(k) {
            let bytes = body.ok_or("missing signed metadata")?;
            let sig = signature.ok_or("missing signature")?;
            let parsed = ed25519_dalek::Signature::from_slice(&sig).map_err(err)?;
            key.verify_strict(&[domain, &bytes].concat(), &parsed)
                .map_err(|_| "signature changed during seal")?;
            self.index
                .extend(catalog::fingerprint(key, domain, &bytes, &sig));
        }
        Ok(())
    }
}

pub(super) fn pack(
    dir: &Bundle,
    roots: &Roots,
    seal: &mut Seal,
    ctx: &Context,
    budget: u64,
) -> Result<(), String> {
    let f = File::from(
        fs::openat(
            &dir.0,
            DATA,
            fs::OFlags::CREATE | fs::OFlags::EXCL | fs::OFlags::WRONLY | fs::OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(err)?,
    );
    let mut writer = Writer {
        gz: GzEncoder::new(
            BudgetedFile {
                file: BufWriter::new(f),
                remaining: budget,
            },
            Compression::fast(),
        ),
        total: 0,
        index: vec![],
    };
    writer.put(MAGIC)?;
    for k in Stream::ALL {
        let i = k as usize;
        let Some(path) = &roots[i] else { continue };
        if k == Stream::Source {
            let (count, head) = delivery::frames(ctx, seal.from[i], |b| writer.put(b))?;
            if count != seal.through[i] || head != seal.heads[i] {
                return Err("collector changed during seal".into());
            }
            continue;
        }
        let chain = Chain::open(path)?;
        if chain.count != seal.through[i] {
            return Err("store changed during seal".into());
        }
        for n in seal.from[i] + 1..=seal.through[i] {
            writer.record(k, &chain.entry(n)?, &ctx.public)?;
        }
    }
    let mut file = writer.gz.finish().map_err(err)?;
    file.flush().map_err(err)?;
    file.file.get_ref().sync_all().map_err(err)?;
    seal.raw_bytes = writer.total;
    (seal.compressed_bytes, seal.archive_sha256) = file_digest(dir)?;
    seal.index_sha256 = digest(&writer.index);
    store(dir, "index.bin", writer.index.as_slice()).map_err(err)
}

pub(super) fn take<const N: usize>(r: &mut impl Read) -> Result<[u8; N], String> {
    let mut data = [0; N];
    r.read_exact(&mut data).map_err(err)?;
    Ok(data)
}
pub(super) fn unpack(
    dir: &Bundle,
    seal: &Seal,
    paths: &Roots,
    live: Option<&Context>,
) -> Result<(), String> {
    let create = live.is_none();
    let mut data = GzDecoder::new(BufReader::new(file(dir)?)).take(seal.raw_bytes + 1);
    if &take::<8>(&mut data)? != MAGIC {
        return Err("invalid generation".into());
    }
    for k in Stream::ALL {
        let i = k as usize;
        if seal.from[i] == seal.through[i] {
            continue;
        }
        if k == Stream::Source
            && let Some(ctx) = live
        {
            let mut buf = [0; 32768];
            let (count, head) = delivery::frames(ctx, seal.from[i], |bytes| {
                for chunk in bytes.chunks(buf.len()) {
                    data.read_exact(&mut buf[..chunk.len()]).map_err(err)?;
                    if &buf[..chunk.len()] != chunk {
                        return Err("collector archive mismatch".into());
                    }
                }
                Ok(())
            })?;
            if count != seal.through[i] || head != seal.heads[i] {
                return Err("collector changed during sealing".into());
            }
            continue;
        }
        let parent = paths[i].as_ref().ok_or("unexpected stream")?;
        for n in seal.from[i] + 1..=seal.through[i] {
            let dest = parent.join(format!("{n:012}"));
            let record = if create {
                output(&dest)?
            } else {
                Bundle::open(&dest).map_err(err)?
            };
            let count = u32::from_be_bytes(take(&mut data)?);
            if !(1..=4096).contains(&count) {
                return Err("invalid archive entry count".into());
            }
            for _ in 0..count {
                let len = take::<1>(&mut data)?[0];
                let mut name = vec![0; len as usize];
                data.read_exact(&mut name).map_err(err)?;
                let name = std::str::from_utf8(&name).map_err(err)?;
                let size = u64::from_be_bytes(take(&mut data)?);
                if size > limit(k, name)? || size >= data.limit() {
                    return Err("invalid archive member length".into());
                }
                let mut member = (&mut data).take(size);
                if create {
                    store(&record, name, &mut member).map_err(err)?;
                } else {
                    let mut h = Sha256::new();
                    hash_read(&mut member, &mut h).map_err(err)?;
                    let mut current = Sha256::new();
                    let mut f = open_regular(&record.0, name, size, "changed member")
                        .map_err(err)?
                        .0;
                    hash_read(&mut f, &mut current).map_err(err)?;
                    if current.finalize() != h.finalize() {
                        return Err("sealed content changed".into());
                    }
                }
                if member.limit() != 0 {
                    return Err("short archive member".into());
                }
            }
            if create {
                fs::fsync(&record.0).map_err(err)?;
            }
        }
    }
    if data.read(&mut [0]).map_err(err)? != 0
        || data.limit() != 1
        || data.into_inner().into_inner().read(&mut [0]).map_err(err)? != 0
    {
        return Err("wrong expanded size or trailing data".into());
    }
    Ok(())
}

#[test]
fn archive_members_stay_in_their_record() {
    for name in [
        "../entry.json",
        "secret/key.json",
        ".hidden.json",
        "signing.key",
        "dir\\child.lock",
        "/abs.json",
    ] {
        assert!(limit(Stream::Journal, name).is_err());
    }
    assert!(limit(Stream::Journal, "Cargo.lock").is_ok());
    assert!(limit(Stream::Source, "Cargo.lock").is_err());
    assert!(limit(Stream::Guards, "capture.json").is_err());
}
