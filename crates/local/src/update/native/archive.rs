//! Read flat OSV exports in memory. Nothing in the ZIP is extracted or executed.
use super::bundle::DATABASE_LIMIT;
use std::{
    collections::HashSet,
    io::{Cursor, Read},
};
use zip::{
    CompressionMethod, ZipReadOptions,
    read::{ArchiveOffset, Config},
    unstable::read::ZipIterable,
};

const RECORDS: usize = 500_000;
const RECORD: u64 = 8 * 1024 * 1024;
const TOTAL: u64 = 1024 * 1024 * 1024;
const INVALID: &str = "OSV DB の ZIP の構造、ファイル名、または CRC が不正です。";
const LIMIT: &str = "OSV DB の件数または展開サイズが上限を超えています。";

pub(super) fn visit(
    db: &[u8],
    mut record: impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    if db.len() as u64 > DATABASE_LIMIT {
        return Err(LIMIT.into());
    }
    // ZipIterable (pinned zip version) retains duplicate names and reads only
    // one entry's metadata at a time, including for ZIP64 npm exports.
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };
    let mut zip = ZipIterable::try_new(Cursor::new(db), config)
        .map_err(|_| INVALID)?
        .enforce_header_consistency(true);
    if zip.is_empty() {
        return Err(INVALID.into());
    }
    if zip.len() > RECORDS {
        return Err(LIMIT.into());
    }
    let mut ids = HashSet::<Box<str>>::new();
    let mut remaining = TOTAL;
    let mut bytes = Vec::new();
    let mut end = 0;
    let mut directory = None;
    let mut files = zip
        .files_with_cloned_reader(ZipReadOptions::new())
        .map_err(|_| INVALID)?;
    while let Some(entry) = files.next() {
        let mut file = entry.map_err(|_| INVALID)?;
        // OSV writes consecutive entries in directory order, with sizes in
        // the local headers. Reject overlaps, gaps and unlisted payloads.
        let boundary = *directory.get_or_insert(file.central_header_start());
        if file.header_start() != end
            || file.flags().is_using_data_descriptor()
            || !file.is_file()
            || file.encrypted()
            || !matches!(
                file.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
        {
            return Err(INVALID.into());
        }
        end = file
            .data_start()
            .and_then(|s| s.checked_add(file.compressed_size()))
            .filter(|n| *n <= boundary)
            .ok_or(INVALID)?;
        let size = file.size();
        if size > RECORD || size > remaining {
            return Err(LIMIT.into());
        }
        remaining -= size;
        bytes.clear();
        // Read one byte past the declared size to require EOF and CRC verification.
        file.by_ref()
            .take(size + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| INVALID)?;
        let id = std::str::from_utf8(file.name_raw())
            .ok()
            .and_then(|name| name.strip_suffix(".json"))
            .filter(|id| {
                (1..=128).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            })
            .ok_or(INVALID)?;
        if bytes.len() as u64 != size || size == 0 || !ids.insert(id.into()) {
            return Err(INVALID.into());
        }
        record(id, &bytes)?;
    }
    if Some(end) != directory {
        return Err(INVALID.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{ZipWriter, write::SimpleFileOptions};

    fn fixture(names: &[&str], method: CompressionMethod) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for name in names {
            zip.start_file(
                *name,
                SimpleFileOptions::default().compression_method(method),
            )
            .unwrap();
            zip.write_all(b"{}").unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn reads_every_record_and_propagates_callback_errors() {
        for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
            let db = fixture(&["GHSA-a.json", "RUSTSEC-1.json"], method);
            let mut ids = Vec::new();
            visit(&db, |id, data| {
                assert_eq!(data, b"{}");
                ids.push(id.to_owned());
                Ok(())
            })
            .unwrap();
            assert_eq!(ids, ["GHSA-a", "RUSTSEC-1"]);
            assert_eq!(
                visit(&db, |_, _| Err("invalid advisory".into())).unwrap_err(),
                "invalid advisory"
            );
        }
    }

    #[test]
    fn rejects_empty_truncated_duplicate_nested_and_corrupt_records() {
        let rejected = |db: &[u8]| assert!(visit(db, |_, _| Ok(())).is_err());
        for names in [
            &[][..],
            &["x/a.json"],
            &["../a.json"],
            &[".json"],
            &["x.txt"],
        ] {
            rejected(&fixture(names, CompressionMethod::Stored));
        }
        let db = fixture(&["a.json", "b.json"], CompressionMethod::Stored);
        rejected(&db[..db.len() - 1]);
        // A valid first entry cannot stand in for an unlisted second record.
        let mut hidden = db.clone();
        let footer = db.len() - 22;
        hidden[footer + 8..footer + 12].copy_from_slice(&[1, 0, 1, 0]);
        rejected(&hidden);
        let mut mismatch = db.clone();
        mismatch[30] = b'x'; // local header name differs from central directory
        rejected(&mismatch);
        let mut bad = db.clone();
        let pos = bad.windows(2).position(|s| s == b"{}").unwrap();
        bad[pos] ^= 1;
        rejected(&bad);
        let mut duplicate = db.clone();
        for (i, bytes) in db.windows(6).enumerate() {
            if bytes == b"b.json" {
                duplicate[i] = b'a';
            }
        }
        rejected(&duplicate);
    }

    #[test]
    fn oversized_record_is_rejected_before_the_callback() {
        let mut db = fixture(&["a.json"], CompressionMethod::Deflated);
        let central = db.windows(4).position(|s| s == b"PK\x01\x02").unwrap();
        for offset in [22, central + 24] {
            db[offset..offset + 4].copy_from_slice(&(RECORD as u32 + 1).to_le_bytes());
        }
        assert_eq!(visit(&db, |_, _| panic!("oversized")).unwrap_err(), LIMIT);
    }
}
