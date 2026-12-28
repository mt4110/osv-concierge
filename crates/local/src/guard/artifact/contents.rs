//! Walk one bounded release artifact. Containers are enumerated in Rust;
//! the scanner receives only individually admitted leaf bytes with numeric names.
use super::{Issue, Result};
use concierge_core::{
    digest::artifact_id,
    guard::{
        artifact::{ArtifactFile, Evidence, State},
        paths,
    },
};
use flate2::read::MultiGzDecoder;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub(super) const MAX_FILE: u64 = 16 * 1024 * 1024;
pub(super) const MAX_ARTIFACT: u64 = 64 * 1024 * 1024;
const MAX_MEMBERS: usize = 256;
const MAX_DEPTH: usize = 3;
const LIMIT: &str = "artifact_scan_limits";
const CONTAINER: &str = "artifact_container_unverified";
const ENCRYPTED: &str = "artifact_encrypted";
const PRIVATE: &str = "artifact_private_input";
const UNSUPPORTED: &str = "artifact_format_unsupported";

pub(super) struct Contents<'a> {
    raw: &'a Path,
    subjects: &'a Path,
    remaining: u64,
    pub files: Vec<Evidence>,
    pub scheduled: Vec<(usize, PathBuf)>,
}

#[derive(Clone, Copy)]
enum Kind {
    Zip,
    Tar,
    TarGz,
    Text,
    Executable,
    Opaque,
}

impl<'a> Contents<'a> {
    pub fn new(raw: &'a Path, subjects: &'a Path) -> Self {
        Self {
            raw,
            subjects,
            remaining: MAX_ARTIFACT,
            files: Vec::new(),
            scheduled: Vec::new(),
        }
    }

    fn slot(&mut self, parent: Option<usize>, size: Option<u64>) -> usize {
        let number = self.files.len() + 1;
        self.files.push(Evidence {
            file: ArtifactFile {
                number,
                parent,
                sha256: None,
                bytes: size,
                matches: Vec::new(),
            },
            state: State::Scanned,
        });
        number
    }

    pub fn top(&mut self, source: &Path, name: &[u8], sha: String) -> Result<()> {
        let id = self.slot(None, Some(source.metadata().map_err(|_| bad_io())?.len()));
        self.files[id - 1].file.sha256 = Some(sha);
        self.visit(id, source, name, 0)?;
        if self.scheduled.is_empty() && matches!(self.files[0].state, State::Scanned) {
            self.gap(id, "artifact_scan_skipped");
        }
        Ok(())
    }

    fn gap(&mut self, id: usize, reason: &'static str) {
        self.files[id - 1].state = State::Incomplete(reason);
    }

    fn visit(&mut self, id: usize, path: &Path, name: &[u8], depth: usize) -> Result<()> {
        let mut file = File::open(path).map_err(|_| bad_io())?;
        let mut marker = [0u8; 512];
        let size = self.files[id - 1]
            .file
            .bytes
            .expect("staged file has length");
        let n = size.min(marker.len() as u64) as usize;
        file.read_exact(&mut marker[..n]).map_err(|_| bad_io())?;
        let kind = format(name, &marker[..n]);
        file.rewind().map_err(|_| bad_io())?;
        match kind {
            Kind::Zip | Kind::Tar | Kind::TarGz if depth >= MAX_DEPTH => self.gap(id, LIMIT),
            Kind::Zip => self.zip(id, file, depth)?,
            Kind::Tar => self.tar(id, file, depth)?,
            Kind::TarGz => {
                let cap = self.remaining;
                let (tar, actual, _) =
                    self.copy(MultiGzDecoder::new(file), &format!("unpacked-{id}"), cap)?;
                if let Some(tar) = tar {
                    self.remaining -= actual;
                    self.tar(id, File::open(tar).map_err(|_| bad_io())?, depth)?;
                } else {
                    self.remaining = self.remaining.saturating_sub(actual);
                    self.gap(id, if actual > cap { LIMIT } else { CONTAINER });
                }
            }
            Kind::Opaque => self.gap(id, UNSUPPORTED),
            Kind::Text | Kind::Executable if size == 0 => self.gap(id, "artifact_scan_skipped"),
            Kind::Text | Kind::Executable if size > MAX_FILE => self.gap(id, LIMIT),
            Kind::Text if !is_text(&mut file)? => self.gap(id, UNSUPPORTED),
            Kind::Text | Kind::Executable => {
                let name = format!("{id}");
                let (staged, len, sha) = copy_to(file, self.subjects.join(name), size)?;
                if let Some(staged) =
                    staged.filter(|_| len == size && Some(sha) == self.files[id - 1].file.sha256)
                {
                    self.scheduled.push((id, staged));
                } else {
                    return Err(bad_io());
                }
            }
        }
        Ok(())
    }

    fn zip(&mut self, container: usize, file: File, depth: usize) -> Result<()> {
        let headers = file.try_clone().map_err(|_| bad_io())?;
        let Ok(mut zip) = zip::ZipArchive::new(file) else {
            self.gap(container, CONTAINER);
            return Ok(());
        };
        if zip.offset() != 0 {
            self.gap(container, CONTAINER);
            return Ok(());
        }
        let mut unique = BTreeSet::new();
        for i in 0..zip.len() {
            if i >= MAX_MEMBERS || self.files.len() >= MAX_MEMBERS {
                self.gap(container, LIMIT);
                break;
            }
            let Some(entry) = zip.by_index_data(i).ok() else {
                self.gap(container, CONTAINER);
                continue;
            };
            let name = entry.name_raw().to_vec();
            let Some((local, locally_encrypted)) = zip_name(&headers, entry.header_start()) else {
                self.gap(container, CONTAINER);
                continue;
            };
            if local != name {
                if paths::private(&local) || paths::private(&name) {
                    let id = self.slot(Some(container), None);
                    self.files[id - 1].state = State::Blocked(PRIVATE);
                } else {
                    self.gap(container, CONTAINER);
                }
                continue;
            }
            if !unique.insert(member_key(&name).to_vec()) {
                self.gap(container, CONTAINER);
                continue;
            }
            let (size, encrypted, is_dir, is_link) = (
                entry.size(),
                entry.encrypted() || locally_encrypted,
                entry.is_dir(),
                entry.is_symlink(),
            );
            if is_dir && encrypted {
                self.gap(container, ENCRYPTED);
            }
            let Some(id) = self.member(container, &name, size, is_dir) else {
                continue;
            };
            if encrypted {
                self.gap(id, ENCRYPTED);
            } else if is_link {
                self.gap(id, UNSUPPORTED);
            } else if !self.within_budget(id, size) {
                continue;
            } else if let Ok(entry) = zip.by_index(i) {
                self.child(id, &name, entry, size, depth)?;
            } else {
                self.gap(id, CONTAINER);
            }
        }
        Ok(())
    }

    fn tar(&mut self, container: usize, file: File, depth: usize) -> Result<()> {
        let archive_bytes = file.metadata().map_err(|_| bad_io())?.len();
        let mut archive = tar::Archive::new(file);
        let mut unique = BTreeSet::new();
        let Ok(entries) = archive.entries_with_seek() else {
            self.gap(container, CONTAINER);
            return Ok(());
        };
        let mut end = 0;
        for (i, entry) in entries.raw(true).enumerate() {
            if i >= MAX_MEMBERS || self.files.len() >= MAX_MEMBERS {
                self.gap(container, LIMIT);
                return Ok(());
            }
            let Ok(entry) = entry else {
                self.gap(container, CONTAINER);
                return Ok(());
            };
            let name = entry.path_bytes().into_owned();
            let size = entry.size();
            let kind = entry.header().entry_type();
            let Some(next) = size
                .checked_add(511)
                .and_then(|size| entry.raw_file_position().checked_add(size & !511))
            else {
                self.gap(container, CONTAINER);
                return Ok(());
            };
            if next > archive_bytes {
                self.gap(container, CONTAINER);
                return Ok(());
            }
            end = next;
            if !unique.insert(member_key(&name).to_vec()) {
                self.gap(container, CONTAINER);
                continue;
            }
            if kind.is_gnu_longname()
                || kind.is_gnu_longlink()
                || kind.is_pax_global_extensions()
                || kind.is_pax_local_extensions()
            {
                // The next header's pathname or size can be overridden.
                self.gap(container, CONTAINER);
                return Ok(());
            }
            let Some(id) = self.member(container, &name, size, kind.is_dir()) else {
                continue;
            };
            if !kind.is_file() {
                self.gap(id, UNSUPPORTED);
            } else if self.within_budget(id, size) {
                self.child(id, &name, entry, size, depth)?;
            }
        }
        let mut source = archive.into_inner();
        source
            .seek(io::SeekFrom::Start(end))
            .map_err(|_| bad_io())?;
        let mut tail = [0u8; 8192];
        if archive_bytes - end < 1024 || !(archive_bytes - end).is_multiple_of(512) {
            self.gap(container, CONTAINER);
            return Ok(());
        }
        loop {
            let n = source.read(&mut tail).map_err(|_| bad_io())?;
            if n == 0 {
                break;
            }
            if tail[..n].iter().any(|b| *b != 0) {
                self.gap(container, CONTAINER);
                break;
            }
        }
        Ok(())
    }

    fn member(&mut self, parent: usize, name: &[u8], size: u64, directory: bool) -> Option<usize> {
        let name = name.strip_prefix(b"./").unwrap_or(name);
        // A directory must not silently account for uninspected file bytes.
        if directory && size != 0 {
            self.gap(parent, CONTAINER);
        }
        if directory && matches!(name, b"." | b"") {
            return None;
        }
        let name = if directory {
            name.strip_suffix(b"/").unwrap_or(name)
        } else {
            name
        };
        let valid = !name.contains(&0)
            && !name.contains(&b'\\')
            && name.len() <= 1024
            && name
                .split(|b| *b == b'/')
                .all(|part| !matches!(part, b"" | b"." | b".."));
        if !valid || paths::private(name) {
            let id = self.slot(Some(parent), Some(size));
            self.files[id - 1].state = State::Blocked(if valid {
                PRIVATE
            } else {
                "artifact_member_path_invalid"
            });
            return None;
        }
        (!directory).then(|| self.slot(Some(parent), Some(size)))
    }

    fn within_budget(&mut self, id: usize, size: u64) -> bool {
        if size > self.remaining || size > MAX_FILE {
            self.gap(id, LIMIT);
            false
        } else {
            true
        }
    }

    fn child(
        &mut self,
        id: usize,
        name: &[u8],
        source: impl Read,
        size: u64,
        depth: usize,
    ) -> Result<()> {
        self.remaining -= size;
        let (path, len, sha) = self.copy(source, &format!("member-{id}"), size)?;
        if let Some(path) = path.filter(|_| len == size) {
            self.files[id - 1].file.sha256 = Some(sha);
            self.visit(id, &path, name, depth + 1)?;
        } else {
            self.gap(id, CONTAINER);
        }
        Ok(())
    }

    fn copy(
        &self,
        source: impl Read,
        name: &str,
        max: u64,
    ) -> Result<(Option<PathBuf>, u64, String)> {
        copy_to(source, self.raw.join(name), max)
    }
}

fn copy_to(
    mut source: impl Read,
    path: PathBuf,
    max: u64,
) -> Result<(Option<PathBuf>, u64, String)> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&path)
        .map_err(|_| bad_io())?;
    let mut hash = Sha256::new();
    let mut read = 0;
    let mut buf = zeroize::Zeroizing::new([0u8; 16 * 1024]);
    loop {
        let bound = buf.len().min((max - read + 1) as usize);
        let Ok(n) = source.read(&mut buf[..bound]) else {
            return Ok((None, read, String::new()));
        };
        if n == 0 {
            break;
        }
        read += n as u64;
        if read > max {
            return Ok((None, read, String::new()));
        }
        output.write_all(&buf[..n]).map_err(|_| bad_io())?;
        hash.update(&buf[..n]);
    }
    Ok((Some(path), read, artifact_id(&hash.finalize().into())))
}

fn bad_io() -> Issue {
    Issue::Error("artifact_input_invalid")
}

fn member_key(name: &[u8]) -> &[u8] {
    let name = name.strip_prefix(b"./").unwrap_or(name);
    name.strip_suffix(b"/").unwrap_or(name)
}

fn zip_name(file: &File, offset: u64) -> Option<(Vec<u8>, bool)> {
    let mut header = [0; 30];
    file.read_exact_at(&mut header, offset).ok()?;
    if !header.starts_with(b"PK\x03\x04") {
        return None;
    }
    let len = u16::from_le_bytes([header[26], header[27]]) as usize;
    if !(1..=1024).contains(&len) {
        return None;
    }
    let mut name = vec![0; len];
    file.read_exact_at(&mut name, offset.checked_add(30)?)
        .ok()?;
    Some((name, header[6] & 1 != 0))
}

fn is_text(file: &mut File) -> Result<bool> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| bad_io())?;
    file.rewind().map_err(|_| bad_io())?;
    Ok(
        bytes.len() as u64 <= MAX_FILE
            && !bytes.contains(&0)
            && std::str::from_utf8(&bytes).is_ok(),
    )
}

fn format(name: &[u8], prefix: &[u8]) -> Kind {
    let name = name.to_ascii_lowercase();
    if prefix.starts_with(b"PK\x03\x04")
        || prefix.starts_with(b"PK\x05\x06")
        || name.ends_with(b".zip")
    {
        Kind::Zip
    } else if prefix.starts_with(&[0x1f, 0x8b])
        || name.ends_with(b".tar.gz")
        || name.ends_with(b".tgz")
    {
        Kind::TarGz
    } else if prefix.get(257..262) == Some(b"ustar") || name.ends_with(b".tar") {
        Kind::Tar
    } else if [
        b".7z".as_slice(),
        b".rar",
        b".dmg",
        b".pkg",
        b".pdf",
        b".msi",
        b".xz",
        b".zst",
        b".bz2",
        b".jar",
        b".docx",
        b".deb",
        b".rpm",
        b".iso",
        b".doc",
        b".xls",
        b".bin",
    ]
    .iter()
    .any(|ext| name.ends_with(ext))
        || prefix.starts_with(b"%PDF")
        || prefix.starts_with(b"-----BEGIN PGP MESSAGE-----")
    {
        Kind::Opaque
    } else if [
        b"\x7fELF".as_slice(),
        b"MZ",
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
    ]
    .iter()
    .any(|magic| prefix.starts_with(magic))
    {
        Kind::Executable
    } else if !prefix.contains(&0) {
        Kind::Text
    } else {
        Kind::Opaque
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_payload_cannot_hide_behind_a_clean_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("subject.tar");
        let mut tar = tar::Builder::new(File::create(&path).unwrap());
        for (name, kind) in [
            ("empty/", tar::EntryType::Directory),
            ("file.txt", tar::EntryType::Regular),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(1);
            tar.append_data(&mut header, name, &b"x"[..]).unwrap();
        }
        tar.finish().unwrap();
        let mut c = Contents::new(dir.path(), dir.path());
        c.top(&path, b"subject.tar", String::new()).unwrap();
        assert_eq!(c.scheduled.len(), 1);
        assert!(matches!(c.files[0].state, State::Incomplete(CONTAINER)));
    }
}
