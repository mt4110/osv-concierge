//! Allowlist payloads. Source files, credentials, OSV data and Docker state stay out.
use flate2::{Compression, GzBuilder};
use std::io;
use tar::{Builder, Header};

pub(crate) fn pack(binary: &[u8], notices: &[u8]) -> io::Result<Vec<u8>> {
    let gzip = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    let mut tar = Builder::new(gzip);
    for (name, bytes, mode) in [
        ("osv-concierge", binary, 0o755),
        (
            "LICENSE",
            include_bytes!("../../../LICENSE").as_slice(),
            0o644,
        ),
        (
            "INSTALL.md",
            include_bytes!("../INSTALL.md").as_slice(),
            0o644,
        ),
        ("THIRD-PARTY-NOTICES.txt", notices, 0o644),
    ] {
        let mut header = Header::new_ustar();
        header.set_size(bytes.len() as u64);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        tar.append_data(&mut header, name, bytes)?;
    }
    tar.into_inner()?.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    #[test]
    fn stable_archive_contains_only_the_executable_and_docs() {
        let bytes = pack(b"cli", b"third-party").unwrap();
        assert_eq!(bytes, pack(b"cli", b"third-party").unwrap());
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes.as_slice()));
        let mut names = Vec::new();
        for e in archive.entries().unwrap() {
            let mut e = e.unwrap();
            let name = e.path().unwrap().to_str().unwrap().to_string();
            let mut data = Vec::new();
            e.read_to_end(&mut data).unwrap();
            assert!(e.header().entry_type().is_file());
            assert_eq!(e.header().mtime().unwrap(), 0);
            assert_eq!(
                e.header().mode().unwrap(),
                if name == "osv-concierge" {
                    0o755
                } else {
                    0o644
                }
            );
            match name.as_str() {
                "osv-concierge" => assert_eq!(data, b"cli"),
                "THIRD-PARTY-NOTICES.txt" => assert_eq!(data, b"third-party"),
                _ => assert!(!data.is_empty()),
            }
            names.push(name);
        }
        assert_eq!(
            names,
            [
                "osv-concierge",
                "LICENSE",
                "INSTALL.md",
                "THIRD-PARTY-NOTICES.txt"
            ]
        );
    }
}
