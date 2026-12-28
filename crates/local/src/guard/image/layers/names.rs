//! Accept bounded TAR name overrides without letting the TAR reader allocate
//! unbounded extension fields or interpret sparse files.
use super::{BAD, Result, UNSUPPORTED};
use std::io::Read;

#[derive(Default)]
pub(super) struct Names {
    path: Option<Vec<u8>>,
    link: Option<Vec<u8>>,
    pax: bool,
}

impl Names {
    pub fn extension(&mut self, entry: &mut tar::Entry<'_, impl Read>) -> Result<bool> {
        let kind = entry.header().entry_type();
        if kind.is_gnu_longname() || kind.is_gnu_longlink() {
            if entry.size() > 1025 {
                return Err(UNSUPPORTED);
            }
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw).map_err(|_| BAD)?;
            if raw.pop() != Some(0) {
                return Err(BAD);
            }
            let field = if kind.is_gnu_longname() {
                &mut self.path
            } else {
                &mut self.link
            };
            set(field, &raw)?;
        } else if kind.is_pax_local_extensions() {
            if entry.size() > 16 * 1024 || self.pax {
                return Err(UNSUPPORTED);
            }
            self.pax = true;
            for extension in entry.pax_extensions().map_err(|_| BAD)?.ok_or(BAD)? {
                let extension = extension.map_err(|_| BAD)?;
                match extension.key_bytes() {
                    b"path" => set(&mut self.path, extension.value_bytes())?,
                    b"linkpath" => set(&mut self.link, extension.value_bytes())?,
                    key if key == b"size" || key.starts_with(b"GNU.sparse") => {
                        return Err(UNSUPPORTED);
                    }
                    _ => (),
                }
            }
        } else if kind.is_pax_global_extensions() || kind.is_gnu_sparse() {
            return Err(UNSUPPORTED);
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    pub fn take(&mut self) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        self.pax = false;
        (self.path.take(), self.link.take())
    }

    pub fn pending(&self) -> bool {
        self.pax || self.path.is_some() || self.link.is_some()
    }
}

fn set(field: &mut Option<Vec<u8>>, bytes: &[u8]) -> Result<()> {
    if field.is_some() || bytes.is_empty() || bytes.len() > 1024 || bytes.contains(&0) {
        return Err(BAD);
    }
    *field = Some(bytes.to_vec());
    Ok(())
}
