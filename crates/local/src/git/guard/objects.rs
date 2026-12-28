//! Use one cat-file process for the whole capture. The info request keeps
//! oversized objects out of the contents stream, even in packed repositories.
use super::{MAX_INPUT, OTHER_BLOBS, Result, TOTAL_BLOBS, manifest::Object};
use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{ChildStdin, ChildStdout},
};

const INVALID: &str = "git_invalid_object";

pub(super) struct Objects {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    locks: u64,
    other: u64,
}

impl Objects {
    pub(super) fn new(input: ChildStdin, output: BufReader<ChildStdout>) -> Self {
        Self {
            input,
            output,
            locks: TOTAL_BLOBS,
            other: OTHER_BLOBS,
        }
    }

    pub(super) fn read(
        &mut self,
        object: Option<Object<'_>>,
        lock: bool,
        error: &mut Option<&'static str>,
    ) -> Result<Option<Vec<u8>>> {
        let Some(Object::Blob(oid)) = object else {
            return Ok(None);
        };
        let Some(size) = self.request("info", oid)? else {
            *error = Some("git_missing_blob");
            return Ok(None);
        };
        let remaining = if lock {
            &mut self.locks
        } else {
            &mut self.other
        };
        if size > MAX_INPUT.min(*remaining) {
            return Ok(None);
        }
        *remaining -= size;
        if self.request("contents", oid)? != Some(size) {
            return Err(INVALID);
        }
        let mut bytes = vec![0; size as usize];
        self.output.read_exact(&mut bytes).map_err(|_| INVALID)?;
        let mut separator = [0u8];
        self.output
            .read_exact(&mut separator)
            .map_err(|_| INVALID)?;
        if separator[0] != b'\n' {
            return Err(INVALID);
        }
        if is_lfs(&bytes) {
            return Ok(None);
        }
        Ok(Some(bytes))
    }

    fn request(&mut self, verb: &str, oid: &str) -> Result<Option<u64>> {
        writeln!(self.input, "{verb} {oid}").map_err(|_| INVALID)?;
        let mut line = String::new();
        (&mut self.output)
            .take(128)
            .read_line(&mut line)
            .map_err(|_| INVALID)?;
        let detail = line
            .strip_suffix('\n')
            .and_then(|s| s.strip_prefix(oid))
            .ok_or(INVALID)?;
        if detail == " missing" {
            return Ok(None);
        }
        let size = detail.strip_prefix(" blob ").ok_or(INVALID)?;
        size.parse().map(Some).map_err(|_| INVALID)
    }
}

fn is_lfs(bytes: &[u8]) -> bool {
    let value = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    value.starts_with(b"version https://git-lfs.github.com/spec/v1")
        || value.starts_with(b"version https://hawser.github.com/spec/v1")
}
