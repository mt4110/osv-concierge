//! Bounded CLI input and the two established JSON encodings.
use concierge_core::MAX_INPUT;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::{Read, Write},
};

pub(super) fn read(path: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let reader: Box<dyn Read> = if path == "-" {
        Box::new(std::io::stdin().lock())
    } else {
        Box::new(File::open(path).map_err(|e| e.to_string())?)
    };
    reader
        .take(MAX_INPUT + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_INPUT {
        return Err("input exceeds 16 MiB".into());
    }
    Ok(buf)
}

pub(super) fn load<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    serde_json::from_slice(&read(path)?)
        .map_err(|e| format!("invalid JSON or schema at {}:{}", e.line(), e.column()))
}

pub(super) fn emit(value: &impl Serialize) -> Result<(), String> {
    let output = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    writeln!(std::io::stdout().lock(), "{output}").map_err(|e| e.to_string())
}

#[cfg(unix)]
pub(super) fn write_case(
    case: &concierge_core::replay::Case,
    mut output: impl Write,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(case).map_err(|_| "cannot serialize replay case")?;
    if bytes.len() as u64 >= MAX_INPUT {
        return Err("replay case: output exceeds 16 MiB".into());
    }
    output
        .write_all(&bytes)
        .and_then(|()| output.write_all(b"\n"))
        .and_then(|()| output.flush())
        .map_err(|e| format!("cannot write replay case: {e}"))
}
