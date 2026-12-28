use crate::json::emit;
use concierge_local::{Project, build_proof};
use std::path::Path;

pub fn build(
    dir: &str,
    image: &str,
    service: &str,
    out: &str,
    mut args: &[String],
) -> Result<u8, String> {
    let mut socket = "/var/run/docker.sock";
    if let [path, rest @ ..] = args
        && !path.starts_with("--")
    {
        socket = path;
        args = rest;
    }
    let (mut key, mut file, mut base, mut prefix) = (None, None, None, None);
    while let [flag, value, rest @ ..] = args {
        if value.is_empty() || value.starts_with("--") {
            return Err("missing build option value".into());
        }
        let slot = match flag.as_str() {
            "--sign-key" => &mut key,
            "--dockerfile" => &mut file,
            "--base" => &mut base,
            "--context-prefix" => &mut prefix,
            _ => return Err("unknown build option".into()),
        };
        if slot.replace(value.as_str()).is_some() {
            return Err("duplicate build option".into());
        }
        args = rest;
    }
    if !args.is_empty() {
        return Err("incomplete build arguments".into());
    }
    let project = match (file, base, prefix) {
        (None, None, None) => None,
        (Some(file), Some(base), prefix) => Some(Project {
            file: Path::new(file),
            base,
            prefix: prefix.unwrap_or(""),
        }),
        _ => return Err("project requires --dockerfile FILE and --base LOCAL_IMAGE_ID".into()),
    };
    emit(&build_proof(
        dir.as_ref(),
        image,
        service,
        out.as_ref(),
        socket,
        key.map(Path::new),
        project,
    )?)?;
    Ok(0)
}
