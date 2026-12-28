//! Restricted, reviewed Dockerfiles. Every external FROM is supplied as the same
//! explicit local OCI layout. No registry resolver, remote ADD or remote frontend.
use super::{Bundle, LocalRunner, MAX_ARCHIVE, oci, verify};
use crate::{
    files::read_file,
    update::{
        bundle::{Snapshot, append, archive},
        runner::Docker,
    },
};
use concierge_core::{digest::digest, update::proof::Recipe};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Seek},
    path::Path,
};

pub struct Project<'a> {
    pub file: &'a Path,
    pub base: &'a str,
    pub prefix: &'a str,
}

pub(super) struct Builder {
    pub recipe: Recipe,
    pub bytes: Vec<u8>,
    temp: tempfile::TempDir,
    context: String,
}

fn from(bytes: &[u8]) -> Result<String, String> {
    let source = std::str::from_utf8(bytes).map_err(|_| "Dockerfile must be UTF-8")?;
    let mut base = None;
    let mut stages = BTreeSet::new();
    for line in source.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.starts_with('#') {
            if line.contains('=') {
                return Err("Dockerfile parser directives disabled".into());
            }
            continue;
        }
        if line.ends_with('\\') || line.contains("<<") || line.contains('\0') {
            return Err("unsupported Dockerfile continuation or heredoc".into());
        }
        let mut fields = line.split_ascii_whitespace();
        let op = fields
            .next()
            .ok_or("empty instruction")?
            .to_ascii_uppercase();
        let tokens = fields.collect::<Vec<_>>();
        match op.as_str() {
            "FROM" => {
                let (image, alias) = match tokens.as_slice() {
                    [image] => (*image, None),
                    [image, keyword, name] if keyword.eq_ignore_ascii_case("as") => {
                        (*image, Some(*name))
                    }
                    _ => return Err("expected literal Dockerfile FROM".into()),
                };
                if !stages.contains(image) {
                    if image == "scratch"
                        || image.starts_with(['-', '.', ':', '/'])
                        || image.ends_with([':', '/'])
                        || image.contains("//")
                        || !image.bytes().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || b"/._-:".contains(&c)
                        })
                        || base.is_some_and(|s| s != image)
                    {
                        return Err("expected a single literal local base".into());
                    }
                    base = Some(image);
                }
                if let Some(name) = alias
                    && (Some(name) == base
                        || !name.starts_with(|c: char| c.is_ascii_lowercase())
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                        || !stages.insert(name))
                {
                    return Err("invalid Dockerfile stage".into());
                }
            }
            "COPY" => {
                for flag in tokens.iter().take_while(|s| s.starts_with("--")) {
                    if flag.starts_with("--chown=") || flag.starts_with("--chmod=") {
                        continue;
                    }
                    if !flag
                        .strip_prefix("--from=")
                        .is_some_and(|v| stages.contains(v))
                    {
                        return Err("COPY requires a local source or an earlier named stage".into());
                    }
                }
            }
            "RUN" if !tokens.first().is_some_and(|s| s.starts_with("--")) => {}
            "WORKDIR" | "ENV" | "ARG" | "USER" | "CMD" | "ENTRYPOINT" | "LABEL" | "EXPOSE"
            | "HEALTHCHECK" | "SHELL" | "STOPSIGNAL" => {}
            _ => return Err("unsupported or network-capable Dockerfile instruction".into()),
        }
    }
    base.map(str::to_owned).ok_or_else(|| "missing FROM".into())
}

fn prefix_ok(s: &str) -> bool {
    s.is_empty()
        || (s.len() <= 256
            && super::layer::safe(s)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-._".contains(&b))
            && !s.starts_with("vendor/")
            && s != "Dockerfile")
}

pub(super) fn check(recipe: &Recipe, bytes: &[u8]) -> Result<(), String> {
    if digest(bytes) != recipe.dockerfile_sha256
        || !prefix_ok(&recipe.context_prefix)
        || from(bytes)? != recipe.from
    {
        return Err("Dockerfile does not match proof".into());
    }
    Ok(())
}

impl Builder {
    pub fn new(project: &Project<'_>, socket: &str) -> Result<Self, String> {
        if !prefix_ok(project.prefix) {
            return Err("invalid Dockerfile context prefix".into());
        }
        let parent = project
            .file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = Bundle::open(parent).map_err(|_| "cannot open Dockerfile directory")?;
        let name = project
            .file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid Dockerfile name")?;
        let bytes = read_file(&dir.0, name, 128 * 1024, "Dockerfile exceeds 128 KiB")
            .map_err(|_| "invalid Dockerfile file")?
            .bytes;
        let mut recipe = Recipe {
            base_diff_ids: Vec::new(),
            dockerfile_sha256: digest(&bytes),
            from: from(&bytes)?,
            base_image: project.base.into(),
            context_prefix: project.prefix.into(),
        };
        let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let saved = Docker::new(project.base, socket)?.save()?;
        let base = oci::Base::project(saved, project.base)?;
        recipe.base_diff_ids = base.diff_ids();
        let layout = base
            .layout(&temp.path().join("base"))
            .map_err(|e| e.to_string())?;
        let context = format!("{}={layout}", recipe.from);
        Ok(Self {
            recipe,
            bytes,
            temp,
            context,
        })
    }

    fn context(&self, source: &Snapshot, lock: &[u8]) -> std::io::Result<File> {
        archive(|tar| {
            append(tar, Path::new("Dockerfile"), &self.bytes, 0o644)?;
            for (name, input) in &source.0 {
                let path = if name.starts_with("vendor/npm") {
                    name.clone()
                } else {
                    Path::new(&self.recipe.context_prefix).join(name)
                };
                if path == Path::new("Dockerfile")
                    || path == Path::new(".dockerignore")
                    || path == Path::new("Dockerfile.dockerignore")
                {
                    return Err(std::io::Error::other(
                        "keep Dockerfile and ignore files outside the curated source",
                    ));
                }
                let bytes = if name == Path::new("package-lock.json") {
                    lock
                } else {
                    &input.bytes
                };
                append(tar, &path, bytes, input.mode)?;
            }
            Ok(())
        })
    }

    pub fn build(
        &self,
        runner: &LocalRunner<'_>,
        lock: &[u8],
        input: &str,
        name: &str,
    ) -> Result<oci::Built, String> {
        let context = self
            .context(runner.snapshot, lock)
            .map_err(|e| e.to_string())?;
        let mut file =
            runner
                .docker
                .buildx(context, &self.context, input, &self.temp.path().join(name))?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_ARCHIVE + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 > MAX_ARCHIVE {
            return Err("oversized OCI build".into());
        }
        file.rewind().map_err(|e| e.to_string())?;
        verify::built(file, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_stages_only() {
        assert_eq!(
            from(b"FROM node:22 AS deps\nFROM node:22\nCOPY --from=deps /app /app").unwrap(),
            "node:22"
        );
        for extra in [
            "FROM other",
            "FROM $IMG",
            "COPY --from=other / /",
            "RUN --network=host true",
            "RUN --mount=from=x x",
            "ADD https://example.invalid/a .",
            "ONBUILD RUN foo",
            "# syntax=external",
            "RUN x \\",
            "VOLUME /app",
        ] {
            assert!(
                from(format!("FROM node:22\n{extra}").as_bytes()).is_err(),
                "{extra}"
            )
        }
        for path in ["../a", "/tmp", "a//b", "./a", "vendor/npm"] {
            assert!(!prefix_ok(path))
        }
    }
}
