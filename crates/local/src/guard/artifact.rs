//! Local release-artifact gate. Never execute, move, delete, or upload a subject.
mod bundle;
mod contents;
mod scanner;

use super::{Issue, snapshot::Frozen, trust};
pub use bundle::approve;
use concierge_core::{
    digest::valid_digest,
    guard::artifact::{self, ArtifactFile, Definitions, Evidence, Report, State},
};
use std::{os::unix::ffi::OsStrExt, path::Path};

type Result<T> = std::result::Result<T, Issue>;

pub fn inspect(source: &Path, expected: Option<&str>, approved: Option<(&Path, &str)>) -> Report {
    match run(source, expected, approved) {
        Ok(report) => report,
        Err(issue) => {
            let error = state(issue);
            artifact::assess(
                [0; 32],
                None,
                error,
                None,
                State::Missing("artifact_scan_skipped"),
                vec![Evidence {
                    file: empty_file(),
                    state: error,
                }],
            )
        }
    }
}

fn run(source: &Path, expected: Option<&str>, approved: Option<(&Path, &str)>) -> Result<Report> {
    let root = std::path::absolute(source).map_err(|_| Issue::Error("artifact_input_invalid"))?;
    let raw = trust::temp(&root)?;
    let frozen = Frozen::artifact(source, raw.path().join("artifact"), contents::MAX_ARTIFACT)?;
    let digest = frozen.digest();
    let origin = match expected {
        Some(pin) if valid_digest(pin) && pin == digest => State::Scanned,
        Some(_) => {
            return Ok(artifact::assess(
                frozen.sha,
                Some(digest),
                State::Failed("artifact_digest_mismatch"),
                None,
                State::Missing("artifact_scan_skipped"),
                vec![Evidence {
                    file: empty_file(),
                    state: State::Missing("artifact_scan_skipped"),
                }],
            ));
        }
        None => State::Missing("artifact_origin_unverified"),
    };

    let input = trust::temp(&root)?;
    let subjects = input.path().join("subjects");
    let db = input.path().join("db");
    std::fs::create_dir(&subjects)
        .and_then(|()| std::fs::create_dir(&db))
        .map_err(|_| Issue::Error("temp_write_failed"))?;
    let mut contents = contents::Contents::new(raw.path(), &subjects);
    contents.top(
        &frozen.copy,
        source
            .file_name()
            .ok_or(Issue::Error("artifact_input_invalid"))?
            .as_bytes(),
        digest.clone(),
    )?;
    let (definitions, av_state) = scan(&root, input.path(), &db, approved, &mut contents)
        .unwrap_or_else(|issue| {
            let state = state(issue);
            for evidence in &mut contents.files {
                if matches!(evidence.state, State::Scanned) {
                    evidence.state = state;
                }
                evidence.file.matches.clear();
            }
            (None, state)
        });
    frozen.recheck()?;
    Ok(artifact::assess(
        frozen.sha,
        Some(digest),
        origin,
        definitions,
        av_state,
        contents.files,
    ))
}

fn scan(
    root: &Path,
    input: &Path,
    db: &Path,
    approved: Option<(&Path, &str)>,
    contents: &mut contents::Contents<'_>,
) -> Result<(Option<Definitions>, State)> {
    if !crate::guard::SUPPORTED {
        return Err(Issue::Missing("platform_unverified"));
    }
    let (directory, pin) = approved.ok_or(Issue::Missing("artifact_clamav_required"))?;
    let runtime = trust::temp(root)?;
    let scratch = trust::temp(root)?;
    let now = trust::now()?;
    let ready = bundle::prepare(directory, pin, runtime.path(), db, now)?;
    let start = trust::now()?;
    if start < now {
        return Err(Issue::Error("clock_error"));
    }
    if ready.gap(start) == Some("artifact_clamav_expired") {
        return Err(Issue::Missing("artifact_clamav_expired"));
    }
    let ran = scanner::scan(
        &runtime.path().join("clamscan"),
        input,
        scratch.path(),
        &contents.scheduled,
        &mut contents.files,
    );
    ready.recheck(directory)?;
    let end = trust::now()?;
    if end < start {
        return Err(Issue::Error("clock_error"));
    }
    let gap = ready.gap(end);
    let status = match ran {
        Ok(()) => gap.map_or(State::Scanned, State::Incomplete),
        Err(issue) => state(issue),
    };
    if !matches!(status, State::Scanned) {
        for evidence in &mut contents.files {
            if matches!(evidence.state, State::Scanned) {
                evidence.state = status;
            }
        }
    }
    Ok((Some(ready.evidence), status))
}

fn empty_file() -> ArtifactFile {
    ArtifactFile {
        number: 1,
        parent: None,
        sha256: None,
        bytes: None,
        matches: Vec::new(),
    }
}

fn state(issue: Issue) -> State {
    match issue {
        Issue::Missing("artifact_private_input") => State::Blocked("artifact_private_input"),
        Issue::Missing(code) => State::Missing(code),
        Issue::Error(code) => State::Failed(code),
    }
}
