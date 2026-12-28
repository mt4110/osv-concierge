//! Offline supplier helper. The install/scan paths never request a private key.
use super::{
    TOOLS, chain,
    lifecycle::{Betterleaks, Change, Detector},
    record::{self, Record},
    store,
    trust::{self, Issue},
};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Issue a new, separately distributed folder. A human supplier must first
/// review the upstream release and embedded rules. Keys stay outside the kit.
pub fn issue(
    key: &Path,
    previous: Option<&Path>,
    out: &Path,
    tools: &Path,
    action: &str,
) -> Result<String, String> {
    issue_bundle(key, previous, out, tools, action, None)
}

/// Offline supplier controls. A stop is effective at the signed UTC cutoff.
pub fn lifecycle(
    key: &Path,
    previous: &Path,
    out: &Path,
    tools: &Path,
    args: &[String],
) -> Result<String, String> {
    let seconds = |value: Option<&String>| {
        value
            .map(|s| s.parse::<u64>().map_err(|_| "invalid Unix timestamp"))
            .transpose()
    };
    let change = match args {
        [action, name, why, tail @ ..] if action == "stop" && tail.len() <= 1 => Change::Stop {
            detector: Detector::parse(name).map_err(reason)?,
            reason: why,
            at: seconds(tail.first())?,
        },
        [action, tail @ ..] if action == "replace-gitleaks" && tail.len() <= 1 => Change::Replace {
            support_end: seconds(tail.first())?,
        },
        _ => {
            return Err(
                "expected stop TOOL REASON [STOP_AT] or replace-gitleaks [SUPPORT_END]".into(),
            );
        }
    };
    issue_bundle(key, Some(previous), out, tools, "lifecycle", Some(change))
}

fn issue_bundle(
    key: &Path,
    previous: Option<&Path>,
    out: &Path,
    tools: &Path,
    action: &str,
    change: Option<Change<'_>>,
) -> Result<String, String> {
    let signing = crate::update::load_signing_key(key, tools)?;
    let now = trust::now().map_err(reason)?;
    let old = previous
        .map(|dir| {
            let bytes = store::envelope(&store::bundle(dir)?)?;
            Record::decode(&bytes, now)
        })
        .transpose()
        .map_err(reason)?;
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(|_| "cannot stage bundle")?;
    let input = store::bundle(tools).map_err(reason)?;
    let bytes = match change {
        Some(change) => record::issue_with(&signing, old.as_ref(), now, action, Some(change)),
        None => record::issue(&signing, old.as_ref(), now, action),
    }
    .map_err(reason)?;
    let record = Record::decode(&bytes, now).map_err(reason)?;
    for tool in TOOLS {
        if (action == "all" || action == tool.name())
            && record.check(tool, now).is_ok()
            && !(tool == super::Tool::Secret && record.lifecycle.replacement.is_some())
        {
            let mut file = create(&temp.path().join(tool.name()), 0o500)?;
            trust::verify_into(&input, tool.name(), tool, &mut file).map_err(reason)?;
            file.sync_all().map_err(|_| "bundle write failed")?;
        }
    }
    if record.replacement(now).is_ok_and(|p| p.is_some())
        && (action == "all"
            || record.lifecycle.replacement != old.as_ref().and_then(|r| r.lifecycle.replacement))
    {
        Betterleaks::issue(&input, temp.path()).map_err(reason)?;
    }
    if let (Some(previous), Some(old)) = (previous, &old) {
        let history =
            chain::extend(&store::bundle(previous).map_err(reason)?, old, now).map_err(reason)?;
        let mut file = create(&temp.path().join("chain.json"), 0o400)?;
        file.write_all(&history)
            .and_then(|_| file.sync_all())
            .map_err(|_| "cannot write guard history")?;
    }
    super::pack::issue(&signing, &record, &input, temp.path()).map_err(reason)?;
    let mut file = create(&temp.path().join("record.json"), 0o400)?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "cannot write guard record")?;
    File::open(temp.path())
        .and_then(|f| f.sync_all())
        .map_err(|_| "cannot sync guard bundle")?;
    publish(temp.path(), out)?;
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| "cannot sync guard directory")?;
    Ok(record.id)
}

fn create(path: &Path, mode: u32) -> Result<File, String> {
    File::options()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|_| "cannot create supply file".into())
}
fn reason(issue: Issue) -> String {
    match issue {
        Issue::Missing(code) | Issue::Error(code) => code.to_owned(),
    }
}
#[cfg(any(target_vendor = "apple", target_os = "linux"))]
fn publish(from: &Path, to: &Path) -> Result<(), String> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
        .map_err(|_| "need a new bundle directory".into())
}
#[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
fn publish(_: &Path, _: &Path) -> Result<(), String> {
    Err("unsupported guard platform".into())
}
