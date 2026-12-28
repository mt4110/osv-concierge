//! Local only. Inspection never runs a tool, opens a project or writes state.
//! The sole activation path requires explicit acceptance.
use super::{
    TOOLS, Tool,
    lifecycle::{Betterleaks, Detector, Replacement},
    pack, probe,
    record::Record,
    store::{self, Active, Writer},
    trust::{
        self, Issue,
        Issue::{Error, Missing},
        Verified,
    },
};
use concierge_core::digest::valid_digest;
use rustix::fd::OwnedFd;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Issue>;
const UNSUPPORTED: Issue = Missing("platform_unverified");
const INVALID: Issue = Error("invalid_bundle");

#[derive(Default)]
pub struct Request<'a> {
    pub from: Option<&'a Path>,
    pub trust: Option<&'a str>,
    pub accept: bool,
}

pub struct Report {
    pub value: Value,
    pub code: u8,
}

fn reason(issue: Issue) -> &'static str {
    match issue {
        Error(code) | Missing(code) => code,
    }
}

pub fn run(options: Request<'_>) -> Report {
    let describe = !options.accept && options.from.is_none() && options.trust.is_none();
    let mut report = match execute(options, trust::now) {
        Ok(report) => report,
        Err(problem) => {
            let (status, code) = match problem {
                Error(_) => ("error", 2),
                Missing(_) => ("hold", 4),
            };
            Report {
                value: json!({"schema":1,"status":status,"reason":reason(problem)}),
                code,
            }
        }
    };
    if describe {
        let has = |name: &str| std::fs::symlink_metadata(name).is_ok_and(|m| m.is_file());
        report.value["folder"] = json!({
            "dockerfile":has("Dockerfile"),
            "dependency_lock":(["Cargo.lock","package-lock.json","npm-shrinkwrap.json"].into_iter().any(has))
        });
    }
    report
}

fn tool_status(record: &Record, tool: Tool, now: u64) -> Value {
    let status = if tool == Tool::Secret && record.lifecycle.replacement.is_some() {
        "tool_replaced"
    } else {
        record.check(tool, now).err().map_or("ready", reason)
    };
    json!({"name":tool.name(),"status":status,"expires_at":record.deadline(tool),
        "remaining_seconds":record.deadline(tool).saturating_sub(now),"bytes":tool.size()})
}

fn report(record: &Record, now: u64, status: &str, supplied: &[Tool]) -> Report {
    let tools = TOOLS.map(|t| tool_status(record, t, now));
    let change: Vec<_> = supplied.iter().map(|tool| tool.name()).collect();
    let mut report = Report {
        code: 0,
        value: json!({"schema":1,"status":status,"id":record.id,"generation":record.seq,
        "issued_at":record.issued,"action":record.action(),"tools":tools,"supplied":change,
        "input_bytes":supplied.iter().map(|t|t.size()).sum::<u64>()}),
    };
    let mut stops = record.lifecycle.notice();
    if let Some(entries) = stops.as_object_mut()
        && !entries.is_empty()
    {
        for stop in entries.values_mut() {
            stop["effective"] = json!(stop["stop_at"].as_u64().is_some_and(|at| now >= at));
        }
        report.value["stops"] = stops;
    }
    report
}

fn replacement_status(
    value: &mut Value,
    record: &Record,
    now: u64,
    installed: Option<&OwnedFd>,
) -> Result<bool> {
    let Some(approval) = record.lifecycle.replacement else {
        return Ok(true);
    };
    let deadline = record
        .lifecycle
        .cutoff(Detector::Betterleaks)
        .unwrap_or(u64::MAX)
        .min(approval.deadline());
    let check = record
        .replacement(now)
        .and_then(|_| installed.map_or(Ok(()), Betterleaks::installed));
    if let Err(e @ Error(_)) = check {
        return Err(e);
    }
    value["tools"]
        .as_array_mut()
        .expect("tool list")
        .push(json!({
            "name":"betterleaks","version":"2.0.3","status":check.err().map_or("ready",reason),
            "expires_at":deadline,"remaining_seconds":deadline.saturating_sub(now),
            "bytes":super::lifecycle::SIZE,"maintenance":"reviewed-stable","replaces":"gitleaks"
        }));
    Ok(check.is_ok())
}

fn status(current: Option<&Active>, now: u64) -> Result<Report> {
    let Some(active) = current else {
        let old = trust::Approval::read(None);
        return match old {
            Ok(_) => Err(Missing("legacy_approval")),
            Err(Missing("approval_required")) => Err(Missing("approval_required")),
            Err(e) => Err(e),
        };
    };
    let data = store::installed(None)?;
    let mut state = report(&active.record, now, "ready", &[]);
    for (i, tool) in TOOLS.into_iter().enumerate() {
        if tool == Tool::Secret && active.record.lifecycle.replacement.is_some() {
            continue;
        }
        let check = active
            .record
            .check(tool, now)
            .and_then(|_| store::installed_ok(&data, tool));
        match check {
            Ok(()) => {}
            Err(e @ Error(_)) => return Err(e),
            Err(m @ Missing(_)) => {
                state.code = 4;
                state.value["status"] = json!("hold");
                state.value["tools"][i]["status"] = json!(reason(m));
            }
        }
    }
    if !active.record.key_revoked()
        && let Some(extra) = pack::installed(active, &data)?
        && !extra.describe(&mut state.value, &active.record, now, false, Some(&data))?
    {
        state.code = 4;
        state.value["status"] = json!("hold");
    }
    if !replacement_status(&mut state.value, &active.record, now, Some(&data))? {
        state.code = 4;
        state.value["status"] = json!("hold");
    }
    if active.record.detector(Detector::Osv, now).is_err()
        && active.record.lifecycle.cutoff(Detector::Osv).is_some()
    {
        state.code = 4;
        state.value["status"] = json!("hold");
    }
    Ok(state)
}

// The release builder can pin a separately supplied starting envelope inside
// the CLI. Source builds without a pin require an out-of-band --trust once.
fn bootstrap(dir: &OwnedFd, first: &Record, explicit: Option<&str>, now: u64) -> Result<()> {
    let baked = option_env!("OSV_CONCIERGE_GUARD_BOOTSTRAP");
    let pin = baked.or(explicit).ok_or(Missing("guard_trust_required"))?;
    if !valid_digest(pin) || explicit.is_some_and(|p| p != pin) {
        return Err(Error("guard_trust_mismatch"));
    }
    super::chain::bootstrap(dir, pin, first, now)
}

fn origin(path: Option<&Path>, current: Option<&Active>) -> Result<PathBuf> {
    let dir = if let Some(input) = path {
        input.to_owned()
    } else if let Some(active) = current {
        active.source.clone()
    } else {
        std::env::current_exe()
            .map_err(|_| INVALID)?
            .parent()
            .ok_or(INVALID)?
            .join("guard-bundle")
    };
    // Reject a redirected origin rather than remembering a different directory.
    let meta = std::fs::symlink_metadata(&dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Missing("bundle_missing")
        } else {
            INVALID
        }
    })?;
    if !meta.is_dir() {
        return Err(INVALID);
    }
    dir.canonicalize().map_err(|_| INVALID)
}

fn supplied(record: &Record, tool: Tool) -> bool {
    let action = record.action();
    (action == "all" || action == tool.name())
        && !(tool == Tool::Secret && record.lifecycle.replacement.is_some())
        && !matches!(
            record.check(tool, record.issued),
            Err(Missing(
                "tool_revoked" | "key_revoked" | "tool_support_ended" | "tool_retired"
            ))
        )
}

fn selection(record: &Record, now: u64) -> Result<Vec<Tool>> {
    let mut tools = Vec::new();
    for tool in TOOLS {
        if supplied(record, tool) {
            if matches!(
                record.detector(tool.into(), now),
                Err(Missing("tool_retired" | "tool_support_ended"))
            ) {
                continue;
            }
            record.check(tool, now)?;
            tools.push(tool)
        }
    }
    Ok(tools)
}

fn inspect(dir: &OwnedFd, record: &Record, tools: &[Tool], now: u64) -> Result<u64> {
    let mut required = 0;
    for tool in TOOLS {
        if tools.contains(&tool) {
            store::input(dir, tool)?;
            if store::installed(None)
                .and_then(|d| store::installed_ok(&d, tool))
                .is_err()
            {
                required += tool.size()
            }
        } else if check_existing(record, tool, now) {
            store::installed_ok(&store::installed(None)?, tool)?;
        }
    }
    Ok(required)
}

fn check_existing(record: &Record, tool: Tool, now: u64) -> bool {
    record.action() != "lifecycle"
        && !record.action().starts_with("revoke-")
        && !(tool == Tool::Secret && record.lifecycle.replacement.is_some())
        && record.check(tool, now).is_ok()
}

fn replacement_input(
    input: &OwnedFd,
    record: &Record,
    prior: Option<&Record>,
    now: u64,
) -> Result<Option<Replacement>> {
    let has_binary = Betterleaks::supplied(input)?;
    let active = match record.replacement(now) {
        Ok(active) => active,
        Err(Missing(_)) if !has_binary => return Ok(None),
        Err(e) => return Err(e),
    };
    match (active, has_binary) {
        (Some(approval), true) => {
            Betterleaks::input(input)?;
            Ok(Some(approval))
        }
        (Some(approval), false)
            if prior.and_then(|r| r.lifecycle.replacement) == Some(approval) =>
        {
            Ok(None)
        }
        (None, false) => Ok(None),
        _ => Err(INVALID),
    }
}

fn execute(options: Request<'_>, clock: impl Fn() -> Result<u64>) -> Result<Report> {
    if !crate::guard::SUPPORTED {
        return Err(UNSUPPORTED);
    }
    let start = clock()?;
    let active = store::active(None, start, false)?;
    let describe = !options.accept && options.from.is_none() && options.trust.is_none();
    if describe && (active.is_some() || option_env!("OSV_CONCIERGE_GUARD_BOOTSTRAP").is_none()) {
        return status(active.as_ref(), start);
    }
    let source = origin(options.from, active.as_ref())?;
    let input = store::bundle(&source)?;
    let bytes = store::envelope(&input)?;
    let record = Record::decode(&bytes, start)?;
    let prior = active.as_ref().map(|a| &a.record);
    let same = prior.is_some_and(|p| p.id == record.id);
    let mut links = Vec::new();
    if let Some(old) = prior {
        if options.trust.is_some_and(|pin| pin != record.id) {
            return Err(Error("guard_trust_mismatch"));
        }
        if !same {
            links = super::chain::check(&input, old, &record, start)?;
        }
    } else {
        bootstrap(&input, &record, options.trust, start)?
    }
    let tools = selection(&record, start)?;
    let extra = pack::candidate(&input, &record, start)?;
    let replacement = replacement_input(&input, &record, prior, start)?;
    let old_pack = active.as_ref().and_then(|a| a.worktree.as_ref());
    let new_pack = extra.as_ref().map(|p| &p.id);
    if same && old_pack.is_some() && new_pack.is_some() && old_pack != new_pack {
        return Err(Error("approval_changed"));
    }
    let unchanged = same && (new_pack.is_none() || old_pack == new_pack);
    let required = inspect(&input, &record, &tools, start)?
        + extra.as_ref().map_or(0, |p| p.required(&record, start));
    let required = required
        + if replacement.is_some()
            && store::installed(None)
                .and_then(|d| Betterleaks::installed(&d))
                .is_err()
        {
            super::lifecycle::SIZE
        } else {
            0
        };
    let mut result = report(&record, start, "proposal", &tools);
    result.value["previous_generation"] = json!(prior.map(|r| r.seq));
    result.value["required_bytes"] = json!(required);
    result.value["temporary_bytes"] = json!(tools.iter().map(|t| t.size()).max().unwrap_or(0));
    result.value["unchanged"] = json!(unchanged);
    if let Some(pack) = &extra {
        pack.describe(&mut result.value, &record, start, true, None)?;
    }
    replacement_status(&mut result.value, &record, start, None)?;
    if replacement.is_some() {
        result.value["supplied"]
            .as_array_mut()
            .expect("tool list")
            .push(json!("betterleaks"));
        result.value["input_bytes"] =
            json!(result.value["input_bytes"].as_u64().unwrap_or(0) + super::lifecycle::SIZE);
        result.value["temporary_bytes"] = json!(
            result.value["temporary_bytes"]
                .as_u64()
                .unwrap_or(0)
                .max(super::lifecycle::SIZE)
        );
    }
    if describe {
        result.code = 4;
    }
    if !options.accept {
        return Ok(result);
    }

    let writer = Writer::begin()?;
    writer.space(required + links.len() as u64)?;
    // Recheck under the writer lock before spending time on preflight.
    let actual = store::active(None, clock()?, false)?;
    if prior != actual.as_ref().map(|a| &a.record)
        || old_pack != actual.as_ref().and_then(|a| a.worktree.as_ref())
    {
        return Err(Error("approval_changed"));
    }
    if !same || required > 0 {
        for &tool in &tools {
            record.check(tool, clock()?)?;
            let copy = Verified::copy(&source, tool, &input, tool.name())?;
            probe::verify(tool, &copy.path(), || record.check(tool, clock()?))?;
            drop(copy);
            writer.install(&input, tool)?;
        }
        if !links.is_empty() {
            for tool in TOOLS {
                if !tools.contains(&tool)
                    && check_existing(&record, tool, start)
                    && prior.is_some_and(|old| old.deadline(tool) != record.deadline(tool))
                {
                    let copy = Verified::copy(&source, tool, &writer.data, &store::object(tool)?)?;
                    probe::verify(tool, &copy.path(), || record.check(tool, clock()?))?;
                }
            }
        }
    }
    if let Some(pack) = &extra
        && (!unchanged
            || required > 0
            || actual.as_ref().is_none_or(
                |a| !matches!(pack::installed(a,&writer.data),Ok(Some(p)) if p.id==pack.id),
            ))
    {
        pack.install(&source, &input, &writer.data, &record)?;
    }
    if replacement.is_some() && (!same || Betterleaks::installed(&writer.data).is_err()) {
        Betterleaks::install(&source, &input, &writer.data, || {
            record.replacement(clock()?).map(|_| ())
        })?;
    }
    let final_input = store::bundle(&source)?;
    if store::envelope(&final_input)? != bytes
        || pack::candidate(&final_input, &record, clock()?)? != extra
        || replacement_input(&final_input, &record, prior, clock()?)? != replacement
    {
        return Err(Error("approval_changed"));
    }
    for &tool in &tools {
        store::input(&final_input, tool)?;
    }
    if !record.action().starts_with("revoke-") {
        for tool in TOOLS {
            if check_existing(&record, tool, start) {
                store::installed_ok(&writer.data, tool)?;
            }
        }
    }
    let now = clock()?;
    if now < start {
        return Err(Error("clock_error"));
    }
    selection(&record, now)?;
    if replacement.is_some() {
        record.replacement(now)?;
        Betterleaks::installed(&writer.data)?;
    }
    let next = Active {
        source,
        record,
        seen: now,
        worktree: new_pack.or(old_pack).cloned(),
    };
    if let Some(pack) = &extra {
        pack.check(now)?;
        if pack::installed(&next, &writer.data)?.as_ref() != Some(pack) {
            return Err(Error("approval_changed"));
        }
    }
    writer.commit(prior, &next, &bytes, &links)?;
    let mut accepted = report(&next.record, now, "accepted", &tools);
    accepted.value["unchanged"] = json!(unchanged);
    if let Some(pack) = &extra {
        pack.describe(&mut accepted.value, &next.record, now, true, None)?;
    }
    replacement_status(&mut accepted.value, &next.record, now, None)?;
    Ok(accepted)
}
