//! Authenticate both artifacts before invoking the offline scanner. No packager,
//! signing key or application process is required.
use super::{
    Bundle, Docker, Kind,
    catalog::Catalog,
    check_destination, files, output, read_file,
    remediation::{lock_name, verified},
    store,
};
use crate::update::bundle::{DATABASE_LIMIT, scanner_input};
use concierge_core::{
    MAX_INPUT,
    digest::digest,
    release::Evidence,
    update::{
        graph,
        remediation::Verified,
        rescan::{Check, Checkpoint, History, Monitor, Status},
    },
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

pub struct Rescan<'a> {
    pub proof: &'a Path,
    pub pin: &'a str,
    pub key: &'a Path,
    pub history: &'a Path,
    pub out: &'a Path,
    pub socket: &'a str,
    pub plan: Option<&'a Path>,
}
pub(super) struct Authenticated {
    pub database: Vec<u8>,
    pub prior: Option<Checkpoint>,
    pub sequence: u64,
    pub start: u64,
    pub release: String,
}
pub(super) struct Results {
    pub report: Value,
    pub status: Status,
    pub files: Outputs,
    pub snapshot: Checkpoint,
}
pub(super) type Outputs = BTreeMap<String, Vec<u8>>;
const SLOTS: [&str; 2] = ["baseline", "candidate"];
fn io(e: std::io::Error) -> String {
    e.to_string()
}

pub fn rescan_remediation(spec: Rescan<'_>) -> Result<(Value, Status), String> {
    for dir in [Some(spec.proof), Some(spec.history), spec.plan]
        .into_iter()
        .flatten()
    {
        check_destination(dir, spec.out)?;
    }
    let v = verified(spec.proof, spec.pin, spec.key)?;
    let bytes = Bundle::open(spec.history)
        .map_err(io)?
        .read("history.json")
        .map_err(io)?;
    let history = History::parse(&bytes, v.proof.candidate.built_at)?;
    let result = scan(&spec, &v, &history, &bytes, None)?;
    let dir = output(spec.out)?;
    for (file, content) in result.files {
        store(&dir, &file, content.as_slice()).map_err(io)?;
    }
    Ok((result.report, result.status))
}
pub(super) fn scan(
    spec: &Rescan<'_>,
    v: &Verified,
    history: &History,
    bytes: &[u8],
    mut trusted: Option<Authenticated>,
) -> Result<Results, String> {
    let kind = v.proof.candidate.kind;
    let bundle = Bundle::open(spec.proof).map_err(io)?;
    let locks = [
        bundle.read("baseline.lock").map_err(io)?,
        bundle.read("candidate.lock").map_err(io)?,
    ];
    let mut monitor = Monitor::new(v, &locks)?;
    let input = Bundle::open(spec.history).map_err(io)?;
    let mut prior_observation = None;
    if let Some(checkpoint) = trusted.as_mut().and_then(|t| t.prior.take()) {
        prior_observation = Some(checkpoint.observed());
        monitor.resume(checkpoint);
    }
    let mut gaps = Vec::new();
    let (image, versions) = v.scanner();
    let docker = Docker::new(image, spec.socket)?;
    if docker.versions()? != versions {
        return Err("scanner differs from signed validation".into());
    }
    let mut checks = Vec::new();
    let mut report_budget = MAX_INPUT;
    let mut outputs = Outputs::new();
    let mut budget = 64 * 1024 * 1024usize;
    let mut current = None;
    let mut database = Vec::new();
    let mut db_id = "";
    let mut file = "";
    for (i, r) in history.rounds.iter().enumerate() {
        let capture = input.read(&r.capture).map_err(io)?;
        if db_id != r.database_sha256 {
            database = match &mut trusted {
                Some(t) => std::mem::take(&mut t.database),
                None => {
                    read_file(&input.0, &r.database, DATABASE_LIMIT, "oversized rescan DB")
                        .map_err(io)?
                        .bytes
                }
            };
            if digest(&database) != r.database_sha256 {
                return Err("OSV database digest mismatch".into());
            }
            let scan = |lock: &[u8]| {
                docker.scan(scanner_input(lock, &database, kind == Kind::Rust).map_err(io)?)
            };
            let scans = [scan(&locks[0])?, scan(&locks[1])?];
            for (slot, output) in SLOTS.iter().zip(&scans) {
                budget = budget
                    .checked_sub(output.stdout.len())
                    .ok_or("rescan output limit exceeded")?;
                outputs.insert(
                    format!("{}-{slot}.osv.json", &r.database_sha256[7..]),
                    output.stdout.clone(),
                );
            }
            current = Some(scans);
            db_id = &r.database_sha256;
            file = &r.database;
        } else if file != r.database {
            return Err("inconsistent DB file for repeated snapshot".into());
        }
        let check = monitor.observe(
            history,
            i,
            &capture,
            current.as_ref().ok_or("missing scan")?,
        )?;
        let size = serde_json::to_vec(&check).map_err(|e| e.to_string())?.len();
        report_budget = report_budget
            .checked_sub(size as u64)
            .ok_or("rescan history report too large")?;
        if let Some(t) = prior_observation
            && check.observed_at - t > history.max_age
        {
            gaps.push(concierge_core::update::rescan::ledger::Gap {
                after: t,
                until: check.observed_at,
            });
        }
        prior_observation = Some(check.observed_at);
        checks.push(check);
    }
    let last = checks.last().ok_or("no rescan rounds")?;
    let status = last.status;
    let plans = plans(
        spec.plan,
        &docker,
        v.images(),
        &locks,
        last,
        &database,
        &mut outputs,
    )?;
    let mut report = json!({"schema":1,"stage":"rescan_only","signature":"original_proof_verified","report_signed":false,"proof_sha256":spec.pin,
        "proof_schema":v.proof.schema,"service":v.proof.candidate.service,"kind":kind,
        "scanner_image":image,"tool_versions":versions,"signed_database_sha256":v.original_database(),
        "history_sha256":digest(bytes),"as_of":history.as_of,"max_age":history.max_age,
        "max_database_age":history.max_database_age,"status":status,"checks":checks,"plans":plans});
    if let Some(t) = trusted {
        report["report_signed"] = json!(true);
        report["journal"] = json!({"sequence":t.sequence,"first_round":t.start,"release_sha256":t.release,"observation_gaps":gaps});
    }
    let serialized = serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?;
    if serialized.len() as u64 > MAX_INPUT {
        return Err("rescan history report too large".into());
    }
    outputs.insert("report.json".into(), serialized);
    Ok(Results {
        report,
        status,
        files: outputs,
        snapshot: monitor.finish()?,
    })
}

fn plans(
    input: Option<&Path>,
    docker: &Docker<'_>,
    images: [&Evidence; 2],
    locks: &[Vec<u8>; 2],
    last: &Check<'_>,
    db: &[u8],
    outputs: &mut Outputs,
) -> Result<Value, String> {
    let mut plans = json!({});
    let scans = [&last.baseline, &last.candidate];
    for (i, slot) in SLOTS.into_iter().enumerate() {
        if [last.baseline_tasks, last.candidate_tasks][i] == 0 || scans[i].findings.is_empty() {
            continue;
        }
        let image = images[i];
        if !last.fresh {
            plans[slot] = json!({"stage":"stale"});
            continue;
        }
        if scans[i].missing_prior_findings {
            plans[slot] = json!({"stage":"blocked","reason":"previous findings missing from latest database"});
            continue;
        }
        let Some(input) = input else {
            plans[slot] = json!({"stage":"source_required"});
            continue;
        };
        let inputs = Bundle::open(input).map_err(io)?;
        let dir = input.join("source");
        let mut source = files::Source::read(&dir, image.kind)?;
        if !images
            .iter()
            .any(|e| source.hash == e.source_sha256 && source.lock == e.lock_sha256)
        {
            return Err("planning input is not a signed source snapshot".into());
        }
        // Reconstruct the deployed source in memory and check its full identity.
        source
            .files
            .get_mut(lock_name(image.kind))
            .ok_or("missing lock")?
            .bytes = locks[i].clone();
        source.hash = files::fingerprint(&source.files);
        source.lock = digest(&locks[i]);
        if source.hash != image.source_sha256 || source.lock != image.lock_sha256 {
            return Err("planning source does not match deployed slot".into());
        }
        let mut resolver = Catalog {
            inputs: &inputs,
            source: &source,
            docker,
            kind: image.kind,
            dir: &dir,
        };
        let generated = match graph::generate(image.kind, &locks[i], db, &mut resolver) {
            Ok(g) => g,
            Err(reason) => {
                plans[slot] = json!({"stage":"blocked","reason":reason,"manifest_sha256":image.manifest_sha256});
                continue;
            }
        };
        if generated.generation.baseline_scan_sha256() != scans[i].scan_sha256 {
            return Err("planning scan differs from rescan".into());
        }
        let mut files = Vec::new();
        for (name, bytes) in generated.locks() {
            let file = format!("{slot}-{name}");
            files.push(json!({"file":file,"sha256":digest(bytes)}));
            outputs.insert(file, bytes.to_vec());
        }
        plans[slot] = json!({"stage":"scan_only","manifest_sha256":image.manifest_sha256,
            "source_sha256":source.hash,"lock_sha256":source.lock,"database_sha256":last.database_sha256,
            "generation":generated.generation,"candidates":files});
    }
    Ok(plans)
}
