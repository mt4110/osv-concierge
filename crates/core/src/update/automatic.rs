//! Discover affected coordinates and search locally available version combinations.
//! Only full lockfiles with a complete, clean scan reach the usual test selection.
use super::{
    Capture, Lock, Plan, Prepared, Proposal, ResultReport, execution, plan, proof::selected,
    selection::stable,
};
use crate::{
    MAX_INPUT,
    digest::{digest, valid_digest},
    osv::{Inventory, Report},
    release::Kind,
    strict_json,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

const MAX_PACKAGES: usize = 8;
const MAX_ATTEMPTS: usize = 12;
const MAX_TESTS: usize = 3;
pub type Versions = BTreeMap<String, String>;
type Findings = BTreeMap<String, BTreeSet<String>>;

pub fn runtime_mode(bytes: &[u8]) -> Result<bool, String> {
    let v: serde_json::Value = strict_json::decode(bytes)?;
    Ok(v == serde_json::json!({"schema":4,"mode":"runtime"}))
}
pub fn graph_mode(bytes: &[u8]) -> Result<bool, String> {
    let v: serde_json::Value = strict_json::decode(bytes)?;
    Ok(v == serde_json::json!({"schema":3,"mode":"graph"}) || runtime_mode(bytes)?)
}
pub fn enabled(bytes: &[u8]) -> Result<bool, String> {
    let v: serde_json::Value = strict_json::decode(bytes)?;
    if v["schema"] == 1 {
        return Ok(false);
    }
    if graph_mode(bytes)? {
        return Ok(true);
    }
    if v != serde_json::json!({"schema":2,"mode":"auto"}) {
        return Err(
            "expected schema 1 plan, schema 2 auto, schema 3 graph or schema 4 runtime".into(),
        );
    }
    Ok(true)
}

pub fn versions(bytes: &[u8], kind: Kind, targets: &[String]) -> Result<Versions, String> {
    Ok(Lock::multi(bytes, targets, Some(kind))?.versions)
}

/// Read the integrity from a separate trusted, saved npm package document.
/// Never authorize a replacement by computing its expected SRI from itself.
pub fn npm_dist(registry: &[u8], name: &str, version: &str) -> Result<(String, String), String> {
    let doc: serde_json::Value = strict_json::decode(registry)?;
    let entry = &doc["versions"][version];
    let leaf = name.rsplit('/').next().ok_or("missing package name")?;
    let url = format!("https://registry.npmjs.org/{name}/-/{leaf}-{version}.tgz");
    if doc["name"] != name
        || entry["name"] != name
        || entry["version"] != version
        || entry["dist"]["tarball"] != url
        || !plan::valid_package(name)
        || stable(version).is_err()
    {
        return Err("npm registry metadata does not match candidate".into());
    }
    let integrity = entry["dist"]["integrity"]
        .as_str()
        .filter(|s| s.starts_with("sha512-"))
        .ok_or("expected registry SHA-512 integrity")?;
    Ok((url, integrity.into()))
}

pub trait Generator {
    fn scan(&self, db: &[u8], lock: &[u8]) -> Result<Capture, String>;
    fn available(&mut self, names: &[String]) -> Result<BTreeMap<String, Vec<String>>, String>;
    /// None means the resolver cannot produce this combination.
    fn resolve(&self, before: &Versions, after: &Versions) -> Result<Option<Vec<u8>>, String>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generation {
    pub findings: Findings,
    pub baseline: Versions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph: Option<super::graph::Search>,
    pub(super) baseline_scan_sha256: String,
    pub(super) attempts: Vec<Attempt>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    pub(super) versions: Versions,
    pub(super) candidate: Option<String>,
    pub(super) lock_sha256: Option<String>,
    pub(super) reason: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) remaining: Findings,
}

pub(super) fn targets(inv: &Inventory, kind: Kind) -> Result<Findings, String> {
    let mut findings = Findings::new();
    for f in &inv.findings {
        let name = &f.package.name;
        if !plan::valid_package(name)
            || !plan::component(&f.id)
            || match kind {
                Kind::Next => f.package.ecosystem != "npm",
                Kind::Rust => f.package.ecosystem != "crates.io" || name.contains('/'),
            }
        {
            return Err("invalid automatic update coordinate".into());
        }
        findings
            .entry(name.clone())
            .or_default()
            .insert(f.id.clone());
    }
    if findings.is_empty() {
        return Err("no baseline OSV findings to remediate".into());
    }
    if inv.findings.len() > 64 {
        return Err("too many automatic advisories".into());
    }
    if findings.len() > MAX_PACKAGES {
        return Err("automatic remediation supports up to eight packages".into());
    }
    Ok(findings)
}

pub struct Generated<'a> {
    pub generation: Generation,
    pub(super) prepared: Prepared<'a>,
}
impl Generated<'_> {
    pub fn locks(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.prepared
            .proposals
            .iter()
            .map(|p| (p.name.as_str(), p.bytes.as_slice()))
    }
}

pub fn generate<'a>(
    kind: Kind,
    base: &'a [u8],
    db: &[u8],
    runner: &mut impl Generator,
) -> Result<Generated<'a>, String> {
    if base.len() as u64 > MAX_INPUT {
        return Err("oversized baseline".into());
    }
    let initial = runner.scan(db, base)?;
    let report: Report = strict_json::decode(&initial.stdout)?;
    let findings = targets(&report.inventory()?, kind)?;
    let names: Vec<_> = findings.keys().cloned().collect();
    let base_lock = Lock::multi(base, &names, Some(kind))?;
    if execution::interpret(&initial, &base_lock).report.is_none() {
        return Err("incomplete automatic baseline scan".into());
    }
    let mut record = Generation {
        graph: None,
        findings,
        baseline: base_lock.versions.clone(),
        baseline_scan_sha256: digest(&initial.stdout),
        attempts: Vec::new(),
    };
    let catalog = runner.available(&names)?;
    let mut choices = Vec::new();
    for name in &names {
        let old = stable(&record.baseline[name])?;
        let candidates: BTreeSet<_> = catalog
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|s| stable(s).ok())
            .filter(|v| v > &old)
            .collect();
        if candidates.is_empty() {
            return Err(format!("no cached upgrade for {name}"));
        }
        choices.push(
            candidates
                .into_iter()
                .map(|v| {
                    let level = if v.major != old.major {
                        2
                    } else if v.minor != old.minor {
                        1
                    } else {
                        0
                    };
                    (level, v.to_string())
                })
                .collect::<Vec<_>>(),
        );
    }
    let score = |indices: Vec<usize>| {
        let levels = indices.iter().enumerate().map(|(i, &j)| choices[i][j].0);
        (
            levels.clone().max().unwrap_or(0),
            levels.sum::<usize>(),
            indices.iter().sum::<usize>(),
            indices,
        )
    };
    let mut frontier = BTreeSet::from([score(vec![0; names.len()])]);
    let mut visited = BTreeSet::new();
    let mut proposals = Vec::new();
    while let Some((_, _, _, indices)) = frontier.pop_first() {
        if !visited.insert(indices.clone()) {
            continue;
        }
        let proposed: Versions = names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), choices[i][indices[i]].1.clone()))
            .collect();
        let mut attempt = Attempt {
            versions: proposed,
            candidate: None,
            lock_sha256: None,
            reason: None,
            remaining: Findings::new(),
        };
        let mut advance = BTreeSet::new();
        match runner.resolve(&record.baseline, &attempt.versions)? {
            None => attempt.reason = Some("resolution_failed".into()),
            Some(bytes) => {
                if bytes.len() as u64 > MAX_INPUT {
                    return Err("oversized generated lock".into());
                }
                attempt.lock_sha256 = Some(digest(&bytes));
                match Lock::multi(&bytes, &names, Some(kind)) {
                    Ok(lock) if base_lock.upgrades(&lock) && lock.versions == attempt.versions => {
                        let scan = execution::interpret(&runner.scan(db, &bytes)?, &lock);
                        let (_, inventory) = scan.report.ok_or("generated lock scan incomplete")?;
                        if inventory.findings.is_empty() {
                            let ext = if kind == Kind::Next { "json" } else { "lock" };
                            let name = format!("auto-{:02}.{ext}", proposals.len() + 1);
                            attempt.candidate = Some(name.clone());
                            proposals.push(Proposal { name, bytes, lock });
                        } else {
                            attempt.remaining = targets(&inventory, kind)?;
                            advance.extend(attempt.remaining.keys().cloned());
                            attempt.reason = Some("osv_findings_remain".into());
                        }
                    }
                    _ => attempt.reason = Some("unexpected_lock_changes".into()),
                }
            }
        }
        record.attempts.push(attempt);
        if record.attempts.len() >= MAX_ATTEMPTS || proposals.len() >= MAX_TESTS {
            break;
        }
        // A finding on a package version cannot be fixed by moving a different package.
        if !advance.is_empty() {
            let mut next = indices.clone();
            for (i, n) in names.iter().enumerate() {
                if advance.contains(n) {
                    next[i] += 1
                }
            }
            if next.iter().enumerate().all(|(i, &j)| j < choices[i].len()) {
                frontier.insert(score(next));
            }
        } else {
            for i in 0..indices.len() {
                let mut next = indices.clone();
                next[i] += 1;
                if next[i] < choices[i].len() {
                    frontier.insert(score(next));
                }
            }
        }
    }
    let plan = Plan::automatic(
        names[0].clone(),
        record.findings[&names[0]]
            .first()
            .ok_or("missing advisory")?
            .clone(),
    );
    Ok(Generated {
        generation: record,
        prepared: Prepared {
            plan,
            base_bytes: base,
            base_lock,
            proposals,
            skipped: vec![],
        },
    })
}

impl Generation {
    pub fn baseline_scan_sha256(&self) -> &str {
        &self.baseline_scan_sha256
    }
    pub fn recommended_versions(&self, report: &ResultReport) -> Option<Versions> {
        let name = report.recommended.as_ref()?;
        if let Some(search) = &self.graph {
            return Some(search.assessment(name)?.versions());
        }
        self.attempts
            .iter()
            .find(|a| a.candidate.as_ref() == Some(name))
            .map(|a| a.versions.clone())
    }
    pub(super) fn check(
        &self,
        v: &ResultReport,
        base: &Lock,
        chosen: &Lock,
        before: &Report,
        after: &Report,
    ) -> Result<(), String> {
        let kind = base.kind.ok_or("missing build kind")?;
        let found = targets(&before.inventory()?, kind)?;
        let (first, ids) = found.first_key_value().ok_or("missing target")?;
        if found != self.findings
            || first != &v.package
            || ids.first() != Some(&v.advisory)
            || self.baseline != base.versions
            || self.baseline_scan_sha256 != v.baseline.scan.stdout_sha256
            || !after.inventory()?.findings.is_empty()
            || self.attempts.len() > MAX_ATTEMPTS
        {
            return Err("incomplete automatic remediation".into());
        }
        let mut candidates = Vec::new();
        for a in &self.attempts {
            if a.versions.keys().ne(self.baseline.keys())
                || a.versions
                    .iter()
                    .any(|(n, s)| stable(s).ok() <= stable(&self.baseline[n]).ok())
                || a.lock_sha256.as_deref().is_some_and(|s| !valid_digest(s))
                || a.candidate.is_some() == a.reason.is_some()
                || !matches!(
                    a.reason.as_deref(),
                    None | Some(
                        "resolution_failed" | "unexpected_lock_changes" | "osv_findings_remain"
                    )
                )
                || (a.reason.as_deref() == Some("resolution_failed")) != a.lock_sha256.is_none()
                || (a.reason.as_deref() == Some("osv_findings_remain")) == a.remaining.is_empty()
                || a.remaining
                    .iter()
                    .any(|(n, ids)| !self.baseline.contains_key(n) || ids.is_empty())
                || a.candidate.as_ref().is_some_and(|name| {
                    name != &format!(
                        "auto-{:02}.{}",
                        candidates.len() + 1,
                        if kind == Kind::Next { "json" } else { "lock" }
                    )
                })
            {
                return Err("invalid automatic attempt".into());
            }
            if a.candidate.is_some() {
                candidates.push(a)
            }
        }
        if candidates.len() != v.candidates.len()
            || candidates.iter().zip(&v.candidates).any(|(a, e)| {
                a.candidate.as_ref() != Some(&e.candidate)
                    || a.lock_sha256.as_ref() != Some(&e.package_lock_sha256)
                    || a.versions[first] != e.version
            })
            || candidates[selected(v)?].versions != chosen.versions
        {
            return Err("generated candidate mismatch".into());
        }
        Ok(())
    }
}
