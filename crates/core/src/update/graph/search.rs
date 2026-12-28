//! Search changes to affected packages and their ancestors. Rank only after
//! resolving, comparing the whole graph and scanning the actual lock bytes.
use super::*;
use crate::{
    MAX_INPUT,
    digest::digest,
    osv::Report,
    strict_json,
    update::{
        Lock, Plan, Prepared, Proposal, ResultReport,
        automatic::{self, Attempt, Generated, Generation, Generator},
        execution,
        proof::selected,
    },
};
const LIMIT: usize = 12;
pub trait Resolver: Generator {
    fn resolve_graph(
        &self,
        before: &Versions,
        requested: &Versions,
    ) -> Result<Option<Vec<u8>>, String>;
    fn check_code(&self, lock: &[u8], risk: &Assessment) -> Result<Set, String>;
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    trials: Vec<Trial>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    requested: Versions,
    lock_sha256: Option<String>,
    assessment: Option<Assessment>,
    remaining: BTreeMap<String, Set>,
    introduced: BTreeMap<String, Set>,
    code_blockers: Set,
    rejection: Option<String>,
    candidate: Option<String>,
}
impl Search {
    pub(in crate::update) fn assessment(&self, candidate: &str) -> Option<&Assessment> {
        self.trials
            .iter()
            .find(|t| t.candidate.as_deref() == Some(candidate))?
            .assessment
            .as_ref()
    }
    pub fn scope(&self) -> Vec<String> {
        self.trials
            .iter()
            .filter(|t| t.candidate.is_some())
            .filter_map(|t| t.assessment.as_ref())
            .flat_map(|r| r.changes.iter().map(|c| c.package.clone()))
            .collect::<Set>()
            .into_iter()
            .collect()
    }
    pub(crate) fn verify(&self, v: &ResultReport, actual: Assessment) -> Result<(), String> {
        if self.trials.len() > LIMIT || !actual.blockers.is_empty() {
            return Err("unsafe graph proof".into());
        }
        let mut ranked: Vec<_> = self
            .trials
            .iter()
            .filter(|t| t.candidate.is_some())
            .collect();
        ranked.sort_by_key(|t| t.assessment.as_ref().map(|a| a.rank));
        if ranked.len() != v.candidates.len()
            || ranked.iter().zip(&v.candidates).any(|(t, e)| {
                t.candidate.as_ref() != Some(&e.candidate)
                    || t.lock_sha256.as_ref() != Some(&e.package_lock_sha256)
                    || t.rejection.is_some()
                    || !t.introduced.is_empty()
                    || !t.remaining.is_empty()
                    || !t.code_blockers.is_empty()
                    || t.assessment.as_ref().is_none_or(|a| !a.blockers.is_empty())
            })
            || ranked[selected(v)?].assessment.as_ref() != Some(&actual)
        {
            return Err("graph risk or order mismatch".into());
        }
        Ok(())
    }
}

fn requests(
    g: &Graph,
    names: &[String],
    runner: &mut impl Resolver,
) -> Result<Vec<Versions>, String> {
    let mut combinations = vec![Versions::new()];
    for name in names {
        let mut options = Vec::new();
        let mut parents: Vec<_> = g.parents(name).into_iter().collect();
        parents.sort_by_key(|(_, d)| *d);
        for (parent, d) in parents
            .into_iter()
            .filter(|(n, _)| !g.nodes[n].source.is_empty() && plan::valid_package(n))
            .take(16)
        {
            let old = stable(&g.nodes[&parent].version)?;
            let available = runner.available(core::slice::from_ref(&parent))?;
            let next = available
                .get(&parent)
                .into_iter()
                .flatten()
                .filter_map(|s| stable(s).ok())
                .filter(|v| v > &old)
                .collect::<BTreeSet<_>>();
            for (i, v) in next.into_iter().take(LIMIT).enumerate() {
                options.push((i + d, d, parent.clone(), v));
            }
        }
        options.sort();
        let mut next = Vec::new();
        for (_, _, parent, v) in options.into_iter().take(LIMIT) {
            for set in &combinations {
                let mut choice = set.clone();
                if choice
                    .insert(parent.clone(), v.to_string())
                    .is_none_or(|old| old == v.to_string())
                    && !next.contains(&choice)
                {
                    next.push(choice);
                }
            }
        }
        if next.is_empty() {
            return Err(format!("no cached update for {name} or its parents"));
        }
        // A new parent range may admit both the vulnerable lock and a fix.
        // Fill unused slots with joint requests instead of keeping the old child.
        let singles = next.clone();
        for parent in singles.iter().filter(|s| !s.contains_key(name)) {
            for child in singles.iter().filter(|s| s.contains_key(name)) {
                if next.len() >= LIMIT {
                    break;
                }
                if child
                    .iter()
                    .any(|(n, v)| parent.get(n).is_some_and(|other| other != v))
                {
                    continue;
                }
                let mut joint = parent.clone();
                joint.extend(child.clone());
                if !next.contains(&joint) {
                    next.push(joint);
                }
            }
        }
        next.sort_by_key(|v| v.len());
        next.truncate(LIMIT);
        combinations = next;
    }
    Ok(combinations)
}

pub fn generate<'a>(
    kind: Kind,
    base: &'a [u8],
    db: &[u8],
    runner: &mut impl Resolver,
) -> Result<Generated<'a>, String> {
    let output = runner.scan(db, base)?;
    let report: Report = strict_json::decode(&output.stdout)?;
    let findings = automatic::targets(&report.inventory()?, kind)?;
    let names: Vec<_> = findings.keys().cloned().collect();
    let base_lock = Lock::graph(base, &names, kind)?;
    if execution::interpret(&output, &base_lock).report.is_none() {
        return Err("incomplete graph baseline".into());
    }
    let graph = Graph::parse(base, kind)?;
    graph.paths(&names)?;
    let versions = graph
        .nodes
        .iter()
        .map(|(n, p)| (n.clone(), p.version.clone()))
        .collect();
    let mut trials = Vec::new();
    let mut best = Vec::new();
    let mut seen = Set::new();
    for requested in requests(&graph, &names, runner)? {
        let mut trial = Trial {
            requested,
            lock_sha256: None,
            assessment: None,
            remaining: BTreeMap::new(),
            introduced: BTreeMap::new(),
            code_blockers: Set::new(),
            rejection: None,
            candidate: None,
        };
        let index = trials.len();
        let result = (|| -> Result<Option<&str>, String> {
            let Some(bytes) = runner.resolve_graph(&versions, &trial.requested)? else {
                return Ok(Some("resolution_failed"));
            };
            if bytes.len() as u64 > MAX_INPUT {
                return Err("oversized graph lock".into());
            }
            let id = digest(&bytes);
            trial.lock_sha256 = Some(id.clone());
            if !seen.insert(id) {
                return Ok(Some("duplicate_lockfile"));
            }
            let Ok(risk) = compare(kind, base, &bytes, &names) else {
                return Ok(Some("unsupported_or_untrusted_graph"));
            };
            let rank = risk.rank;
            let blocked = !risk.blockers.is_empty();
            trial.assessment = Some(risk);
            if blocked {
                return Ok(Some("policy_blocked"));
            }
            let lock = Lock::graph(&bytes, &names, kind)?;
            for n in &names {
                if stable(&lock.versions[n])? <= stable(&base_lock.versions[n])? {
                    return Ok(Some("target_not_upgraded"));
                }
            }
            let scan = execution::interpret(&runner.scan(db, &bytes)?, &lock);
            let (_, inv) = scan.report.ok_or("incomplete graph candidate scan")?;
            if !inv.findings.is_empty() {
                for finding in inv.findings {
                    let name = finding.package.name;
                    let group = if findings
                        .get(&name)
                        .is_some_and(|ids| ids.contains(&finding.id))
                    {
                        &mut trial.remaining
                    } else {
                        &mut trial.introduced
                    };
                    group.entry(name).or_default().insert(finding.id);
                }
                return Ok(Some("osv_findings_remain"));
            }
            trial.code_blockers = runner.check_code(
                &bytes,
                trial.assessment.as_ref().ok_or("missing assessment")?,
            )?;
            if !trial.code_blockers.is_empty() {
                return Ok(Some("executable_dependency_change"));
            }
            best.push((rank, index, bytes, lock));
            best.sort_by_key(|t| (t.0, t.1));
            best.truncate(3);
            Ok(Some("outside_top_three"))
        })()?;
        trial.rejection = result.map(String::from);
        trials.push(trial);
    }
    let mut attempts = Vec::new();
    let mut proposals = Vec::new();
    for (_, i, bytes, lock) in best {
        let t = &mut trials[i];
        let ext = if kind == Kind::Next { "json" } else { "lock" };
        let name = format!("auto-{:02}.{ext}", proposals.len() + 1);
        t.rejection = None;
        t.candidate = Some(name.clone());
        attempts.push(Attempt {
            versions: lock.versions.clone(),
            candidate: t.candidate.clone(),
            lock_sha256: t.lock_sha256.clone(),
            reason: None,
            remaining: BTreeMap::new(),
        });
        proposals.push(Proposal { name, bytes, lock });
    }
    let plan = Plan::automatic(
        names[0].clone(),
        findings[&names[0]]
            .first()
            .ok_or("missing advisory")?
            .clone(),
    );
    let generation = Generation {
        findings,
        baseline: base_lock.versions.clone(),
        baseline_scan_sha256: digest(&output.stdout),
        attempts,
        graph: Some(Search { trials }),
    };
    Ok(Generated {
        generation,
        prepared: Prepared {
            plan,
            base_bytes: base,
            base_lock,
            proposals,
            skipped: vec![],
        },
    })
}
