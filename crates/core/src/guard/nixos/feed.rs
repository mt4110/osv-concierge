//! A pinned, operator-reviewed list of exact upstream candidates and build-specific fixes.
use super::*;
use crate::digest::{digest, valid_digest};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
};
use serde::Deserialize;

const BAD: &str = "nix_db_invalid";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Feed {
    schema: u8,
    pub checked_at: u64,
    pub source_sha256: String,
    advisories: Vec<Advisory>,
    fixes: Vec<Fix>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Advisory {
    id: String,
    package: String,
    versions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fix {
    id: String,
    store_path: String,
    nar_hash: String,
    nixpkgs_revision: String,
    evidence_sha256: String,
}

impl Feed {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let db: Self = crate::strict_json::decode(bytes).map_err(|_| BAD)?;
        if db.schema != 1
            || db.checked_at == 0
            || !valid_digest(&db.source_sha256)
            || db.advisories.is_empty()
        {
            return Err(BAD);
        }
        Ok(db)
    }

    pub fn evaluate(
        &self,
        c: &closure::Capture,
        scopes: &mut [Inventory],
        fresh: bool,
    ) -> Result<(), &'static str> {
        let mut index: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        let mut ids = BTreeSet::new();
        let mut budget = 262144usize;
        for a in &self.advisories {
            budget = budget.checked_sub(a.versions.len()).ok_or(BAD)?;
            if !closure::token(&a.id)
                || !closure::token(&a.package)
                || !ids.insert((a.id.as_str(), a.package.as_str()))
                || a.versions.is_empty()
                || a.versions.iter().collect::<BTreeSet<_>>().len() != a.versions.len()
            {
                return Err(BAD);
            }
            for version in &a.versions {
                if !closure::token(version) || !version.as_bytes()[0].is_ascii_digit() {
                    return Err(BAD);
                }
                index
                    .entry(format!("{}-{version}", a.package))
                    .or_default()
                    .push(&a.id);
            }
        }
        let mut fixes = BTreeMap::<&str, Vec<&Fix>>::new();
        let mut seen = BTreeSet::new();
        for fix in &self.fixes {
            let output = closure::name(&fix.store_path).ok_or(BAD)?;
            if !closure::revision(&fix.nixpkgs_revision)
                || !valid_digest(&fix.evidence_sha256)
                || !closure::nar_hash(&fix.nar_hash)
                || !seen.insert((&fix.store_path, &fix.id, &fix.nixpkgs_revision))
                || !output.match_indices('-').any(|(i, _)| {
                    ids.contains(&(fix.id.as_str(), &output[..i]))
                        && output.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit)
                })
            {
                return Err(BAD);
            }
            fixes.entry(&fix.store_path).or_default().push(fix);
        }
        let mut remaining = 16384usize;
        for ((scope, root), inventory) in c.roots().zip(scopes) {
            for path in root.paths() {
                let output = closure::name(path).ok_or(BAD)?;
                let base = output
                    .strip_suffix("-bin")
                    .or_else(|| output.strip_suffix("-lib"))
                    .unwrap_or(output);
                let mut candidates = BTreeSet::new();
                for key in [output, base] {
                    if let Some(ids) = index.get(key) {
                        candidates.extend(ids.iter().copied());
                    }
                }
                let mut add = |id: &str, proof: Option<&String>| -> Result<(), &'static str> {
                    remaining = remaining.checked_sub(1).ok_or(BAD)?;
                    inventory.matches.push(Match {
                        id: id.into(),
                        output: output.into(),
                        path_sha256: digest(path.as_bytes()),
                        disposition: proof.map_or(Disposition::Candidate, |p| Disposition::Fixed {
                            fix_evidence_sha256: p.clone(),
                        }),
                    });
                    Ok(())
                };
                // The system revision says nothing about the provenance of a different root.
                if fresh
                    && scope == Scope::Current
                    && let Some(records) = fixes.get(path)
                {
                    for fix in records {
                        if c.system.revision.as_ref() == Some(&fix.nixpkgs_revision)
                            && c.store[path].nar == fix.nar_hash
                        {
                            candidates.remove(fix.id.as_str());
                            add(&fix.id, Some(&fix.evidence_sha256))?;
                        }
                    }
                }
                for id in candidates {
                    add(id, None)?;
                }
            }
        }
        Ok(())
    }
}
