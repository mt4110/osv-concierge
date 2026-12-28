//! Reconcile each root independently with nix-store -qR. Never follow a saved path.
use super::*;
use alloc::collections::{BTreeMap, BTreeSet};
use serde::Deserialize;

const INVALID: &str = "nix_capture_invalid";
const GRAPH: &str = "nix_closure_incomplete";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Capture {
    schema: u8,
    pub captured_at: u64,
    pub system: System,
    pub current: Root,
    pub old: Option<Root>,
    pub user: Option<Root>,
    pub store: BTreeMap<String, Node>,
}

#[derive(Deserialize)]
pub(super) struct System {
    #[serde(rename = "nixosVersion")]
    pub version: String,
    #[serde(rename = "nixpkgsRevision")]
    pub revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Root {
    pub root: String,
    pub generation: Option<u64>,
    requisites: String,
}

#[derive(Deserialize)]
pub(super) struct Node {
    #[serde(rename = "narHash")]
    pub nar: String,
    references: Vec<String>,
}

pub(super) fn name(path: &str) -> Option<&str> {
    let (hash, name) = path.strip_prefix("/nix/store/")?.split_once('-')?;
    (hash.len() == 32
        && hash
            .bytes()
            .all(|b| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&b))
        && token(name)
        && name.len() <= 211
        && !name.ends_with(".drv"))
    .then_some(name)
}

pub(super) fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 211
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+._?=-".contains(&c))
}

pub(super) fn revision(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub(super) fn nar_hash(s: &str) -> bool {
    s.strip_prefix("sha256-")
        .and_then(|s| s.strip_suffix('='))
        .is_some_and(|raw| {
            raw.len() == 43
                && raw
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"+/".contains(&c))
                && b"AEIMQUYcgkosw048".contains(&raw.as_bytes()[42])
        })
}

impl Capture {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let c: Self = crate::strict_json::decode(bytes).map_err(|_| INVALID)?;
        if c.schema!=1 || c.captured_at==0 || !token(&c.system.version)
          || c.system.revision.as_deref().is_some_and(|s|!revision(s))
          || c.current.generation==Some(0)
          || c.user.as_ref().is_some_and(|r|r.generation.is_some())
          || c.old.as_ref().is_some_and(|old| !matches!((old.generation,c.current.generation),(Some(a),Some(b)) if 0<a && a<b))
          || c.store.len()>32768 {
            return Err(INVALID);
        }
        for (path, node) in &c.store {
            if name(path).is_none()
                || !nar_hash(&node.nar)
                || node.references.iter().collect::<BTreeSet<_>>().len() != node.references.len()
            {
                return Err(INVALID);
            }
        }
        let mut union = BTreeSet::new();
        for (scope, root) in c.roots() {
            if scope != Scope::User
                && !name(&root.root).is_some_and(|n| n.starts_with("nixos-system-"))
            {
                return Err(INVALID);
            }
            let mut seen = BTreeSet::new();
            let mut stack = vec![root.root.as_str()];
            while let Some(path) = stack.pop() {
                if seen.insert(path) {
                    let node = c.store.get(path).ok_or(GRAPH)?;
                    stack.extend(node.references.iter().map(String::as_str));
                }
            }
            for path in root.paths() {
                if !seen.remove(path) {
                    return Err(GRAPH);
                }
                union.insert(path);
            }
            if !seen.is_empty() {
                return Err(GRAPH);
            }
        }
        if union.len() != c.store.len() {
            return Err(GRAPH);
        }
        Ok(c)
    }
    pub fn roots(&self) -> impl Iterator<Item = (Scope, &Root)> {
        [
            (Scope::Current, Some(&self.current)),
            (Scope::Old, self.old.as_ref()),
            (Scope::User, self.user.as_ref()),
        ]
        .into_iter()
        .filter_map(|(scope, r)| r.map(|root| (scope, root)))
    }
}

impl Root {
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.requisites.split(' ')
    }
}
