//! Apply layer operations to file identities, without creating a filesystem.
use super::{BAD, Result};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Path = Vec<u8>;

#[derive(Clone, Copy)]
pub(super) enum Node {
    Directory,
    Other,
    File(usize),
}

#[derive(Default)]
pub(super) struct Layer {
    pub entries: BTreeMap<Path, Node>,
    pub removed: Vec<Path>,
    pub opaque: Vec<Path>,
}

#[derive(Default)]
pub(super) struct Overlay(BTreeMap<Path, Node>);

impl Overlay {
    pub fn apply(&mut self, layer: Layer) -> Result<()> {
        // Whiteouts affect only lower layers, regardless of entry order.
        for dir in &layer.opaque {
            descendants(&mut self.0, dir);
        }
        for path in &layer.removed {
            self.0.remove(path);
            descendants(&mut self.0, path);
        }
        for (path, node) in layer.entries {
            self.ensure_ancestors(&path)?;
            if !matches!(node, Node::Directory) {
                descendants(&mut self.0, &path);
            }
            self.0.insert(path, node);
        }
        for path in layer.removed {
            self.ensure_ancestors(&path)?;
        }
        for dir in layer.opaque {
            self.ensure_ancestors(&dir)?;
            if self
                .0
                .get(&dir)
                .is_some_and(|node| !matches!(node, Node::Directory))
            {
                return Err(BAD);
            }
        }
        Ok(())
    }

    fn ensure_ancestors(&self, path: &[u8]) -> Result<()> {
        // The extractor never follows links into a different subtree. Refuse
        // paths that would require such an interpretation.
        for (i, byte) in path.iter().enumerate() {
            if *byte == b'/'
                && self
                    .0
                    .get(&path[..i])
                    .is_some_and(|n| !matches!(n, Node::Directory))
            {
                return Err(BAD);
            }
        }
        Ok(())
    }

    pub fn surviving(&self) -> BTreeSet<usize> {
        self.0
            .values()
            .filter_map(|node| match node {
                Node::File(index) => Some(*index),
                _ => None,
            })
            .collect()
    }
}

fn descendants(map: &mut BTreeMap<Path, Node>, path: &[u8]) {
    if path.is_empty() {
        map.clear();
        return;
    }
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    let children = map
        .range(prefix.clone()..)
        .take_while(|(key, _)| key.starts_with(&prefix))
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    for child in children {
        map.remove(&child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whiteouts_keep_reintroduced_files_and_surviving_links() {
        let node = |path: &[u8], id| (path.to_vec(), Node::File(id));
        let mut overlay = Overlay::default();
        overlay
            .apply(Layer {
                entries: [
                    node(b"app/live", 0),
                    node(b"app/replaced", 1),
                    node(b"opaque/old", 2),
                    node(b"app/linked", 3),
                    node(b"copy", 3),
                ]
                .into(),
                ..Layer::default()
            })
            .unwrap();
        overlay
            .apply(Layer {
                entries: [node(b"app/replaced", 4), node(b"opaque/new", 5)].into(),
                removed: vec![b"app/replaced".to_vec()],
                opaque: vec![b"opaque".to_vec()],
            })
            .unwrap();
        overlay
            .apply(Layer {
                removed: vec![b"app/linked".to_vec()],
                ..Layer::default()
            })
            .unwrap();
        assert_eq!(overlay.surviving(), [0, 3, 4, 5].into());
    }

    #[test]
    fn replacing_an_ancestor_discards_its_lower_children() {
        let mut overlay = Overlay::default();
        overlay
            .apply(Layer {
                entries: [(b"dir/file".to_vec(), Node::File(0))].into(),
                ..Layer::default()
            })
            .unwrap();
        overlay
            .apply(Layer {
                entries: [(b"dir".to_vec(), Node::Other)].into(),
                ..Layer::default()
            })
            .unwrap();
        assert!(overlay.surviving().is_empty());
    }
}
