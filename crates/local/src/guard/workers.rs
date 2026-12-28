//! Run independent tasks against one frozen input set. Plan verifies the
//! returned keys and reports any missing worker result as an execution error.
use concierge_core::guard::{Key, Outcome};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

pub(super) fn collect(
    tasks: &[&Key],
    inspect: impl Fn(&Key) -> Outcome + Sync,
) -> Vec<(Key, Outcome)> {
    let next = AtomicUsize::new(0);
    let count = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(6)
        .min(tasks.len());
    let worker = || {
        let mut done = Vec::new();
        while let Some(&key) = tasks.get(next.fetch_add(1, Ordering::Relaxed)) {
            done.push((key.clone(), inspect(key)));
        }
        done
    };
    thread::scope(|scope| {
        let helpers: Vec<_> = (1..count)
            .filter_map(|_| thread::Builder::new().spawn_scoped(scope, worker).ok())
            .collect();
        let mut done = worker();
        for helper in helpers {
            if let Ok(batch) = helper.join() {
                done.extend(batch)
            }
        }
        done
    })
}
