//! Coverage, freshness and rollback transitions for one service.
use super::{Case, Event, Evidence, Status, valid_digest};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

pub(super) fn assess(
    case: &Case,
    evidence: &BTreeMap<String, Evidence>,
) -> Result<(Vec<Event>, Status, bool), String> {
    let mut history = Vec::new();
    let mut previously_fixed = false;
    let mut last = None;
    let mut status = Status::Unknown;
    for o in &case.observations {
        if o.at > case.as_of
            || last.is_some_and(|t| t >= o.at)
            || !o
                .running
                .iter()
                .all(|i| valid_digest(&i.digest) && !i.instance.trim().is_empty())
        {
            return Err("invalid observation order, timestamp or digest".into());
        }
        last = Some(o.at);
        let (mut affected, mut verified, mut unverified) = (0, 0, 0);
        let mut instances = BTreeSet::new();
        for i in &o.running {
            if !instances.insert(&i.instance) {
                return Err("duplicate instance".into());
            }
            let digest = &i.digest;
            match evidence.get(digest) {
                Some(Evidence::Affected) => affected += 1,
                Some(Evidence::Verified) => verified += 1,
                _ => unverified += 1,
            }
        }
        let coverage_complete = o.complete && o.expected > 0 && o.running.len() == o.expected;
        status = if affected > 0 {
            if previously_fixed {
                Status::Reopened
            } else {
                Status::Pending
            }
        } else if !coverage_complete || unverified > 0 {
            Status::Unknown
        } else {
            previously_fixed = true;
            Status::Fixed
        };
        history.push(Event {
            at: o.at,
            status,
            affected,
            verified,
            unverified,
            coverage_complete,
        });
    }
    let observation_fresh = last.is_some_and(|t| case.as_of - t <= case.max_age);
    if !observation_fresh {
        status = Status::Unknown;
    }

    Ok((history, status, observation_fresh))
}
