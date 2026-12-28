//! An announced sequence is not a delivery. Only committed monitor receipts acknowledge work.
pub mod checkpoint;
pub mod space;
#[cfg(test)]
mod tests;
use super::queue::Index;
use crate::{digest::valid_digest, strict_json};
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub capacity: Option<space::Limits>,
    pub outbox: String,
    pub collector_key: String,
    pub collector_public: String,
    pub collector_timeout: u64,
    pub monitor_timeout: u64,
    pub delivery_timeout: u64,
}
impl Policy {
    pub fn valid(&self, interval: u64) -> bool {
        self.capacity
            .is_none_or(|c| c.reserve_bytes > 0 && c.horizon_seconds > 0)
            && self.monitor_timeout > interval
            && self.collector_timeout > 0
            && self.delivery_timeout > 0
            && [&self.outbox, &self.collector_key, &self.collector_public]
                .iter()
                .all(|s| s.starts_with('/'))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub sequence: u64,
    pub observed: u64,
    pub sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pulse {
    pub schema: u32,
    pub config: String,
    pub previous: String,
    pub number: u64,
    pub at: u64,
    pub planned: u64,
    pub service: String,
    pub floor: u64,
    pub item: Option<Item>,
}
impl Pulse {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        strict_json::decode(bytes)
    }
}

// One record for each *increase*, even when millions of numbers are announced.
#[derive(Default)]
pub struct Source {
    pub last: Option<Pulse>,
    pub items: Vec<(u64, Item)>,
    pub started: u64,
    announcements: Vec<(u64, u64)>,
}
impl Source {
    pub fn accept(
        &mut self,
        mut r: Pulse,
        config: &str,
        previous: &str,
        n: u64,
    ) -> Result<(), String> {
        if r.schema != 1
            || r.config != config
            || r.number != n
            || r.previous != previous
            || r.at == 0
            || r.planned > 999_999_999_999
            || r.service.is_empty()
        {
            return Err("invalid collector chain".into());
        }
        let prior = if let Some(p) = &self.last {
            if p.at > r.at || p.planned > r.planned || p.floor != r.floor || p.service != r.service
            {
                return Err("collector time, target or identity changed".into());
            }
            p.planned
        } else {
            if n != 1 || r.planned != 0 || r.item.is_some() {
                return Err("missing collector initialization".into());
            }
            self.started = r.at;
            0
        };
        if let Some(i) = r.item.take() {
            if i.sequence != self.stored() + 1
                || i.sequence > r.planned
                || !valid_digest(&i.sha256)
                || i.observed > r.at
                || i.observed <= self.items.last().map_or(r.floor, |(_, i)| i.observed)
            {
                return Err("invalid collector sequence or observation time".into());
            }
            self.items.push((n, i));
        }
        if r.planned > prior {
            self.announcements.push((r.planned, r.at));
        }
        self.last = Some(r);
        Ok(())
    }
    pub fn stored(&self) -> u64 {
        self.items.len() as u64
    }
    pub fn last(&self) -> Result<&Pulse, String> {
        self.last
            .as_ref()
            .ok_or_else(|| "collector not initialized".into())
    }
    pub fn reconcile(&self, q: &Index) -> Result<(), String> {
        if self.last()?.floor != q.progress.floor
            || q.highest() != q.progress.received
            || q.highest() > self.stored()
            || q.progress.through > q.highest()
        {
            return Err("collector and inbox positions disagree".into());
        }
        for n in 1..=q.highest() {
            let i = &self.items[(n - 1) as usize].1;
            if q.get(n)
                .is_none_or(|e| e.sha256 != i.sha256 || e.observed != i.observed)
            {
                return Err("collector and inbox observations disagree".into());
            }
        }
        Ok(())
    }
    fn overdue(&self, through: u64, now: u64, timeout: u64) -> bool {
        self.announcements
            .iter()
            .find(|(seq, _)| *seq > through)
            .is_some_and(|(_, t)| now.saturating_sub(*t) >= timeout)
    }
    pub fn assess(
        &self,
        p: &Policy,
        received: u64,
        confirmed: u64,
        tick: u64,
        now: u64,
    ) -> Result<Health, String> {
        let last = self.last()?;
        if now < last.at || now < tick || confirmed > received || received > self.stored() {
            return Err("invalid clock or delivery position".into());
        }
        let mut alerts = Vec::new();
        if now - last.at >= p.collector_timeout {
            alerts.push(Alert::CollectorStopped);
        }
        if now - tick.max(self.started) >= p.monitor_timeout {
            alerts.push(Alert::MonitorStopped);
        }
        if self.overdue(self.stored(), now, p.delivery_timeout) {
            alerts.push(Alert::SourceMissing);
        }
        if received < self.stored() && self.overdue(received, now, p.delivery_timeout) {
            alerts.push(Alert::Undelivered);
        }
        if confirmed < received && self.overdue(confirmed, now, p.delivery_timeout) {
            alerts.push(Alert::Unconfirmed);
        }
        Ok(Health {
            planned: last.planned,
            stored: self.stored(),
            received,
            confirmed,
            collector_at: last.at,
            monitor_at: tick,
            alerts,
        })
    }
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Alert {
    CollectorStopped,
    MonitorStopped,
    SourceMissing,
    Undelivered,
    Unconfirmed,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub planned: u64,
    pub stored: u64,
    pub received: u64,
    pub confirmed: u64,
    pub collector_at: u64,
    pub monitor_at: u64,
    pub alerts: Vec<Alert>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    pub schema: u32,
    pub config: String,
    pub number: u64,
    pub previous: String,
    pub at: u64,
    pub source_number: u64,
    pub source_head: String,
    pub receipt_number: u64,
    pub receipt_head: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capacity: Vec<space::Volume>,
    pub health: Health,
    pub raised: Vec<Alert>,
    pub recovered: Vec<Alert>,
}
impl Guard {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        strict_json::decode(bytes)
    }
    pub fn transitions(&mut self, prior: Option<&Self>) {
        let old = prior.map_or(&[][..], |p| p.health.alerts.as_slice());
        let next = &self.health.alerts;
        self.raised = next.iter().filter(|a| !old.contains(a)).copied().collect();
        self.recovered = old.iter().filter(|a| !next.contains(a)).copied().collect();
    }
}
