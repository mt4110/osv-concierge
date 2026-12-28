//! Estimate depletion from sustained changes in available filesystem bytes.
//! A change of device, geometry or recovered space begins a new baseline.
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub reserve_bytes: u64,
    pub horizon_seconds: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            reserve_bytes: 512 * 1024 * 1024,
            horizon_seconds: 86400,
        }
    }
}
#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Normal,
    Forecast,
    Low,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub device: u64,
    pub stores: Vec<Store>,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub reserve_bytes: u64,
    pub at: u64,
    pub baseline_at: u64,
    pub baseline_bytes: u64,
    pub declines: u64,
    pub seconds_to_reserve: Option<u64>,
    pub seconds_to_empty: Option<u64>,
    pub level: Level,
    pub changed: bool,
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Store {
    Database,
    Journal,
    Anchor,
    Outbox,
}
impl Limits {
    pub fn assess(
        self,
        device: u64,
        stores: Vec<Store>,
        total: u64,
        free: u64,
        now: u64,
        previous: Option<&Volume>,
    ) -> Volume {
        let prior =
            previous.filter(|v| v.device == device && v.total_bytes == total && v.stores == stores);
        let mut v = Volume {
            device,
            stores,
            total_bytes: total,
            available_bytes: free,
            reserve_bytes: self.reserve_bytes,
            at: now,
            baseline_at: now,
            baseline_bytes: free,
            declines: 0,
            seconds_to_reserve: None,
            seconds_to_empty: None,
            level: Level::Normal,
            changed: false,
        };
        if let Some(old) = prior
            && old.at <= now
            && free <= old.available_bytes
            && now.saturating_sub(old.at) <= 86400
        {
            v.baseline_at = old.baseline_at;
            v.baseline_bytes = old.baseline_bytes;
            v.declines = old
                .declines
                .saturating_add(u64::from(now > old.at && free < old.available_bytes));
            let elapsed = now.saturating_sub(v.baseline_at);
            let consumed = v.baseline_bytes.saturating_sub(free);
            if elapsed >= 300 && v.declines >= 2 && consumed > 0 {
                let eta = |bytes: u64| {
                    u64::try_from(
                        (u128::from(bytes) * u128::from(elapsed)).div_ceil(u128::from(consumed)),
                    )
                    .ok()
                };
                v.seconds_to_reserve = eta(free.saturating_sub(self.reserve_bytes));
                v.seconds_to_empty = eta(free);
                if v.seconds_to_reserve
                    .is_some_and(|t| t <= self.horizon_seconds)
                {
                    v.level = Level::Forecast;
                }
            }
        }
        if free <= self.reserve_bytes {
            v.level = Level::Low;
            v.seconds_to_reserve = Some(0);
        }
        if free == 0 {
            v.seconds_to_empty = Some(0);
        }
        v.changed = prior.map_or(Level::Normal, |old| old.level) != v.level;
        v
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn forecast_requires_a_trend_and_resets_on_recovery() {
        let l = Limits {
            reserve_bytes: 100,
            horizon_seconds: 600,
        };
        let sample = |t, b, prior| l.assess(1, Vec::new(), 1000, b, t, prior);
        let a = sample(10, 1000, None);
        let b = sample(160, 850, Some(&a));
        assert_eq!(b.seconds_to_empty, None);
        let c = sample(310, 700, Some(&b));
        assert_eq!(c.level, Level::Forecast);
        assert_eq!(c.seconds_to_empty, Some(700));
        assert_eq!(c.seconds_to_reserve, Some(600));
        assert!(c.changed);
        let d = sample(410, 600, Some(&c));
        assert!(!d.changed);
        let e = sample(910, 100, Some(&d));
        assert_eq!(e.level, Level::Low);
        let f = sample(920, 900, Some(&e));
        assert!(f.changed);
        assert_eq!(f.seconds_to_reserve, None);
        assert_eq!(f.level, Level::Normal);
        assert_eq!(sample(930, 0, None).seconds_to_empty, Some(0));
        assert_eq!(
            l.assess(2, Vec::new(), 1000, 600, 510, Some(&c)).declines,
            0
        );
    }
    #[test]
    fn no_prediction_on_flat_or_short_series() {
        let limits = Limits::default();
        let mut prior = None;
        for t in 0..10 {
            let v = limits.assess(1, Vec::new(), u64::MAX, u64::MAX - t, t, prior.as_ref());
            assert_eq!(v.seconds_to_empty, None);
            prior = Some(v);
        }
        let a = limits.assess(
            1,
            Vec::new(),
            u64::MAX,
            u64::MAX - 9,
            999999,
            prior.as_ref(),
        );
        assert_eq!(a.declines, 0);
    }
}
