//! Signed lifecycle state carried forward by the guard generation chain.
mod replacement;
use super::{Issue, Tool};
pub(super) use replacement::{Betterleaks, POLICY, Replacement, SIZE};
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, Issue>;
const INVALID: Issue = Issue::Error("invalid_lifecycle");
const ROLLBACK: Issue = Issue::Error("approval_rollback");
pub(super) const REVIEW_WINDOW: u64 = 30 * 86_400;

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Detector {
    Gitleaks,
    Trivy,
    Opengrep,
    Zizmor,
    Osv,
    Betterleaks,
}

impl Detector {
    const ALL: [Self; 6] = [
        Self::Gitleaks,
        Self::Trivy,
        Self::Opengrep,
        Self::Zizmor,
        Self::Osv,
        Self::Betterleaks,
    ];
    pub fn parse(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|d| d.name() == name)
            .ok_or(INVALID)
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Gitleaks => "gitleaks",
            Self::Trivy => "trivy",
            Self::Opengrep => "opengrep",
            Self::Zizmor => "zizmor",
            Self::Osv => "osv-scanner",
            Self::Betterleaks => "betterleaks",
        }
    }
}
impl From<Tool> for Detector {
    fn from(tool: Tool) -> Self {
        match tool {
            Tool::Secret => Self::Gitleaks,
            Tool::Docker => Self::Trivy,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stop {
    at: u64,
    reason: &'static str,
}

impl Stop {
    fn new(at: u64, reason: &str) -> Result<Self> {
        let reason = ["lts_eol", "upstream_eol", "security", "maintenance"]
            .into_iter()
            .find(|s| *s == reason)
            .ok_or(INVALID)?;
        if at == 0 {
            return Err(INVALID);
        }
        Ok(Self { at, reason })
    }
    fn issue(self) -> Issue {
        Issue::Missing(match self.reason {
            "lts_eol" | "upstream_eol" => "tool_support_ended",
            _ => "tool_retired",
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Lifecycle {
    stops: BTreeMap<Detector, Stop>,
    pub replacement: Option<Replacement>,
}
pub(super) enum Change<'a> {
    Stop {
        detector: Detector,
        reason: &'a str,
        at: Option<u64>,
    },
    Replace {
        support_end: Option<u64>,
    },
}

impl Lifecycle {
    pub fn check(&self, detector: Detector, now: u64) -> Result<()> {
        if let Some(stop) = self.stops.get(&detector)
            && now >= stop.at
        {
            return Err(stop.issue());
        }
        Ok(())
    }
    pub fn cutoff(&self, detector: Detector) -> Option<u64> {
        self.stops.get(&detector).map(|s| s.at)
    }
    pub fn notice(&self) -> Value {
        Value::Object(
            self.stops
                .iter()
                .map(|(d, s)| {
                    (
                        d.name().to_owned(),
                        json!({"stop_at":s.at,"reason":s.reason}),
                    )
                })
                .collect(),
        )
    }
    pub fn payload(&self) -> Option<Value> {
        (self!=&Self::default()).then(||json!({"stops":self.notice(),"replacement":self.replacement.map(Replacement::payload)}))
    }
    pub fn parse(value: Option<&Value>, issued: u64) -> Result<Self> {
        let Some(v) = value else {
            return Ok(Self::default());
        };
        let mut stops = BTreeMap::new();
        for (name, stop) in v["stops"].as_object().ok_or(INVALID)? {
            stops.insert(
                Detector::parse(name)?,
                Stop::new(
                    stop["stop_at"].as_u64().ok_or(INVALID)?,
                    stop["reason"].as_str().ok_or(INVALID)?,
                )?,
            );
        }
        let replacement = if v["replacement"].is_null() {
            None
        } else {
            Some(Replacement::parse(&v["replacement"], issued)?)
        };
        if replacement.is_some() && !stops.contains_key(&Detector::Gitleaks)
            || replacement.is_none() && stops.contains_key(&Detector::Betterleaks)
        {
            return Err(INVALID);
        }
        Ok(Self { stops, replacement })
    }
    pub fn change(&self, change: Change<'_>, now: u64) -> Result<Self> {
        let mut next = self.clone();
        match change {
            Change::Stop {
                detector,
                reason,
                at,
            } => {
                if detector == Detector::Betterleaks && self.replacement.is_none() {
                    return Err(INVALID);
                }
                next.stops
                    .insert(detector, Stop::new(at.unwrap_or(now), reason)?);
            }
            Change::Replace { support_end } => {
                if !self.stops.contains_key(&Detector::Gitleaks)
                    || self.stops.contains_key(&Detector::Betterleaks)
                {
                    return Err(INVALID);
                }
                next.replacement = Some(Replacement::new(now, support_end)?);
            }
        }
        next.follow(self, true, now)?;
        Ok(next)
    }
    pub fn follow(&self, old: &Self, changed: bool, issued: u64) -> Result<()> {
        if !changed {
            return if self == old { Ok(()) } else { Err(ROLLBACK) };
        }
        // An acknowledged stop cannot be cleared or postponed by a later
        // generation. Only a stricter cutoff can replace an existing one.
        for (detector, prior) in &old.stops {
            if self
                .stops
                .get(detector)
                .is_none_or(|next| next != prior && next.at >= prior.at)
            {
                return Err(ROLLBACK);
            }
        }
        let changes = self
            .stops
            .iter()
            .filter(|(d, s)| old.stops.get(d) != Some(*s))
            .count();
        match (changes, self.replacement, old.replacement) {
            (1, next, prior) if next == prior => Ok(()),
            (0, Some(next), prior)
                if Some(next) != prior
                    && next.checked == issued
                    && !self.stops.contains_key(&Detector::Betterleaks)
                    && old.stops.contains_key(&Detector::Gitleaks)
                    && prior.is_none_or(|p| {
                        next.checked > p.checked && next.keeps_support_limit(p)
                    }) =>
            {
                Ok(())
            }
            _ => Err(ROLLBACK),
        }
    }
}
