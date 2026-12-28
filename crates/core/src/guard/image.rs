//! Independent OS and application decisions for the same saved image.
use super::{Action, Check, Decision, Finding, Key, Outcome, Plan};
use alloc::{string::String, vec::Vec};
use serde::Serialize;

#[derive(Serialize)]
pub struct Identity {
    pub archive_sha256: String,
    pub config_sha256: String,
    pub platform: &'static str,
}

#[derive(Serialize)]
pub struct Database {
    pub sha256: String,
    pub updated_at: u64,
    pub expires_at: u64,
}

#[derive(Serialize, Eq, Ord, PartialEq, PartialOrd)]
pub struct Advisory {
    pub id: String,
    pub package: String,
    pub installed: String,
    pub fixed: Option<String>,
    pub severity: &'static str,
}

#[derive(Serialize)]
pub struct Inventory {
    pub family: &'static str,
    pub version: String,
    pub packages: usize,
    pub advisories: Vec<Advisory>,
}

#[derive(Serialize)]
pub struct Application {
    pub evidence: &'static str,
    pub packages: usize,
    pub advisories: Vec<ApplicationAdvisory>,
}

#[derive(Serialize, Eq, Ord, PartialEq, PartialOrd)]
pub struct ApplicationAdvisory {
    #[serde(flatten)]
    pub advisory: Advisory,
    /// Stable within one inventory. Paths are kept inside the adapter.
    pub occurrence: usize,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum User {
    Root,
    NumericNonRoot,
    NameOnly,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Healthcheck {
    Unspecified,
    Disabled,
    Configured,
}

#[derive(Serialize)]
pub struct Configuration {
    pub user: User,
    pub healthcheck: Healthcheck,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretSource {
    RuntimeConfiguration,
    BuildHistory,
    Filesystem,
}

#[derive(Serialize)]
pub struct SecretFinding {
    pub rule: String,
    pub source: SecretSource,
    pub layer: Option<usize>,
    pub occurrence: usize,
    pub line: u32,
}

#[derive(Default, Serialize)]
pub struct Secrets {
    pub scanned: usize,
    pub skipped: usize,
    pub findings: Vec<SecretFinding>,
}

#[derive(Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub decision: Decision,
    pub image: Option<Identity>,
    pub database: Option<Database>,
    pub inventory: Option<Inventory>,
    pub application: Option<Application>,
    pub configuration: Option<Configuration>,
    pub metadata_secrets: Option<Secrets>,
    pub final_secrets: Option<Secrets>,
    pub historical_secrets: Option<Secrets>,
    pub scanner: &'static str,
    pub unchecked: [&'static str; 4],
}

pub struct Checks {
    pub os: Scan<Inventory>,
    pub app: Scan<Application>,
    pub configuration: Scan<Configuration>,
    pub metadata: Scan<Secrets>,
    pub final_state: Scan<Secrets>,
    pub historical: Scan<Secrets>,
}

pub enum Scan<T> {
    Scanned(T, Option<&'static str>),
    Missing(&'static str),
    Failed(&'static str),
}

impl<T> Scan<T> {
    pub fn with_gap(self, gap: &'static str) -> Self {
        match self {
            Self::Scanned(inventory, _) => Self::Scanned(inventory, Some(gap)),
            other => other,
        }
    }

    pub(super) fn into_parts(
        self,
        findings: impl FnOnce(&T) -> Vec<Finding>,
    ) -> (Option<T>, Outcome) {
        match self {
            Self::Scanned(inventory, None) => {
                let hits = findings(&inventory);
                (Some(inventory), Outcome::Checked(hits))
            }
            Self::Scanned(inventory, Some(gap)) => {
                let hits = findings(&inventory);
                (Some(inventory), Outcome::Incomplete(hits, gap))
            }
            Self::Missing(reason) => (None, Outcome::Missing(reason)),
            Self::Failed(reason) => (None, Outcome::Failed(reason)),
        }
    }
}

fn finding(advisory: &Advisory) -> Finding {
    Finding {
        rule: advisory.id.clone(),
        action: Action::Review,
        line: None,
        copied_at: None,
    }
}

pub fn assess(
    input: [u8; 32],
    image: Option<Identity>,
    database: Option<Database>,
    checks: Checks,
) -> Report {
    let (inventory, os) = checks
        .os
        .into_parts(|inv| inv.advisories.iter().map(finding).collect());
    let (application, app) = checks.app.into_parts(|inv| {
        inv.advisories
            .iter()
            .map(|a| finding(&a.advisory))
            .collect()
    });
    let (configuration, config) = checks.configuration.into_parts(|cfg| {
        matches!(cfg.user, User::Root)
            .then(|| Finding {
                rule: "image-default-root".into(),
                action: Action::Review,
                line: None,
                copied_at: None,
            })
            .into_iter()
            .collect()
    });
    let hits = |s: &Secrets| {
        s.findings
            .iter()
            .map(|hit| Finding::secret(hit.rule.clone(), hit.line, None))
            .collect()
    };
    let (metadata_secrets, metadata) = checks.metadata.into_parts(hits);
    let (final_secrets, final_state) = checks.final_state.into_parts(hits);
    let (historical_secrets, historical) = checks.historical.into_parts(hits);
    let mut plan = Plan::default();
    let results = [
        (Check::ImageOs, "trivy-0.77.0-image-os-v1", os),
        (
            Check::ImageApplication,
            "trivy-0.77.0-image-npm-installed-v1",
            app,
        ),
        (Check::ImageConfiguration, "image-user-v1", config),
        (
            Check::ImageMetadataSecrets,
            "gitleaks-8.30.1-image-metadata-v1",
            metadata,
        ),
        (
            Check::ImageFinalSecrets,
            "gitleaks-8.30.1-image-text-v1",
            final_state,
        ),
        (
            Check::ImageHistoricalSecrets,
            "gitleaks-8.30.1-image-text-v1",
            historical,
        ),
    ]
    .into_iter()
    .map(|(check, policy, outcome)| {
        let key = Key {
            file: 1,
            check,
            input,
            policy,
        };
        plan.insert(key.clone())
            .expect("one requirement per image check");
        (key, outcome)
    })
    .collect();
    Report {
        decision: plan.decide_for("image", results, Vec::new()),
        image,
        database,
        inventory,
        application,
        configuration,
        metadata_secrets,
        final_secrets,
        historical_secrets,
        scanner: "trivy/0.77.0",
        unchecked: [
            "unidentified_application_dependencies",
            "runtime_overrides",
            "embedded_or_encoded_secrets",
            "unshipped_build_stages",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::Coverage;
    use alloc::vec;

    fn checks(os: Scan<Inventory>, app: Scan<Application>) -> Checks {
        Checks {
            os,
            app,
            configuration: Scan::Missing("no_config"),
            metadata: Scan::Missing("no_metadata"),
            final_state: Scan::Missing("no_files"),
            historical: Scan::Missing("no_layers"),
        }
    }

    fn application() -> Application {
        Application {
            evidence: "npm_installed_manifest",
            packages: 1,
            advisories: vec![ApplicationAdvisory {
                advisory: Advisory {
                    id: "CVE-2026-1234".into(),
                    package: "example".into(),
                    installed: "1.0.0".into(),
                    fixed: None,
                    severity: "HIGH",
                },
                occurrence: 1,
            }],
        }
    }

    #[test]
    fn app_evidence_survives_missing_or_failed_os_and_stale_db() {
        let report = assess(
            [1; 32],
            None,
            None,
            checks(Scan::Missing("no_os"), Scan::Scanned(application(), None)),
        );
        assert_eq!(report.decision.coverage, Coverage::Partial);
        assert_eq!(report.decision.exit_code, 3);
        assert_eq!(report.decision.items[0].gap, Some("no_os"));
        assert_eq!(report.decision.items[1].findings.len(), 1);
        let report = assess(
            [1; 32],
            None,
            None,
            checks(
                Scan::Failed("broken_os"),
                Scan::Scanned(application(), Some("stale")),
            ),
        );
        assert_eq!(report.decision.exit_code, 2);
        assert_eq!(report.decision.items[1].findings.len(), 1);
        assert_eq!(report.decision.items[1].gap, Some("stale"));
    }
}
