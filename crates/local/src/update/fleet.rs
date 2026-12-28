//! Spawn only our own executable. Each job has bounded output and a deadline.
use super::{bundle::Bundle, runner};
use concierge_core::update::{
    Failure,
    rescan::{fleet::Project, watch::Config},
};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

pub enum Mode {
    Status,
    Tick(Option<u64>),
    Guard(Option<u64>),
    Send(Option<u64>),
}

fn stores(p: &Project) -> Result<Vec<PathBuf>, String> {
    let path = Path::new(&p.config);
    if !path.is_absolute() || !Path::new(&p.anchor).is_absolute() {
        return Err("absolute paths required".into());
    }
    let input = Bundle::open(path.parent().ok_or("missing config parent")?)
        .map_err(|_| "invalid config directory")?;
    let bytes = input
        .read(
            path.file_name()
                .and_then(|s| s.to_str())
                .ok_or("invalid config path")?,
        )
        .map_err(|_| "cannot read project config")?;
    let config = Config::parse(&bytes)?;
    let mut roots = vec![&p.anchor, &config.database, &config.journal];
    if let Some(policy) = &config.delivery {
        roots.push(&policy.outbox);
    }
    roots
        .iter()
        .map(|s| {
            let path = Path::new(s);
            if !path.is_absolute()
                || (path.try_exists().map_err(|_| "cannot inspect store")?
                    && path.canonicalize().map_err(|_| "missing project store")? != path)
            {
                return Err("canonical absolute stores required".into());
            }
            Ok(path.to_owned())
        })
        .collect()
}

// Reserve valid stores before launch. Recheck an initially unavailable
// project on recovery, without making other projects wait on its I/O.
pub struct Stores(std::sync::Mutex<Vec<Option<Vec<PathBuf>>>>);
impl Stores {
    pub fn new(projects: &[Project]) -> Self {
        Self(std::sync::Mutex::new(
            projects.iter().map(|p| stores(p).ok()).collect(),
        ))
    }
    pub fn check(&self, index: usize, p: &Project) -> Result<(), String> {
        let paths = stores(p)?;
        let mut slots = self.0.lock().map_err(|_| "cannot verify project stores")?;
        if slots.iter().enumerate().any(|(i, slot)| {
            i != index
                && slot.as_ref().is_some_and(|other| {
                    paths
                        .iter()
                        .any(|x| other.iter().any(|y| x.starts_with(y) || y.starts_with(x)))
                })
        }) {
            return Err("overlapping project stores".into());
        }
        let slot = slots.get_mut(index).ok_or("unknown project")?;
        if slot.as_ref().is_some_and(|prior| prior != &paths) {
            return Err("project stores changed; restart fleet".into());
        }
        *slot = Some(paths);
        Ok(())
    }
}

pub fn worker(p: &Project, mode: &Mode, seconds: u64) -> Result<Value, String> {
    if !Path::new(&p.config).is_absolute() || !Path::new(&p.anchor).is_absolute() {
        return Err("absolute paths required".into());
    }
    let mut cmd = Command::new(std::env::current_exe().map_err(|_| "cannot locate CLI")?);
    cmd.arg(match mode {
        Mode::Status => "watch-status",
        Mode::Tick(_) => "watch-once",
        Mode::Guard(_) => "watch-guard",
        Mode::Send(_) => "collector-send",
    })
    .arg(&p.config)
    .arg(&p.anchor);
    if let Mode::Tick(Some(at)) | Mode::Guard(Some(at)) | Mode::Send(Some(at)) = mode {
        cmd.arg(at.to_string());
    }
    let out = runner::supervise(cmd, Duration::from_secs(seconds))?;
    match out.failure {
        Some(Failure::Timeout) => return Err("project timeout".into()),
        Some(Failure::OutputLimit) => return Err("worker output limit".into()),
        None => (),
    }
    if out.code != Some(0) {
        let msg = String::from_utf8_lossy(&out.stderr);
        return Err(msg
            .lines()
            .next()
            .unwrap_or("worker terminated")
            .trim_start_matches("osv-concierge: ")
            .chars()
            .take(300)
            .collect());
    }
    serde_json::from_slice(&out.stdout).map_err(|_| "invalid worker response".into())
}
