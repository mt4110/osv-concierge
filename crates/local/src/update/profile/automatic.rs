//! Only this explicit preparation path may fetch public resources.
//! The active profile is the commit point for both DBs.
#[cfg(test)]
mod tests;

use super::{
    super::{
        check::{self, OFFLINE_DB_GUIDANCE, PreparedScan, setup_targets},
        scanner::Scanner,
    },
    Export, Freshness, Kind, Pin, Profile, download, load, locked_directory, now, save, save_file,
};
use concierge_core::digest::digest;
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, FileType},
    io::Errno,
};
use std::{env, path::Path};

#[derive(Default)]
pub struct Options {
    pub offline: bool,
    pub refresh: bool,
}

impl Options {
    fn validate(&self) -> Result<(), String> {
        if self.offline && self.refresh {
            return Err("--refresh と --offline は同時に使えません。".into());
        }
        Ok(())
    }

    fn fetch(&self, old: Option<&Pin>, time: u64) -> Result<bool, String> {
        if self.offline {
            return old.map(|_| false).ok_or_else(|| {
                format!("DB が未登録です。{OFFLINE_DB_GUIDANCE}\n登録後に osv-concierge setup --offline を再実行してください。")
            });
        }
        if self.refresh {
            return Ok(true);
        }
        match old.map(|p| p.export) {
            None => Ok(true),
            Some(None) => Ok(false),
            Some(Some(e)) => match e.at(time) {
                Freshness::Current { .. } => Ok(false),
                Freshness::Stale { .. } => Ok(true),
                _ => Err("端末の時計が DB の取得時刻より前です。時計を確認してください。".into()),
            },
        }
    }
}

pub fn prepare_project(
    path: &Path,
    options: Options,
    mut notify: impl FnMut(&str),
) -> Result<concierge_core::check::Check, String> {
    options.validate()?;
    let retry = if options.offline {
        "osv-concierge setup --offline"
    } else if options.refresh {
        "osv-concierge setup --refresh"
    } else {
        "osv-concierge setup"
    };
    let targets = setup_targets(path, retry, options.offline)?;
    let previous = load()?;
    let old = previous.as_ref();
    let time = now()?;
    let mut fetch = Vec::new();
    let mut retain = Vec::new();
    for target in targets {
        if options.fetch(old.and_then(|p| p.pin(target.kind)), time)? {
            fetch.push(target);
        } else {
            retain.push(target);
        }
    }
    if fetch.is_empty() {
        notify("登録済みの OSV DB を使い、公式 OSV-Scanner で照合します。");
        return check::project(path);
    }
    let mut scanner = Scanner::open(path)?;
    let mut profile = Profile {
        legacy: None,
        official: true,
        npm: old.and_then(|p| p.npm.clone()),
        cargo: old.and_then(|p| p.cargo.clone()),
    };
    let mut pending = Vec::new();
    let mut scans = Vec::new();
    for target in retain {
        let (bytes, hash) = profile.database(target.kind)?.ok_or("DB が未登録です。")?;
        let (_, scan) = scanner.scan(target.kind, target.file, &target.bytes, &bytes, true)?;
        scans.push(PreparedScan {
            kind: target.kind,
            lock_sha256: target.lock_sha256,
            database_sha256: hash.to_owned(),
            findings: scan.findings,
        });
    }
    for target in fetch {
        let kind = target.kind;
        notify(match kind {
            Kind::Next => "npm の OSV DB を取得し、確認用勧告で検査します。",
            Kind::Rust => "crates.io の OSV DB を取得し、確認用勧告で検査します。",
        });
        let (bytes, modified_at) = download::fetch(kind)?;
        let export = Export {
            modified_at,
            fetched_at: now()?,
        };
        let sha256 = digest(&bytes);
        let prior = profile.pin(kind);
        export.accept(
            prior.and_then(|p| p.export.map(|e| (e, p.sha256.as_str()))),
            &sha256,
        )?;
        let scan = scanner
            .scan(kind, target.file, &target.bytes, &bytes, true)?
            .1;
        scans.push(PreparedScan {
            kind,
            lock_sha256: target.lock_sha256,
            database_sha256: sha256.clone(),
            findings: scan.findings,
        });
        let (path, name) = destination(prior)?;
        let pin = Some(Pin {
            path,
            sha256,
            export: Some(export),
        });
        match kind {
            Kind::Next => profile.npm = pin,
            Kind::Rust => profile.cargo = pin,
        }
        pending.push((name, bytes));
    }
    {
        let dir = locked_directory(old)?;
        publish(&dir, old, &profile, &pending)?;
    }
    drop(pending);
    notify("設定を保存しました。検査した DB と依存が変わっていないか確認します。");
    check::project_reusing(path, scans, Some(Ok(scanner)))
}

// Alternate between two private names per managed feed. Never use a supplied path as a write target.
fn destination(old: Option<&Pin>) -> Result<(String, String), String> {
    let home = env::var("HOME").map_err(|_| super::INVALID)?;
    let base = Path::new(&home)
        .canonicalize()
        .map_err(|_| super::INVALID)?
        .join(".config/osv-concierge");
    let name = match old.filter(|p| p.export.is_some()) {
        Some(pin) => {
            let previous = Path::new(&pin.path)
                .strip_prefix(&base)
                .ok()
                .and_then(Path::to_str)
                .ok_or(super::INVALID)?;
            next_name(previous).ok_or(super::INVALID)?
        }
        None => format!(
            "osv-{:016x}-a.zip",
            getrandom::u64().map_err(|_| super::INVALID)?
        ),
    };
    let path = base
        .join(&name)
        .to_str()
        .filter(|s| super::absolute(s))
        .ok_or(super::INVALID)?
        .to_owned();
    Ok((path, name))
}

fn next_name(name: &str) -> Option<String> {
    let (key, slot) = name
        .strip_prefix("osv-")?
        .strip_suffix(".zip")?
        .split_once('-')?;
    if key.len() != 16 || !key.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let next = match slot {
        "a" => "b",
        "b" => "a",
        _ => return None,
    };
    Some(format!("osv-{key}-{next}.zip"))
}

fn publish(
    dir: &OwnedFd,
    old: Option<&Profile>,
    profile: &Profile,
    pending: &[(String, Vec<u8>)],
) -> Result<(), String> {
    let encoding = profile.encode();
    if Profile::decode(&encoding).as_ref() != Some(profile) || encoding.len() as u64 > super::LIMIT
    {
        return Err(super::INVALID.into());
    }
    for (i, (name, bytes)) in pending.iter().enumerate() {
        let sibling = next_name(name).ok_or(super::INVALID)?;
        let pins = old.into_iter().flat_map(|p| [&p.npm, &p.cargo]).flatten();
        let matches = |p: &Pin, n: &str| Path::new(&p.path).file_name() == Some(n.as_ref());
        if pins.clone().any(|p| matches(p, name)) || pending[..i].iter().any(|(n, _)| n == name) {
            return Err("DB の保存先が現在の設定と競合します。".into());
        }
        match fs::statat(dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {}
            Ok(stat)
                if super::trusted(&stat)
                    && stat.st_nlink == 1
                    && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                    && pins
                        .clone()
                        .any(|p| p.export.is_some() && matches(p, &sibling)) => {}
            _ => return Err("管理する DB の保存先が不正です。設定は変更していません。".into()),
        }
        save_file(dir, name, bytes)
            .map_err(|e| format!("DB を保存できません。空き容量・権限を確認してください ({e})"))?;
    }
    save(dir, &encoding).map_err(|e| format!("設定を保存できません ({e})"))
}
