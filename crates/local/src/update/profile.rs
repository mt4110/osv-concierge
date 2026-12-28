//! User-owned scanner settings. Only explicit setup can change a database pin.
mod automatic;
mod download;
pub use automatic::{Options, prepare_project};
pub(super) mod engine;
use super::{
    bundle::{Bundle, DATABASE_LIMIT, open_dir},
    scanner::Scanner,
};
use crate::files::read_file;
use concierge_core::{
    check::freshness::{Export, Freshness},
    digest::{digest, valid_digest},
    release::Kind,
};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, FlockOperation, Mode, OFlags},
    io::Errno,
};
use serde_json::{Value, json};
use std::{
    env,
    fs::File,
    io::{self, Write},
    path::{Component, Path},
};

const NAME: &str = "scan.json";
const LIMIT: u64 = 32 * 1024;
const INVALID: &str = "~/.config/osv-concierge/scan.json の形式・所有者・権限を確認してください";

pub(crate) fn now() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| "端末の時計を確認してください。".into())
}

#[cfg(test)]
mod tests;

#[derive(PartialEq, Clone)]
struct Pin {
    path: String,
    sha256: String,
    export: Option<Export>,
}

#[derive(PartialEq, Clone)]
struct Legacy {
    image: String,
    socket: String,
    recipe: Option<String>,
}

#[derive(PartialEq, Clone, Default)]
pub struct Profile {
    // Only for exact decoding and concurrency checks on existing v1/v2 profiles.
    legacy: Option<Legacy>,
    official: bool,
    npm: Option<Pin>,
    cargo: Option<Pin>,
}

impl Profile {
    fn pin(&self, kind: Kind) -> Option<&Pin> {
        match kind {
            Kind::Next => self.npm.as_ref(),
            Kind::Rust => self.cargo.as_ref(),
        }
    }

    pub(crate) fn freshness(&self, kind: Kind, now: u64) -> Freshness {
        self.pin(kind)
            .and_then(|pin| pin.export)
            .map_or(Freshness::Unknown, |export| export.at(now))
    }

    /// Return exactly the bytes that were hashed, never a path to reopen.
    pub(super) fn database(&self, kind: Kind) -> Result<Option<(Vec<u8>, &str)>, String> {
        let Some(pin) = self.pin(kind) else {
            return Ok(None);
        };
        let recovery = if pin.export.is_some() {
            "公式 DB の再取得は対象のルートで osv-concierge setup --refresh を実行してください。"
        } else {
            "入手元と更新内容を確認し、手元の ZIP を setup --npm または --cargo で登録し直してください。"
        };
        let data = read_database(&pin.path).map_err(|e| format!("{e} {recovery}"))?;
        if digest(&data) != pin.sha256 {
            return Err(format!(
                "OSV DB の SHA-256 が設定と一致しません。{recovery}"
            ));
        }
        Ok(Some((data, &pin.sha256)))
    }

    /// Worktree guard never opens a DB placed under an excluded private-docs path.
    pub(crate) fn guard_database(&self, kind: Kind) -> Result<Option<(Vec<u8>, &str)>, String> {
        if self
            .pin(kind)
            .is_some_and(|pin| concierge_core::guard::paths::private(pin.path.as_bytes()))
        {
            return Err(INVALID.into());
        }
        self.database(kind)
    }

    pub(crate) fn same_database_pin(&self, current: &Self, kind: Kind) -> bool {
        self.pin(kind) == current.pin(kind)
    }

    fn encode(&self) -> Vec<u8> {
        let pin = |p: &Pin| {
            let mut v = json!({"path":p.path,"sha256":p.sha256});
            if let Some(t) = p.export {
                v["modified_at"] = json!(t.modified_at);
                v["fetched_at"] = json!(t.fetched_at);
            }
            v
        };
        let mut value = json!({
            "schema": if self.official { 4 } else { 3 }, "npm": self.npm.as_ref().map(pin), "cargo": self.cargo.as_ref().map(pin)
        });
        if let Some(old) = &self.legacy {
            let managed = old.recipe.is_some()
                || [&self.npm, &self.cargo]
                    .into_iter()
                    .flatten()
                    .any(|p| p.export.is_some());
            value["schema"] = json!(if managed { 2 } else { 1 });
            value["image"] = json!(old.image);
            value["socket"] = json!(old.socket);
            if let Some(recipe) = &old.recipe {
                value["recipe_sha256"] = json!(recipe);
            }
        } else {
            value["scanner"] = json!(if self.official {
                "osv-scanner"
            } else {
                "native"
            });
        }
        serde_json::to_vec_pretty(&value).expect("JSON value")
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let v: Value = serde_json::from_slice(bytes).ok()?;
        let pin = |p: &Value| {
            let path = p["path"].as_str()?;
            let sha256 = p["sha256"].as_str()?;
            let export = match (p.get("modified_at"), p.get("fetched_at")) {
                (None, None) => None,
                (Some(m), Some(f)) => {
                    let export = Export {
                        modified_at: m.as_u64()?,
                        fetched_at: f.as_u64()?,
                    };
                    if export.modified_at == 0 || export.modified_at > export.fetched_at {
                        return None;
                    }
                    Some(export)
                }
                _ => return None,
            };
            (absolute(path) && valid_digest(sha256)).then(|| Pin {
                path: path.into(),
                sha256: sha256.into(),
                export,
            })
        };
        let legacy = match v["schema"].as_u64()? {
            3 | 4 => None,
            1 | 2 => Some(Legacy {
                image: v["image"].as_str().filter(|s| valid_digest(s))?.into(),
                socket: v["socket"].as_str().filter(|s| absolute(s))?.into(),
                recipe: v["recipe_sha256"]
                    .as_str()
                    .filter(|s| valid_digest(s))
                    .map(str::to_owned),
            }),
            _ => return None,
        };
        let profile = Self {
            official: v["schema"] == 4,
            legacy,
            npm: pin(&v["npm"]),
            cargo: pin(&v["cargo"]),
        };
        // This is a generated file. Reject duplicate, missing and unknown fields too.
        ((profile.npm.is_some() || profile.cargo.is_some()) && profile.encode() == bytes)
            .then_some(profile)
    }
}

fn absolute(value: &str) -> bool {
    let path = Path::new(value);
    path.is_absolute()
        && path.file_name().is_some()
        && !value.chars().any(char::is_control)
        && !path.components().any(|c| c == Component::ParentDir)
}

fn read_database(path: &str) -> Result<Vec<u8>, String> {
    let read = || -> io::Result<_> {
        let mut dir = Bundle::open(Path::new("/"))?.0;
        // Only canonical absolute UTF-8 paths are stored. Refuse subsequent symlink swaps.
        let (parent, name) = path
            .rsplit_once('/')
            .ok_or_else(|| io::Error::other(INVALID))?;
        for part in parent.split('/').filter(|s| !s.is_empty()) {
            dir = open_dir(&dir, part)?;
        }
        Ok(read_file(&dir, name, DATABASE_LIMIT, "DB は 384 MiB までです")?.bytes)
    };
    read().map_err(|e| {
        format!("OSV DB を読めません。通常ファイルの場所と権限を確認してください ({e})")
    })
}

fn register(scanner: &mut Scanner, path: &Path, kind: Kind) -> Result<Pin, String> {
    let name = path.file_name().ok_or("DB ファイルを指定してください")?;
    // Resolve a relative parent once, without following a symlink at the file itself.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let path = parent
        .canonicalize()
        .map_err(|_| "DB の保存場所を確認してください")?
        .join(name);
    let path = path
        .to_str()
        .filter(|p| absolute(p))
        .ok_or("DB には有効な UTF-8 パスを指定してください")?;
    let data = read_database(path)?;
    scanner
        .probe(kind, &data)
        .map_err(|e| format!("DB の確認に失敗しました。設定は変更していません。{e}"))?;
    Ok(Pin {
        path: path.into(),
        sha256: digest(&data),
        export: None,
    })
}

pub fn setup(npm: Option<&Path>, cargo: Option<&Path>) -> Result<Profile, String> {
    if npm.is_none() && cargo.is_none() {
        return Err("npm または Cargo の OSV DB を指定してください".into());
    }
    let previous = load()?;
    let mut scanner = Scanner::open(&env::current_dir().map_err(|e| e.to_string())?)?;
    let npm = npm
        .map(|p| register(&mut scanner, p, Kind::Next))
        .transpose()?;
    let cargo = cargo
        .map(|p| register(&mut scanner, p, Kind::Rust))
        .transpose()?;
    let dir = locked_directory(previous.as_ref())?;
    let (old_npm, old_cargo) = previous.map(|p| (p.npm, p.cargo)).unwrap_or_default();
    let profile = Profile {
        legacy: None,
        official: true,
        npm: npm.or(old_npm),
        cargo: cargo.or(old_cargo),
    };
    save(&dir, &profile.encode()).map_err(|e| format!("設定を保存できません ({e})"))?;
    Ok(profile)
}

fn locked_directory(previous: Option<&Profile>) -> Result<OwnedFd, String> {
    let dir = directory(true)?.ok_or(INVALID)?;
    fs::flock(&dir, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "設定をロックできません。別の setup の完了後にやり直してください")?;
    if read(&dir)?.as_ref() != previous {
        return Err("設定が同時に変更されました。setup を再実行してください".into());
    }
    Ok(dir)
}

pub fn load() -> Result<Option<Profile>, String> {
    match directory(false)? {
        Some(dir) => read(&dir),
        None => Ok(None),
    }
}

fn trusted(stat: &fs::Stat) -> bool {
    stat.st_uid == rustix::process::geteuid().as_raw() && stat.st_mode & 0o022 == 0
}

fn directory(create: bool) -> Result<Option<OwnedFd>, String> {
    let home = env::var("HOME")
        .ok()
        .filter(|v| absolute(v))
        .ok_or("HOME にユーザー専用ディレクトリの絶対パスを設定してください")?;
    let mut dir = Bundle::open(Path::new(&home))
        .map_err(|_| "HOME の場所と権限を確認してください")?
        .0;
    for name in [".config", "osv-concierge"] {
        if !trusted(&fs::fstat(&dir).map_err(|_| INVALID)?) {
            return Err(INVALID.into());
        }
        if create {
            match fs::mkdirat(&dir, name, Mode::RWXU) {
                Ok(()) => fs::fsync(&dir).map_err(|_| INVALID)?,
                Err(Errno::EXIST) => {}
                Err(_) => return Err(INVALID.into()),
            }
        }
        dir = match open_dir(&dir, name) {
            Ok(child) => child,
            Err(e) if !create && e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(INVALID.into()),
        };
    }
    if !trusted(&fs::fstat(&dir).map_err(|_| INVALID)?) {
        return Err(INVALID.into());
    }
    Ok(Some(dir))
}

fn read(dir: &OwnedFd) -> Result<Option<Profile>, String> {
    match fs::statat(dir, NAME, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => return Ok(None),
        Ok(stat) if trusted(&stat) => {}
        _ => return Err(INVALID.into()),
    }
    let data = read_file(dir, NAME, LIMIT, INVALID).map_err(|_| INVALID)?;
    Profile::decode(&data.bytes)
        .map(Some)
        .ok_or_else(|| INVALID.into())
}

fn save(dir: &OwnedFd, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::other("設定の上限は 32 KiB です"));
    }
    save_file(dir, NAME, bytes)
}

fn save_file(dir: &OwnedFd, name: &str, bytes: &[u8]) -> io::Result<()> {
    let id = getrandom::u64().map_err(|_| io::Error::other("乱数を取得できません"))?;
    let tmp = format!(".scan-{id:016x}.tmp");
    let mut file = File::from(fs::openat(
        dir,
        tmp.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let mut publish = || -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::renameat(dir, tmp.as_str(), dir, name)?;
        Ok(())
    };
    if let Err(e) = publish() {
        let _ = fs::unlinkat(dir, tmp.as_str(), AtFlags::empty());
        return Err(e);
    }
    fs::fsync(dir)?;
    Ok(())
}
