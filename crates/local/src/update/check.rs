//! A project check reads known filenames only. Never source configuration from a checkout.
use super::{
    bundle::Bundle,
    profile::{self, Profile},
    scanner::Scanner,
};
use crate::git;
use concierge_core::{
    check::{Check, Gap, Lock, Problem, Scan, Staged},
    digest::digest,
    osv::Finding,
    release::Kind,
    update::{LockInventory, graph},
};
use rustix::fs::{self, AtFlags, FileType};
use std::{collections::BTreeSet, path::Path};

pub(super) struct Target {
    pub file: &'static str,
    pub kind: Kind,
    pub lock_sha256: String,
    pub bytes: Vec<u8>,
    pub inventory: LockInventory,
}

// Kept in memory for this setup only. Never trust a cached result by path.
pub(super) struct PreparedScan {
    pub kind: Kind,
    pub lock_sha256: String,
    pub database_sha256: String,
    pub findings: BTreeSet<Finding>,
}
impl PreparedScan {
    fn matches(&self, kind: Kind, lock: &str, db: &str) -> bool {
        self.kind == kind && self.lock_sha256 == lock && self.database_sha256 == db
    }
}

fn entry(dir: &Bundle, name: &str) -> Result<Option<FileType>, String> {
    match fs::statat(&dir.0, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(_) => Err(format!(
            "{name} の有無を確認できません。読み取り権限を確認してください。"
        )),
    }
}

/// Avoid asking for an npm lock when an alternate JS lock explains its absence.
pub fn guidance_gaps(gaps: &[Gap]) -> impl Iterator<Item = &Gap> {
    let alternate_js_lock = gaps.iter().any(|gap| {
        gap.reason == "unsupported_lock"
            && matches!(
                gap.file,
                "pnpm-lock.yaml" | "yarn.lock" | "bun.lock" | "bun.lockb"
            )
    });
    gaps.iter().filter(move |gap| {
        !(alternate_js_lock && gap.file == "package-lock.json" && gap.reason == "missing_lock")
    })
}

pub const OFFLINE_DB_GUIDANCE: &str = "DB が未登録なら、先に手元の ZIP を osv-concierge setup --npm ZIP または osv-concierge setup --cargo ZIP で登録してください。詳しくは osv-concierge help setup";

fn targets(
    dir: &Bundle,
    selected: Option<Kind>,
    gaps: &mut Vec<Gap>,
) -> Result<Vec<(&'static str, Kind)>, String> {
    let exists = |name| entry(dir, name).map(|e| e.is_some());
    let mut targets = Vec::new();
    if selected != Some(Kind::Rust) {
        match (exists("package-lock.json")?, exists("npm-shrinkwrap.json")?) {
            (true, true) => gaps.push(Gap {
                file: "npm-shrinkwrap.json",
                reason: "conflicting_npm_locks",
            }),
            (true, false) => targets.push(("package-lock.json", Kind::Next)),
            (false, true) => targets.push(("npm-shrinkwrap.json", Kind::Next)),
            (false, false) if exists("package.json")? => gaps.push(Gap {
                file: "package-lock.json",
                reason: "missing_lock",
            }),
            _ => {}
        }
    }
    if selected != Some(Kind::Next) {
        if exists("Cargo.lock")? {
            targets.push(("Cargo.lock", Kind::Rust));
        } else if exists("Cargo.toml")? {
            gaps.push(Gap {
                file: "Cargo.lock",
                reason: "missing_lock",
            });
        }
    }
    if selected.is_none() {
        let go_mod = entry(dir, "go.mod")?;
        let go_sum = entry(dir, "go.sum")?;
        for (file, ty) in [("go.mod", go_mod), ("go.sum", go_sum)] {
            if ty.is_some_and(|t| t != FileType::RegularFile) {
                return Err(format!("{file} はリンクでない通常ファイルにしてください。"));
            }
        }
        if let Some(file) = go_mod.map(|_| "go.mod").or(go_sum.map(|_| "go.sum")) {
            gaps.push(Gap {
                file,
                reason: "unsupported_lock",
            });
        }
        for file in ["pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"] {
            if exists(file)? {
                gaps.push(Gap {
                    file,
                    reason: "unsupported_lock",
                });
            }
        }
    }
    Ok(targets)
}

impl Target {
    fn read(dir: &Bundle, file: &'static str, kind: Kind) -> Result<Self, String> {
        let bytes = dir.read(file).map_err(|_| {
            format!("{file} は16 MiB以下のリンクでない通常ファイルにしてください。")
        })?;
        let inventory = LockInventory::read_public(kind, &bytes).map_err(|e| {
            if unsupported(&e) {
                e
            } else {
                format!(
                    "{file} を読み取れません。osv-concierge check で形式を確認してください。({e})"
                )
            }
        })?;
        Ok(Self {
            file,
            kind,
            lock_sha256: digest(&bytes),
            bytes,
            inventory,
        })
    }
}

// Validate the intended scope before fetching anything.
pub(super) fn setup_targets(
    path: &Path,
    retry: &str,
    offline: bool,
) -> Result<Vec<Target>, String> {
    let location = || {
        let folder = "package-lock.json、npm-shrinkwrap.json または Cargo.lock があるフォルダ";
        if offline {
            format!(
                "{folder}に移動してください。サブフォルダは探索しません。\n{OFFLINE_DB_GUIDANCE}\n準備できたら対象フォルダで {retry} を実行してください。"
            )
        } else {
            format!("{folder}に移動して {retry} を実行してください。サブフォルダは探索しません。")
        }
    };
    let dir =
        Bundle::open(path).map_err(|_| format!("指定したフォルダを開けません。{}", location()))?;
    let mut kinds = Vec::new();
    let mut gaps = Vec::new();
    let mut reasons = Vec::new();
    for (file, kind) in targets(&dir, None, &mut gaps)? {
        let target = match Target::read(&dir, file, kind) {
            Ok(target) => target,
            Err(reason) if unsupported(&reason) => {
                reasons.push(format!("{file} は対応範囲外です。"));
                continue;
            }
            Err(reason) => return Err(reason),
        };
        if target.inventory.packages() > 0 {
            kinds.push(target);
        } else {
            reasons.push(format!("{file} に検査する依存がありません。使用中の依存が記録されたロックを確認してください。"));
        }
    }
    if kinds.is_empty() {
        for gap in guidance_gaps(&gaps) {
            reasons.push(match gap.reason {
                "conflicting_npm_locks" => "package-lock.json と npm-shrinkwrap.json が同じフォルダにあります。使用する npm ロックを確認してください。".into(),
                "missing_lock" => format!("{} が見つかりません。", gap.file),
                _ => format!("{} は未対応のロック形式です。", gap.file),
            });
        }
        if reasons.is_empty() || guidance_gaps(&gaps).any(|gap| gap.reason == "missing_lock") {
            reasons.push(location());
        }
        return Err(format!(
            "検査する依存を特定できません。\n{}",
            reasons.join("\n")
        ));
    }
    Ok(kinds)
}

pub(super) fn review_target(path: &Path, selected: Option<Kind>) -> Result<Target, String> {
    let dir = Bundle::open(path).map_err(|_| "プロジェクトのルートを指定してください。")?;
    let mut gaps = Vec::new();
    let available = targets(&dir, selected, &mut gaps)?;
    let choices = available
        .iter()
        .map(|&(_, kind)| match kind {
            Kind::Next => "--kind next",
            Kind::Rust => "--kind rust",
        })
        .collect::<Vec<_>>();
    if !gaps.is_empty() {
        let reasons = gaps
            .iter()
            .map(|gap| match gap.reason {
                "conflicting_npm_locks" => {
                    "package-lock.json と npm-shrinkwrap.json が同居しています".to_owned()
                }
                "missing_lock" => format!("{} が見つかりません", gap.file),
                _ => format!("{} は未対応です", gap.file),
            })
            .collect::<Vec<_>>()
            .join("、");
        let hint = if choices.is_empty() {
            "osv-concierge check で検査範囲を確認してください。".into()
        } else {
            format!(
                "対象を限定するには {} を指定してください。",
                choices.join(" または ")
            )
        };
        return Err(format!("検査できない範囲があります。{reasons}。{hint}"));
    }
    let (file, kind) = match available.as_slice() {
        [target] => *target,
        [] => {
            let expected = match selected {
                Some(Kind::Next) => "package-lock.json または npm-shrinkwrap.json",
                Some(Kind::Rust) => "Cargo.lock",
                None => "package-lock.json・npm-shrinkwrap.json の一方、または Cargo.lock",
            };
            return Err(format!(
                "対象のロックがありません。{expected} があるフォルダを指定してください。"
            ));
        }
        _ => {
            return Err(format!(
                "対象のロックを1つ選んでください。{} を指定します。",
                choices.join(" または ")
            ));
        }
    };
    let target = Target::read(&dir, file, kind)?;
    if target.inventory.packages() == 0 {
        return Err(format!("{file} に検査できる依存がありません。"));
    }
    Ok(target)
}

pub fn project(path: &Path) -> Result<Check, String> {
    project_reusing(path, Vec::new(), None)
}

pub(super) fn project_reusing(
    path: &Path,
    mut prepared: Vec<PreparedScan>,
    mut scanner: Option<Result<Scanner, String>>,
) -> Result<Check, String> {
    let dir = Bundle::open(path).map_err(
        |_| "指定したフォルダを開けません。実在するプロジェクトのルートを指定してください。",
    )?;
    let mut result = Check {
        locks: Vec::new(),
        gaps: Vec::new(),
        errors: Vec::new(),
        staged: Staged::NotGitRoot,
    };
    if let Some(marker) = entry(&dir, ".git")? {
        // Never let the caller's alternate repository/index silently change the scope.
        let redirected = [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        ]
        .iter()
        .any(|v| std::env::var_os(v).is_some());
        let inspect = if redirected {
            Err(
                "Git の参照先を変更する環境変数を外して再実行してください。フック内では pre-commit を使います。",
            )
        } else if !matches!(marker, FileType::RegularFile | FileType::Directory) {
            Err(".git の形式を確認してください。")
        } else {
            git::inspect(path).map_err(|_| "ステージ済みの npm 差分を読めません。Git と osv-concierge pre-commit の出力を確認してください。")
        };
        result.staged = match inspect {
            Ok(report) => Staged::from(&report),
            Err(reason) => {
                result.errors.push(Problem {
                    scope: "Git",
                    reason: reason.into(),
                });
                Staged::Failed
            }
        };
    }

    let planned = targets(&dir, None, &mut result.gaps)?;
    if planned.is_empty() {
        return Ok(result);
    }
    let settings = profile::load();
    if let Err(reason) = &settings {
        result.errors.push(Problem {
            scope: "setup",
            reason: reason.clone(),
        });
    }
    for &(file, kind) in &planned {
        let bytes = match dir.read(file) {
            Ok(bytes) => bytes,
            Err(_) => {
                result.errors.push(Problem {
                    scope: file,
                    reason: "16 MiB 以下の、リンクでない通常ファイルを指定してください。".into(),
                });
                continue;
            }
        };
        let inventory = match LockInventory::read_public(kind, &bytes) {
            Ok(inv) => inv,
            Err(reason) if unsupported(&reason) => {
                result.gaps.push(Gap {
                    file,
                    reason: "unsupported_lock",
                });
                continue;
            }
            Err(reason) => {
                let hint = match kind {
                    Kind::Next => {
                        "npm v2/v3・公開レジストリの取得元と integrity を確認してください。"
                    }
                    Kind::Rust => {
                        "Cargo.lock v3/v4・crates.io の取得元と checksum を確認してください。"
                    }
                };
                result.errors.push(Problem {
                    scope: file,
                    reason: format!("{hint} ({reason})"),
                });
                continue;
            }
        };
        let lock_sha256 = digest(&bytes);
        let packages = inventory.packages();
        let install_scripts = inventory.install_scripts;
        let osv = match run(
            settings.as_ref().ok(),
            Target {
                file,
                kind,
                bytes,
                inventory,
                lock_sha256: lock_sha256.clone(),
            },
            &mut prepared,
            &mut scanner,
            path,
        ) {
            Ok(scan) => scan,
            Err(reason) if let Some(reason) = crate::guard::stopped_osv(&reason) => {
                Scan::Unavailable { reason }
            }
            Err(reason) => {
                result.errors.push(Problem {
                    scope: file,
                    reason,
                });
                Scan::Failed
            }
        };
        result.locks.push(Lock {
            file,
            lock_sha256,
            packages,
            install_scripts,
            osv,
        });
    }
    // A clean first scan may be out of date by the time the second one ends.
    if result.decision() == concierge_core::check::Decision::Clear {
        let verified = (|| {
            let original = settings
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .ok_or(CHANGED)?;
            let current = profile::load()?.ok_or(CHANGED)?;
            if current != *original {
                return Err(CHANGED.to_owned());
            }
            verify_locks(
                path,
                None,
                &result
                    .locks
                    .iter()
                    .map(|lock| (lock.file, lock.lock_sha256.as_str()))
                    .collect::<Vec<_>>(),
            )?;
            scanner
                .as_ref()
                .and_then(|s| s.as_ref().ok())
                .ok_or(CHANGED)?
                .verify_executable()?;
            let end = profile::now()?;
            for (lock, (_, kind)) in result.locks.iter_mut().zip(planned) {
                if let Scan::Checked { freshness, .. } = &mut lock.osv {
                    *freshness = current.freshness(kind, end);
                }
            }
            Ok::<_, String>(())
        })();
        if let Err(reason) = verified {
            result.errors.push(Problem {
                scope: "check",
                reason,
            });
        }
    }
    Ok(result)
}

const CHANGED: &str =
    "検査中に依存の対象または設定が変わりました。対象を確認し、再検査してください。";

/// Compare the full selected scope, including newly added locks and missing siblings.
pub(super) fn verify_locks(
    path: &Path,
    selected: Option<Kind>,
    expected: &[(&str, &str)],
) -> Result<(), String> {
    let dir = Bundle::open(path).map_err(|_| CHANGED)?;
    let mut gaps = Vec::new();
    let current = targets(&dir, selected, &mut gaps)?;
    if !gaps.is_empty()
        || current.len() != expected.len()
        || current
            .iter()
            .zip(expected)
            .any(|((name, _), (file, sha))| {
                name != file || !dir.read(name).is_ok_and(|bytes| digest(&bytes) == *sha)
            })
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn run(
    settings: Option<&Option<Profile>>,
    target: Target,
    prepared: &mut Vec<PreparedScan>,
    scanner: &mut Option<Result<Scanner, String>>,
    dir: &Path,
) -> Result<Scan, String> {
    let Target {
        file,
        kind,
        bytes,
        inventory,
        lock_sha256,
    } = target;
    if inventory.packages() == 0 {
        return Ok(Scan::Empty);
    }
    let Some(config) = settings else {
        return Ok(Scan::Failed);
    };
    crate::guard::osv_allowed()?;
    let Some(config) = config else {
        return Ok(Scan::NotConfigured);
    };
    let Some((db, hash)) = config.database(kind)? else {
        return Ok(Scan::NotConfigured);
    };
    let scanner = scanner
        .get_or_insert_with(|| Scanner::open(dir))
        .as_mut()
        .map_err(|e| e.clone())?;
    scanner.verify_executable()?;
    let findings = match prepared
        .iter()
        .position(|scan| scan.matches(kind, &lock_sha256, hash))
    {
        Some(i) => prepared.swap_remove(i).findings,
        None => scanner.scan(kind, file, &bytes, &db, true)?.1.findings,
    };
    Ok(Scan::Checked {
        scanner: scanner.version.clone(),
        freshness: config.freshness(kind, profile::now()?),
        database_sha256: hash.into(),
        origins: graph::origins(&bytes, kind, &findings),
        findings,
    })
}

pub(crate) fn unsupported(reason: &str) -> bool {
    matches!(
        reason,
        "unsupported Cargo source"
            | "ambiguous Cargo source"
            | "workspaces are unsupported"
            | "workspace links and aliased dependencies are unsupported"
            | "unsupported npm source"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_result_must_still_cover_the_selected_locks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let lock = root.join("Cargo.lock");
        let sha = digest(b"before");
        let expected = [("Cargo.lock", sha.as_str())];
        std::fs::write(&lock, b"before").unwrap();
        assert!(verify_locks(root, None, &expected).is_ok());
        std::fs::write(root.join("package.json"), b"{}").unwrap();
        assert!(verify_locks(root, None, &expected).is_err());
        assert!(verify_locks(root, Some(Kind::Rust), &expected).is_ok());
        std::fs::write(&lock, b"after").unwrap();
        assert!(verify_locks(root, Some(Kind::Rust), &expected).is_err());
    }

    #[test]
    fn setup_results_are_bound_to_both_inputs_and_the_ecosystem() {
        let scan = PreparedScan {
            kind: Kind::Next,
            lock_sha256: digest(b"lock"),
            database_sha256: digest(b"database"),
            findings: BTreeSet::new(),
        };
        let lock = &scan.lock_sha256;
        let db = &scan.database_sha256;
        assert!(scan.matches(Kind::Next, lock, db));
        assert!(!scan.matches(Kind::Rust, lock, db));
        assert!(!scan.matches(Kind::Next, &digest(b"edited"), db));
        assert!(!scan.matches(Kind::Next, lock, &digest(b"refreshed")));
    }
}
