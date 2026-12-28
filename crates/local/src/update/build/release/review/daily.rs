//! No plan files, project commands or network during discovery. Docker is
//! reached only after a candidate has cleared the targeted advisories.
use super::super::remediation::lock_name;
use super::{
    Backend, Engine, Kind, Scanner, WorkspaceRunner, cargo, evaluate, files::Source, npm,
    validate_script,
};
use crate::update::{check, profile};
use concierge_core::{
    check::freshness::Freshness,
    digest::digest,
    read_json,
    update::{
        Capture, LockScan,
        daily::{Target, ranked},
    },
};
use serde_json::{Value, json};
use std::{
    cell::OnceCell,
    collections::BTreeMap,
    env,
    path::{Path, PathBuf},
};

const NO_DB: &str =
    "対象の OSV DB がありません。プロジェクトのルートで osv-concierge setup を実行してください。";
const LIMIT: usize = 12;
const CHANGED: &str = "検査中に入力が変わりました。osv-concierge review を再実行してください。";

#[derive(Default)]
pub struct ReviewOptions<'a> {
    pub kind: Option<Kind>,
    pub package: Option<&'a str>,
    pub test: Option<&'a str>,
    pub image: Option<&'a str>,
    pub socket: Option<&'a str>,
    pub start: Option<&'a str>,
    pub npm_cache: Option<&'a Path>,
}

struct Proposal {
    target: Target,
    version: String,
    lock: Vec<u8>,
}

pub(super) fn cache_path(path: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = path {
        return Ok(p.to_path_buf());
    }
    let p = ["npm_config_cache", "NPM_CONFIG_CACHE"]
        .into_iter()
        .find_map(env::var_os)
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".npm")))
        .filter(|p| p.is_absolute())
        .ok_or("npm のキャッシュには絶対パスを指定してください。")?;
    Ok(p)
}

fn script(manifest: &[u8], requested: Option<&str>) -> Result<String, String> {
    let doc = read_json(manifest)?;
    let scripts = &doc["scripts"];
    let exists = |key: &str| scripts[key].as_str().is_some_and(|s| !s.trim().is_empty());
    let name = match requested {
        Some(s) => s,
        None => ["test", "verify", "typecheck", "build"]
            .into_iter()
            .find(|s| exists(s))
            .ok_or("package.json のテスト名を --test SCRIPT で指定してください。")?,
    };
    validate_script(name)?;
    if !exists(name) {
        return Err("指定したスクリプトが package.json にありません。".into());
    }
    Ok(name.into())
}

fn proposals(
    kind: Kind,
    source: &Source,
    targets: &[Target],
    cache: &Path,
    skipped: &mut Vec<Value>,
) -> Vec<Proposal> {
    let lock = &source.files[lock_name(kind)].bytes;
    let mut proposals = Vec::new();
    let mut remaining = 3 * concierge_core::MAX_INPUT;
    for t in targets.iter().take(8) {
        if proposals.len() == LIMIT {
            break;
        }
        let generate = || {
            t.validate(kind, lock)?;
            match kind {
                Kind::Rust => cargo::candidates(lock, &t.name, &t.current),
                Kind::Next => npm::candidates(
                    cache,
                    &source.files["package.json"].bytes,
                    lock,
                    &t.name,
                    &t.current,
                ),
            }
        };
        let mut skip = |reason: String| {
            skipped.push(json!({"package":t.name,"advisories":t.advisories.len(),"reason":reason}))
        };
        match generate() {
            Err(reason) => skip(reason),
            Ok(list) if list.is_empty() => {
                skip("同じ依存構成を保てる互換版がキャッシュにありません。".into())
            }
            Ok(list) => {
                for (version, bytes) in list {
                    if proposals.len() == LIMIT {
                        break;
                    }
                    if bytes.len() as u64 > remaining {
                        skip("候補の合計容量上限に達しました。".into());
                        break;
                    }
                    if let Err(reason) = t.validate_change(kind, lock, &bytes, &version) {
                        skip(reason);
                        continue;
                    }
                    remaining -= bytes.len() as u64;
                    proposals.push(Proposal {
                        target: t.clone(),
                        version,
                        lock: bytes,
                    });
                }
            }
        }
    }
    proposals
}

// Scan the real lock of each proposal in rank order until one is eligible.
fn select(
    before: &LockScan,
    proposals: Vec<Proposal>,
    attempts: &mut Vec<Value>,
    mut scan: impl FnMut(&[u8]) -> Result<(Capture, LockScan), String>,
) -> Result<Option<(Proposal, Capture, LockScan)>, String> {
    for p in proposals {
        let (raw, after) = scan(&p.lock)?;
        let reason = p.target.ineligible(before, &after);
        let eligible = reason.is_none();
        attempts.push(json!({"package":p.target.name,"from":p.target.current,"to":p.version,
            "lock_sha256":digest(&p.lock),"remaining":after.findings.len(),"reason":reason,"selected":eligible}));
        if eligible {
            return Ok(Some((p, raw, after)));
        }
    }
    Ok(None)
}

fn hold(mut out: Value, reason: &str) -> Value {
    out["decision"] = json!("hold");
    out["reason"] = json!(reason);
    out
}

pub fn review_project(
    dir: &Path,
    opts: ReviewOptions<'_>,
    mut notify: impl FnMut(&str),
) -> Result<Value, String> {
    let engine = Engine::parse(opts.socket, opts.start)?;
    // This must precede even the lockfile-only inspection.
    super::files::check_source_root(dir)
        .map_err(|_| "非公開文書の保管場所では更新試験を実行できません。")?;
    let target = check::review_target(dir, opts.kind)?;
    let kind = target.kind;
    if kind == Kind::Rust && (opts.npm_cache.is_some() || opts.test.is_some()) {
        return Err(
            "Rust は全ターゲットを検証します。--npm-cache と --test は npm 専用です。".into(),
        );
    }
    if let Err(reason) = crate::guard::osv_allowed() {
        if crate::guard::stopped_osv(reason).is_some() {
            let mut result = json!({"schema":1,"kind":kind,"lock_file":target.file,"lock_sha256":target.lock_sha256,
                "database_sha256":null,"scanner":null,"freshness":null,"packages":target.inventory.packages(),
                "findings":[],"attempts":[],"skipped":[],"selected":null,"evaluation":null});
            result["gap"] = json!(reason);
            return Ok(hold(
                result,
                "署名付き承認により OSV-Scanner が利用停止中です。依存を再検査できるまで採用は保留します。",
            ));
        }
        return Err(reason.into());
    }
    let settings = profile::load()?.ok_or(NO_DB)?;
    let (db, hash) = settings.database(kind)?.ok_or(NO_DB)?;
    let started = profile::now()?;
    let freshness = settings.freshness(kind, started);
    notify("登録済みの OSV DB でロックファイルを検査しています。");
    let mut scanner = Scanner::open(dir)?;
    let (raw_before, before) = scanner.scan(kind, target.file, &target.bytes, &db, true)?;
    let mut out = json!({"schema":1,"kind":kind,"lock_file":target.file,"lock_sha256":target.lock_sha256,"database_sha256":hash,
        "scanner":scanner.version,"freshness":freshness,"packages":before.packages,"findings":before.findings,
        "attempts":[],"skipped":[],"selected":null,"evaluation":null});
    if !matches!(freshness, Freshness::Current { .. }) {
        return Ok(hold(
            out,
            "DB の鮮度を確認できません。osv-concierge setup --refresh で公式 DB を更新してください。",
        ));
    }
    // Both success paths use the same end-of-run evidence. A clean baseline
    // skips Docker but still needs a current DB and the same selected lock.
    let still_current = |scanner: &Scanner, out: &mut Value| -> Result<bool, String> {
        let current = profile::load()?.ok_or(NO_DB)?;
        if current != settings
            || current.database(kind)?.is_none_or(|(_, pin)| pin != hash)
            || check::verify_locks(dir, opts.kind, &[(target.file, &target.lock_sha256)]).is_err()
        {
            return Ok(false);
        }
        scanner.verify_executable()?;
        let end = profile::now()?;
        let freshness = current.freshness(kind, end);
        out["freshness"] = json!(freshness);
        Ok(end >= started && matches!(freshness, Freshness::Current { .. }))
    };
    if before.findings.is_empty() {
        if !still_current(&scanner, &mut out)? {
            return Ok(hold(out, CHANGED));
        }
        out["decision"] = json!("clear");
        out["reason"] = json!("対象のロックファイルに既知の勧告はありません。");
        return Ok(out);
    }
    let targets = ranked(&before.findings, opts.package);
    if targets.is_empty() {
        return Ok(hold(out, "指定したパッケージの勧告が見つかりません。"));
    }
    if target.file != lock_name(kind) {
        return Ok(hold(
            out,
            "npm の候補生成には package.json と package-lock.json が必要です。",
        ));
    }
    let source = match Source::read(dir, kind) {
        Ok(s) => s,
        Err(e) => {
            let reason = match (kind, e.as_str()) {
                (Kind::Next, "manifest and lockfile required") => {
                    "npm の候補生成には package.json と package-lock.json が必要です。"
                }
                (Kind::Rust, "manifest and lockfile required") => {
                    "Cargo の候補生成には Cargo.toml と Cargo.lock が必要です。"
                }
                (_, "cannot snapshot files: private source directory") => {
                    "非公開文書の保管場所があります。非公開文書を除いた点検済みの作業コピーで試してください。"
                }
                (_, "cannot snapshot files: unsafe input name") => {
                    "秘密情報を含む可能性のあるファイルがあります。.env や .npmrc などを含まない作業コピーで実行してください。"
                }
                _ => return Err(e),
            };
            return Ok(hold(out, reason));
        }
    };
    if source.lock != target.lock_sha256 {
        return Err(CHANGED.into());
    }
    out["source_sha256"] = json!(source.hash);
    let cache = if kind == Kind::Next {
        cache_path(opts.npm_cache)?
    } else {
        PathBuf::new()
    };
    let mut skipped = Vec::new();
    notify("ローカルキャッシュから更新候補を作り、同じ DB で再検査しています。");
    let candidates = proposals(kind, &source, &targets, &cache, &mut skipped);
    let mut attempts = Vec::new();
    let selected = select(&before, candidates, &mut attempts, |lock| {
        scanner.scan(kind, target.file, lock, &db, true)
    })?;
    out["skipped"] = json!(skipped);
    out["attempts"] = json!(attempts);
    let Some((p, raw_after, after)) = selected else {
        return Ok(hold(
            out,
            "検証に進める候補がありません。依存の版指定と手元のキャッシュを確認してください。",
        ));
    };
    let name = if kind == Kind::Next {
        "candidate.json"
    } else {
        "candidate.lock"
    };
    let plan = json!({"schema":1,"package":p.target.name,"advisory":p.target.advisories[0],"candidates":[name]});
    out["selected"] = json!({"target":p.target,"version":p.version,"lock_sha256":digest(&p.lock),
        "remaining":after.findings.len()});
    let test = if kind == Kind::Next {
        match script(&source.files["package.json"].bytes, opts.test) {
            Ok(test) => Some(test),
            Err(e) => return Ok(hold(out, &e)),
        }
    } else {
        None
    };
    out["test_scope_kind"] = json!(match test.as_deref() {
        Some("typecheck") => "typecheck",
        Some("build") => "build",
        Some("test") | None => "test",
        _ => "script",
    });
    notify("候補を1件に絞りました。ローカル Docker で基準版と候補を隔離テストします。");
    let (image, socket) = match engine.test_image(kind, opts.image) {
        Ok(pair) => pair,
        Err(reason) => return Ok(hold(out, &reason)),
    };
    let backend = match kind {
        Kind::Rust => Backend::Rust {
            image: &image,
            sandbox: OnceCell::new(),
        },
        Kind::Next => Backend::Npm {
            image: &image,
            cache: &cache,
            sandbox: OnceCell::new(),
        },
    };
    let runner = WorkspaceRunner {
        engine: Engine::Socket(&socket),
        backend,
        kind,
        project: dir,
        source: &source,
        test: test.as_deref(),
        tests: Vec::new(),
        scanner: &mut scanner,
        scans: BTreeMap::from([
            (format!("{hash}:{}", source.lock), raw_before),
            (format!("{hash}:{}", digest(&p.lock)), raw_after),
        ]),
    };
    let (result, ok) = evaluate(
        runner,
        &serde_json::to_vec(&plan).map_err(|e| e.to_string())?,
        &db,
        |requested| {
            if requested == name {
                Ok(p.lock.clone())
            } else {
                Err("unknown candidate".into())
            }
        },
    )?;
    if kind == Kind::Next
        && result["test_diagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|t| t["reason"] == "missing_offline_dependency")
        && let Ok(missing) = npm::missing(&cache, &source.files[lock_name(kind)].bytes)
    {
        out["missing_archives"] = json!(missing);
    }
    if result["reason"] == "source_changed" {
        return Ok(hold(out, CHANGED));
    }
    out["evaluation"] = result;
    if !ok {
        return Ok(hold(out, "隔離テストまたは再検査を通過できませんでした。"));
    }
    if Source::read(dir, kind)?.hash != source.hash || !still_current(&scanner, &mut out)? {
        out["evaluation"] = Value::Null;
        return Ok(hold(out, CHANGED));
    }
    out["decision"] = json!("recommend");
    out["reason"] =
        json!("対象依存の勧告が解消し、新規検出はなく、両版の隔離テストに合格しました。");
    Ok(out)
}

#[cfg(test)]
mod tests;
