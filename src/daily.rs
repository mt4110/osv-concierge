//! The small, human-facing path. Existing automation commands keep their JSON.
mod display;
pub(super) use display::label;

use crate::json;
use concierge_core::check::{Check, Decision};
use concierge_local::{check, profile};
use serde::Serialize;
use std::{
    io::{self, IsTerminal, Write},
    path::Path,
};

#[derive(Serialize)]
struct Output<'a> {
    schema: u8,
    decision: Decision,
    #[serde(flatten)]
    check: &'a Check,
}

pub(super) fn check(args: &[String]) -> Result<u8, String> {
    let (mut dir, mut json) = (None, false);
    for arg in args {
        match arg.as_str() {
            "--json" if !json => json = true,
            path if !path.starts_with('-') && !path.is_empty() && dir.is_none() => dir = Some(path),
            _ => return Err("使い方  osv-concierge check [DIR] [--json]".into()),
        }
    }
    inspect(Path::new(dir.unwrap_or(".")), json)
}

fn inspect(dir: &Path, json: bool) -> Result<u8, String> {
    if !json && io::stderr().is_terminal() {
        eprintln!("依存を確認中です。登録済みの OSV DB がある場合はローカルで照合します。");
    }
    finish(check::project(dir)?, json)
}

fn finish(check: Check, json: bool) -> Result<u8, String> {
    let decision = check.decision();
    if json {
        json::emit(&Output {
            schema: 2,
            decision,
            check: &check,
        })?;
    } else {
        display::write(&mut io::stdout().lock(), &check, decision)
            .map_err(|err| err.to_string())?;
    }
    Ok(match decision {
        Decision::Clear => 0,
        Decision::Error => 2,
        Decision::Review => 3,
        Decision::Incomplete => 4,
    })
}

pub(super) fn setup(args: &[String]) -> Result<u8, String> {
    if args.iter().any(|arg| arg == "--guard") {
        return crate::guard::setup(args);
    }
    const USAGE: &str = "使い方  osv-concierge setup [DIR] [--refresh | --offline] [--json]\n手元の ZIP を登録する場合などは osv-concierge help setup を確認してください。";
    let mut options = profile::Options::default();
    let (mut npm, mut cargo, mut dir, mut json) = (None, None, None, false);
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        let mut value = || {
            iter.next()
                .filter(|v| !v.starts_with('-') && !v.is_empty())
                .ok_or(USAGE)
        };
        match arg {
            "--npm" if npm.is_none() => npm = Some(Path::new(value()?)),
            "--cargo" if cargo.is_none() => cargo = Some(Path::new(value()?)),
            "--image" | "--socket" | "--rebuild" | "--start" => return Err("setup に Docker は不要です。隔離テストには osv-concierge review、用意した候補には review-update を使ってください。".into()),
            "--offline" if !options.offline => options.offline = true,
            "--refresh" if !options.refresh => options.refresh = true,
            "--json" if !json => json = true,
            path if !path.starts_with('-') && !path.is_empty() && dir.is_none() => dir = Some(path),
            _ => return Err(USAGE.into()),
        }
    }
    if npm.is_none() && cargo.is_none() {
        let path = Path::new(dir.unwrap_or("."));
        let result = profile::prepare_project(path, options, |line| {
            if !json {
                eprintln!("{line}");
            }
        })?;
        return finish(result, json);
    }
    if json || dir.is_some() || options.refresh {
        return Err(USAGE.into());
    }
    let kinds = match (npm, cargo) {
        (Some(_), Some(_)) => "npm と Cargo",
        (Some(_), None) => "npm",
        (None, Some(_)) => "Cargo",
        _ => return Err(USAGE.into()),
    };
    if io::stderr().is_terminal() {
        eprintln!("{kinds} の DB を確認中です。確認が終わってから設定を保存します。");
    }
    profile::setup(npm, cargo)?;
    writeln!(
        io::stdout().lock(),
        "{kinds} の確認用勧告を検出し、DB の SHA-256 を固定しました。\n設定先  ~/.config/osv-concierge/scan.json\n次はプロジェクトのルートで osv-concierge を実行してください。"
    ).map_err(|e| e.to_string())?;
    Ok(0)
}
