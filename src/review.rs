//! One update decision for the current project. Keep the complete evidence in JSON.
use crate::daily::label;
use concierge_core::{digest::valid_digest, release::Kind};
use concierge_local::{ReviewOptions, review_project};
use serde_json::Value;
use std::{
    io::{self, Write},
    path::Path,
};

pub fn run(args: &[String]) -> Result<u8, String> {
    const INVALID: &str = "使い方  osv-concierge review [DIR] [--package NAME] [--kind next|rust] [--json]  詳細は osv-concierge help review";
    let mut opts = ReviewOptions::default();
    let (mut dir, mut json) = (None, false);
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .ok_or(INVALID)
        };
        match arg {
            "--json" if !json => json = true,
            "--kind" if opts.kind.is_none() => {
                opts.kind = Some(match value()? {
                    "next" => Kind::Next,
                    "rust" => Kind::Rust,
                    _ => return Err(INVALID.into()),
                })
            }
            "--package" if opts.package.is_none() => opts.package = Some(value()?),
            "--test" if opts.test.is_none() => opts.test = Some(value()?),
            "--socket" if opts.socket.is_none() => opts.socket = Some(value()?),
            "--start" if opts.start.is_none() => opts.start = Some(value()?),
            "--test-image" if opts.image.is_none() => {
                let id = value()?;
                if !valid_digest(id) {
                    return Err("--test-image には sha256: から始まる完全なイメージ ID を指定してください。".into());
                }
                opts.image = Some(id);
            }
            "--npm-cache" if opts.npm_cache.is_none() => opts.npm_cache = Some(Path::new(value()?)),
            other if !other.starts_with('-') && !other.is_empty() && dir.is_none() => {
                dir = Some(other)
            }
            _ => return Err(INVALID.into()),
        }
    }
    let result = review_project(Path::new(dir.unwrap_or(".")), opts, |s| {
        if !json {
            eprintln!("{s}")
        }
    })?;
    let code = decision_code(&result)?;
    if json {
        crate::json::emit(&result)?;
    } else {
        display(&mut io::stdout().lock(), &result).map_err(|e| e.to_string())?;
    }
    Ok(code)
}

fn decision_code(result: &Value) -> Result<u8, String> {
    match result["decision"].as_str() {
        Some("hold") => Ok(4),
        Some("recommend" | "clear") => Ok(0),
        _ => Err("更新候補の判定結果を確認できません。".into()),
    }
}

fn display(out: &mut impl Write, v: &Value) -> io::Result<()> {
    let field = |key: &str| v[key].as_str().unwrap_or("");
    let verdict = match field("decision") {
        "recommend" => "採用を推薦",
        "clear" => "検出なし",
        _ => "保留",
    };
    let count = v["findings"].as_array().map_or(0, Vec::len);
    writeln!(out, "{verdict}  {}", field("reason"))?;
    writeln!(out, "検査範囲  {}", field("lock_file"))?;
    writeln!(
        out,
        "検査した依存 {}組  OSV 勧告 {}件",
        v["packages"], count
    )?;
    let pick = &v["selected"];
    let skipped = v["skipped"].as_array().filter(|items| !items.is_empty());
    let selected_count = pick["target"]["advisories"].as_array().map_or(0, Vec::len);
    for item in skipped
        .into_iter()
        .flatten()
        .filter(|item| {
            pick.is_null()
                || (item["package"] != pick["target"]["name"]
                    && item["advisories"]
                        .as_u64()
                        .is_some_and(|n| n as usize >= selected_count))
        })
        .take(5)
    {
        writeln!(
            out,
            "見送り  {}  勧告{}件  {}",
            label(item["package"].as_str().unwrap_or("")),
            item["advisories"],
            item["reason"].as_str().unwrap_or("")
        )?;
    }
    if !pick.is_null() {
        let t = &pick["target"];
        writeln!(
            out,
            "更新案  {}  {} → {}  勧告 {}件 → {}件（候補で残る件数）",
            label(t["name"].as_str().unwrap_or("")),
            label(t["current"].as_str().unwrap_or("")),
            label(pick["version"].as_str().unwrap_or("")),
            count,
            pick["remaining"]
        )?;
        writeln!(
            out,
            "対象  {}",
            t["advisories"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(label)
                .take(10)
                .collect::<Vec<_>>()
                .join(", ")
        )?;
    }
    let eval = &v["evaluation"];
    if let Some(scope) = eval["test_scope"].as_str() {
        let scope_type = match v["test_scope_kind"].as_str() {
            Some("typecheck") => "型検査",
            Some("build") => "ビルド",
            Some("test") => "テスト",
            _ => "プロジェクト指定スクリプト",
        };
        writeln!(out, "試験範囲（{scope_type}）  {scope}")?;
    }
    let mut cache_diagnostic = false;
    for (name, t) in ["基準版", "候補"]
        .into_iter()
        .zip(eval["test_diagnostics"].as_array().into_iter().flatten())
    {
        let status = match t["reason"].as_str().unwrap_or("") {
            "passed" => "成功",
            "missing_offline_dependency" => {
                cache_diagnostic = true;
                "オフラインの依存キャッシュ不足"
            }
            "next_swc_unavailable_offline" => {
                cache_diagnostic = true;
                "Linux 用 SWC がキャッシュにありません"
            }
            "npm_script_failed" => "npm スクリプト失敗",
            "tests_failed" => "テスト失敗",
            "cargo_process_killed" => {
                "コンパイルまたは試験が強制停止されました。Docker の空きメモリを確認してください。"
            }
            "cargo_test_command_failed" => "Cargo のビルドまたは試験に失敗",
            "isolation_setup_failed" => "外部通信の遮断とローカル TCP を確認できません",
            "docker_test_start_failed" => {
                "隔離テストを開始できません。Docker の状態を確認してください。"
            }
            "installed_version_mismatch" => "インストールされた依存の版が一致しません",
            "npm_install_failed" => "オフラインの npm ci に失敗",
            "timeout" => "制限時間を超えました",
            "output_limit" => "出力上限を超えました",
            s => s,
        };
        let counts = &t["counts"];
        let counted = counts["groups"].as_u64().is_some_and(|n| n > 0);
        write!(out, "  {name}")?;
        if !counted || t["reason"] != "passed" {
            write!(out, "  {status}")?;
        }
        if counted {
            write!(
                out,
                "  成功 {}件・失敗 {}件・除外 {}件",
                counts["passed"], counts["failed"], counts["ignored"]
            )?;
        }
        writeln!(out)?;
    }
    if let Some(missing) = v["missing_archives"].as_array().filter(|a| !a.is_empty()) {
        writeln!(out, "必須アーカイブの不足または破損（最大10件）")?;
        for package in missing.iter().filter_map(Value::as_str) {
            writeln!(out, "  {}", label(package))?;
        }
    }
    if pick.is_null() {
        for a in v["attempts"].as_array().into_iter().flatten().take(3) {
            writeln!(
                out,
                "  {}@{}  {}",
                label(a["package"].as_str().unwrap_or("")),
                label(a["to"].as_str().unwrap_or("")),
                a["reason"].as_str().unwrap_or("")
            )?;
        }
    }
    if field("decision") == "hold" {
        if cache_diagnostic || (pick.is_null() && skipped.is_some()) {
            match field("kind") {
                "next" => writeln!(
                    out,
                    "キャッシュが不足している場合は、Linux 用の依存も含む保存先を指定します。\n  osv-concierge review --npm-cache DIR"
                )?,
                "rust" => writeln!(
                    out,
                    "キャッシュが不足している場合は、必要な版の索引とアーカイブを確認します。\n  保存先  $CARGO_HOME/registry（既定 ~/.cargo/registry）"
                )?,
                _ => {}
            }
        }
        writeln!(
            out,
            "変更は適用していません。手順は osv-concierge help review"
        )?;
    } else if count > 0 {
        writeln!(
            out,
            "変更は適用していません。対象を選び直すには osv-concierge review --package NAME"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unrecognized_review_decisions_never_clear() {
        for result in [json!({}), json!({"decision":"unknown"})] {
            assert!(decision_code(&result).is_err());
        }
    }

    #[test]
    fn render_counts_once_and_keep_any_failure_visible() {
        let counts = json!({"groups": 1, "passed": 3, "failed": 0, "ignored": 1});
        let mut output = Vec::new();
        display(
            &mut output,
            &json!({
                "decision":"hold", "packages":1,
                "evaluation":{"test_diagnostics":[
                    {"reason":"passed","counts":counts},
                    {"reason":"timeout","counts":counts}
                ]}
            }),
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("基準版  成功 3件・失敗 0件・除外 1件"));
        assert!(text.contains("候補  制限時間を超えました  成功 3件"));
    }
}
