//! Keep guard provisioning completely separate from the OSV download path.
use concierge_local::guard::setup::{self, Request};
use serde_json::Value;
use std::{
    io::{self, Write},
    path::Path,
};

pub(crate) fn run(args: &[String]) -> Result<u8, String> {
    let mut options = Request::default();
    let (mut json, mut guard) = (false, false);
    let mut it = args.iter().map(String::as_str);
    let usage = || crate::help::invalid(&["setup".to_owned()]);
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .filter(|s| !s.starts_with('-') && !s.is_empty())
                .ok_or_else(usage)
        };
        match flag {
            "--guard" if !guard => guard = true,
            "--accept" if !options.accept => options.accept = true,
            "--json" if !json => json = true,
            "--from" if options.from.is_none() => options.from = Some(Path::new(value()?)),
            "--trust" if options.trust.is_none() => options.trust = Some(value()?),
            _ => return Err(usage()),
        }
    }
    if !guard {
        return Err(usage());
    }
    let report = setup::run(options);
    if json {
        crate::json::emit(&report.value)?
    } else {
        display(&mut io::stdout().lock(), &report.value)
            .map_err(|_| "案内を表示できませんでした")?
    }
    Ok(report.code)
}

fn guidance(code: &str) -> &str {
    match code {
        "approval_required" | "bundle_missing" => {
            "署名付き一式は一般配布前です。信頼できる提供元から、この OS・CPU 用の一式を受け取ってください。\n本体の隣に guard-bundle があれば osv-concierge setup --guard --accept。別の場所なら --from DIR を追加します。\nソースからビルドした場合は、別経路で確認した初回の照合値を --trust sha256:… で指定します。"
        }
        "legacy_approval" => {
            "従来の手動設定があります。署名付き一式に切り替えるには setup --guard --accept を使います。"
        }
        "guard_trust_required" => {
            "初回だけ、別経路で確認した基準を --trust sha256:… で指定してください。配布フォルダ内の値は使いません。"
        }
        "guard_trust_mismatch" => {
            "最初の一式が信頼した基準と一致しません。正しい配布元と開始世代を確認してください。"
        }
        "approval_changed"
        | "approval_signature"
        | "approval_key_changed"
        | "approval_rollback" => {
            "更新元の署名と世代を確認できません。保存済みの設定を消さず、配布元から正しい履歴を含む新しい一式を入手してください。"
        }
        "guard_probe_failed" => {
            "検査器の試験に失敗しました。OS・CPU に対応する一式と隔離機能を確認してください。"
        }
        "tool_support_ended" | "tool_retired" => super::reason(code),
        "invalid_bundle" | "bundle_incomplete" | "invalid_guard_action" => {
            "署名付き一式を確認できません。対応するフォルダを --from DIR で指定してください。"
        }
        "approval_expired" | "tool_missing" | "tool_integrity" => {
            "有効な一式を用意し、osv-concierge setup --guard --from DIR --accept を実行してください。"
        }
        "tool_revoked" | "key_revoked" => {
            "失効済みです。配布元の情報と新たな信頼基準を別経路で確認してください。"
        }
        "guard_switch_pending" => {
            "保存を中断しました。setup --guard で確定世代を確認し、同じ一式で再実行してください。"
        }
        _ => super::reason(code),
    }
}

fn display(out: &mut impl Write, r: &Value) -> io::Result<()> {
    let status = r["status"].as_str().unwrap_or("error");
    if r["folder"]["dockerfile"] == true {
        writeln!(
            out,
            "このフォルダに Dockerfile があります。ステージした変更には設定検査も必要です。"
        )?;
    }
    if r["folder"]["dependency_lock"] == true {
        writeln!(
            out,
            "依存の検査には OSV-Scanner と登録済み DB が必要です。依存だけなら osv-concierge check を使えます。"
        )?;
    }
    if let Some(reason) = r["reason"].as_str() {
        writeln!(
            out,
            "{}  {reason}",
            if status == "error" {
                "確認エラー"
            } else {
                "準備待ち"
            }
        )?;
        if reason == "approval_required" {
            writeln!(
                out,
                "秘密情報は Gitleaks、Dockerfile は Trivy で確認します。コードと Actions には Opengrep と zizmor を含む一式を使います。"
            )?;
        }
        return writeln!(out, "{}", guidance(reason));
    }
    let title = match status {
        "proposal" => "導入案（変更なし）",
        "accepted" if r["unchanged"] == true => "同じ世代です。承認期限は延長していません",
        "accepted" => "署名付き一式を受け入れました",
        "ready" => "準備済み",
        _ => "一部またはすべての検査が未準備です",
    };
    writeln!(out, "{title}  第{}世代", r["generation"])?;
    let mut needs = None;
    for item in r["tools"].as_array().into_iter().flatten() {
        let label = match item["name"].as_str() {
            Some("gitleaks") => "秘密情報   Gitleaks 8.30.1",
            Some("betterleaks") => "秘密情報   Betterleaks 2.0.3（期限付き検証版）",
            Some("opengrep") => "コード     Opengrep 2.2.0（期限付き検証版）",
            Some("zizmor") => "Actions    zizmor 1.33.1（期限付き検証版）",
            _ => "Dockerfile Trivy 0.77.0",
        };
        let seconds = item["remaining_seconds"].as_u64().unwrap_or(0);
        match item["status"].as_str() {
            Some("ready") => writeln!(
                out,
                "  {label}  {}  残り{}日{}時間{}分{}秒",
                if status == "proposal" {
                    "候補"
                } else {
                    "利用可"
                },
                seconds / 86400,
                seconds / 3600 % 24,
                seconds / 60 % 60,
                seconds % 60
            )?,
            Some(code) => {
                if code == "tool_replaced" {
                    writeln!(out, "  {label}  代替へ切替")?;
                } else {
                    writeln!(out, "  {label}  未確認  {}", guidance(code))?;
                    needs = Some(code);
                }
            }
            None => {}
        }
    }
    if let Some(stops) = r["stops"].as_object() {
        for (name, stop) in stops {
            let state = if stop["effective"] == true {
                "利用停止"
            } else {
                "停止予定"
            };
            writeln!(
                out,
                "  {name}  {state} {}（Unix秒、{}）",
                stop["stop_at"],
                stop["reason"].as_str().unwrap_or("")
            )?;
        }
    }
    if status == "proposal" {
        let change = match r["action"].as_str() {
            Some("all") => "検査器一式",
            Some("gitleaks") => "Gitleaks のみ",
            Some("trivy") => "Trivy のみ",
            Some("revoke-key") => "署名鍵を失効",
            Some("revoke-trivy") => "Trivy を失効",
            Some("lifecycle") => "検査器の停止期限または代替を承認",
            _ => "Gitleaks を失効",
        };
        writeln!(
            out,
            "  更新内容  {change}  追加保存 約{} MiB・試験コピー 最大{} MiB",
            r["required_bytes"]
                .as_u64()
                .unwrap_or(0)
                .div_ceil(1024 * 1024),
            r["temporary_bytes"]
                .as_u64()
                .unwrap_or(0)
                .div_ceil(1024 * 1024)
        )?;
        writeln!(out, "  保存先  ~/.config/osv-concierge/guard/managed")?;
        if r["folder"].is_object() {
            writeln!(
                out,
                "署名と内容を照合済みです。導入するには osv-concierge setup --guard --accept を実行してください。"
            )
        } else {
            writeln!(
                out,
                "署名と内容を照合済みです。同じコマンドに --accept を追加して受け入れます。"
            )
        }
    } else if let Some(reason) = needs {
        writeln!(out, "{}", guidance(reason))
    } else {
        if status == "ready" && r["tools"].as_array().is_some_and(|t| t.len() == 2) {
            writeln!(
                out,
                "コードと Actions の検査には Opengrep・zizmor を含む署名付き一式が必要です。"
            )?;
        }
        writeln!(
            out,
            "作業ファイルは osv-concierge guard、コミット予定分だけなら git add 後に osv-concierge guard --staged を実行してください。"
        )
    }
}
