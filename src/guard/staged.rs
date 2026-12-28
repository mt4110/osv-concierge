//! Staged-only language and Git file numbering.
use super::reason;
use concierge_core::guard::{Action, Check, Decision};
use std::io::{self, Write};

pub(super) fn render(w: &mut impl Write, d: &Decision, explain: bool) -> io::Result<()> {
    super::write_summary(w, "ステージ済みの変更", d)?;
    writeln!(
        w,
        "作業中の未ステージ分、依存の勧告、完成イメージは対象外です。"
    )?;
    if d.items.is_empty() && d.errors.is_empty() {
        writeln!(
            w,
            "対象の変更がありません。git add した内容を確認してください。"
        )?;
    }
    let mut shown = 0;
    for priority in [Action::Block, Action::Review, Action::Pass] {
        for item in &d.items {
            for hit in item.findings.iter().filter(|h| h.action == priority) {
                shown += 1;
                if !explain && shown > 8 {
                    continue;
                }
                let message = match item.check {
                    Check::Git => "非公開の文書が追跡対象です。コミット対象から外してください",
                    Check::Npm
                        if hit.rule == "resolved source changed without a version change" =>
                    {
                        "npm の同じバージョンで取得元が変わりました。配布元を確認してください"
                    }
                    Check::Npm if hit.action == Action::Block => {
                        "npm 同版の差し替えまたは整合性の消失。取得元・ハッシュ・スクリプトを確認"
                    }
                    Check::Npm => "npm ロックまたは設定の変更を確認",
                    Check::Secret => {
                        "認証情報の候補。設定から取り除き、共有済みなら失効・再発行を検討"
                    }
                    Check::Dockerfile => match hit.rule.as_str() {
                        "DS-0002" => "Dockerfile の実行ユーザーを確認",
                        "DS-0026" => "Dockerfile のヘルスチェックを確認",
                        _ => "Dockerfile の設定を確認",
                    },
                    Check::Dependency => "依存の勧告を確認",
                    Check::Code => "コードの指摘を確認",
                    Check::Workflow => "ワークフローの設定を確認",
                    Check::ImageOs => "OS パッケージを確認",
                    Check::ImageApplication => "収録されたアプリ依存を確認",
                    Check::ImageConfiguration
                    | Check::ImageMetadataSecrets
                    | Check::ImageFinalSecrets
                    | Check::ImageHistoricalSecrets => "イメージの設定・秘密情報を確認",
                    Check::ArtifactOrigin | Check::ArtifactDefinitions | Check::ArtifactMalware => {
                        "配布前の成果物を確認"
                    }
                    Check::NixClosure | Check::NixAdvisories => "NixOS の参照閉包",
                    Check::GuestIdentity | Check::GuestFreshness | Check::GuestPackages => {
                        "VMゲストの保存台帳を確認"
                    }
                    Check::Input => "入力を確認",
                };
                let level = match hit.action {
                    Action::Block => "停止",
                    Action::Review => "要確認",
                    _ => "注意",
                };
                write!(w, "{level}  #{} ", item.file)?;
                if let Some(line) = hit.line {
                    write!(w, "{line}行目 ")?;
                }
                writeln!(w, "{message} [{}]", hit.rule)?;
                if let Some(line) = hit.copied_at {
                    writeln!(
                        w,
                        "       同じファイルが Dockerfile {line}行目の COPY 元です。コピー範囲も確認してください。"
                    )?;
                }
            }
        }
    }
    if !explain && shown > 8 {
        writeln!(
            w,
            "ほか{}件。全件は --explain で確認してください。",
            shown - 8
        )?;
    }
    for e in &d.errors {
        writeln!(w, "異常  {} ({e})", reason(e))?;
    }
    let mut gaps = std::collections::BTreeSet::new();
    for item in &d.items {
        let label = match item.check {
            Check::Npm => "npm・設定差分",
            Check::Git => "非公開パス",
            Check::Dependency => "依存の勧告",
            Check::Code => "コード",
            Check::Workflow => "ワークフロー",
            Check::ImageOs => "イメージ OS",
            Check::ImageApplication => "イメージのアプリ依存",
            Check::ImageConfiguration
            | Check::ImageMetadataSecrets
            | Check::ImageFinalSecrets
            | Check::ImageHistoricalSecrets => "イメージの設定・秘密情報",
            Check::ArtifactOrigin | Check::ArtifactDefinitions | Check::ArtifactMalware => {
                "配布前の成果物"
            }
            Check::NixClosure | Check::NixAdvisories => "NixOS の参照閉包",
            Check::GuestIdentity | Check::GuestFreshness | Check::GuestPackages => {
                "VMゲストの保存台帳"
            }
            Check::Input => "入力",
            Check::Secret => "秘密情報",
            Check::Dockerfile => "Dockerfile",
        };
        if let Some(gap) = item.gap {
            if explain || gaps.insert((item.check, gap)) {
                writeln!(w, "未確認  #{} {label}  {} ({gap})", item.file, reason(gap))?;
            }
        } else if explain {
            writeln!(w, "確認済  #{} {label}  {}", item.file, item.policy)?;
        }
    }
    if !explain && (shown > 0 || !gaps.is_empty()) {
        writeln!(
            w,
            "各検査の詳細とファイル番号の調べ方は --explain で確認できます。"
        )?;
    }
    if explain && d.items.iter().any(|i| i.file != 0) {
        writeln!(
            w,
            "ファイル番号は次の一覧に対応します（ファイル名は手元でのみ確認してください）。"
        )?;
        writeln!(
            w,
            "  git -c core.quotePath=true diff --cached --name-only --no-renames --no-relative --no-ext-diff --no-textconv --ignore-submodules=none --ita-invisible-in-index -O/dev/null -- | nl -ba"
        )?;
    }
    if shown > 0 && d.exit_code != 0 {
        writeln!(
            w,
            "修正が必要な箇所は直して再ステージしてください。作業ファイルの修正だけでは反映されません。"
        )?;
    }
    if d.items.iter().any(|item| {
        matches!(
            item.gap,
            Some(
                "approval_required"
                    | "approval_expired"
                    | "tool_missing"
                    | "tool_revoked"
                    | "key_revoked"
                    | "tool_integrity"
                    | "guard_storage"
            )
        )
    }) {
        writeln!(
            w,
            "検査器の準備状況と次の手順は osv-concierge setup --guard で確認できます。"
        )?;
    }
    if d.exit_code != 0 {
        writeln!(
            w,
            "確認後に osv-concierge guard --staged を再実行してください。"
        )?;
    }
    Ok(())
}
