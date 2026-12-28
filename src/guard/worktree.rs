//! Human view of the worktree report. No scanner output or source paths here.
use super::reason;
use concierge_core::{
    guard::{Action, Check, worktree::Report},
    release::Kind,
};
use std::{
    io::{self, Write},
    path::Path,
};

pub(super) fn run(json: bool, explain: bool) -> Result<u8, String> {
    let result = concierge_local::guard::worktree::inspect(Path::new("."));
    if json {
        crate::json::emit(&result)?;
    } else {
        let mut out = io::stdout().lock();
        render(&mut out, &result, explain)
            .and_then(|_| out.flush())
            .map_err(|_| "検査結果を書き出せませんでした。")?;
    }
    Ok(result.decision.exit_code)
}

fn label(check: Check) -> &'static str {
    match check {
        Check::Dependency => "依存",
        Check::Secret => "秘密情報",
        Check::Dockerfile => "Dockerfile",
        Check::Code => "コード",
        Check::Workflow => "GitHub Actions",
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
        Check::GuestIdentity | Check::GuestFreshness | Check::GuestPackages => "VMゲストの保存台帳",
        Check::Input => "入力",
        Check::Npm | Check::Git => "Git",
    }
}

fn render(out: &mut impl Write, report: &Report, explain: bool) -> io::Result<()> {
    let d = &report.decision;
    super::write_summary(out, "作業ツリー", d)?;
    writeln!(
        out,
        "現在のフォルダ以下 {}件、除外 {}件。ステージ済み差分と完成イメージは対象外です。",
        report.files, report.excluded
    )?;
    if report.files == 0 && d.errors.is_empty() {
        writeln!(
            out,
            "検査するファイルがありません。プロジェクトのフォルダで実行してください。"
        )?;
    }
    for check in [
        Check::Dependency,
        Check::Secret,
        Check::Dockerfile,
        Check::Code,
        Check::Workflow,
    ] {
        let mut targets = 0;
        let mut findings = 0;
        let mut gaps = 0;
        for item in d.items.iter().filter(|i| i.check == check) {
            targets += 1;
            findings += item.findings.len();
            gaps += usize::from(item.gap.is_some());
        }
        if targets > 0 {
            writeln!(
                out,
                "  {}  対象 {targets}件  指摘 {findings}件  未確認 {gaps}件",
                label(check)
            )?;
        }
    }
    for e in &d.errors {
        writeln!(out, "異常  {} ({e})", reason(e))?;
    }
    let mut total = 0;
    let limit = if explain { usize::MAX } else { 8 };
    for priority in [Action::Block, Action::Review, Action::Pass] {
        for item in &d.items {
            let shown = if item.check == Check::Dependency {
                report
                    .advisories
                    .iter()
                    .filter(|a| a.file == item.file)
                    .count()
            } else {
                0
            };
            for finding in item
                .findings
                .iter()
                .skip(shown)
                .filter(|v| v.action == priority)
            {
                total += 1;
                if total > limit {
                    continue;
                }
                write!(out, "#{} {}", item.file, label(item.check))?;
                if let Some(line) = finding.line {
                    write!(out, " {line}行目")?;
                }
                let hint = match item.check {
                    Check::Secret => "認証情報の候補を確認し、共有済みなら失効・再発行を検討",
                    Check::Dockerfile => "ビルド設定を確認",
                    Check::Code if finding.rule == "concierge-rust-shell-command" => {
                        "シェル起動時の引数と入力元を確認"
                    }
                    Check::Code if finding.rule == "concierge-rust-accept-invalid-tls-certs" => {
                        "TLS 証明書を検証しない設定を確認"
                    }
                    Check::Code if finding.rule == "concierge-js-eval" => {
                        "eval に渡すデータの出所を確認"
                    }
                    Check::Code => "規則に一致したコードを確認",
                    Check::Workflow if finding.rule == "unpinned-uses" => {
                        "利用するアクションの参照先が固定されているか確認"
                    }
                    Check::Workflow => "ワークフローの権限と実行条件を確認",
                    _ => "指摘を確認",
                };
                writeln!(out, "  {hint} [{}]", finding.rule)?;
            }
        }
    }
    for advisory in &report.advisories {
        total += 1;
        if total <= limit {
            writeln!(
                out,
                "#{} 依存  {} {}  [{}]",
                advisory.file, advisory.package, advisory.version, advisory.id
            )?;
        }
    }
    if total > limit {
        writeln!(
            out,
            "ほか{}件の指摘。全件は --explain で確認できます。",
            total - limit
        )?;
    }
    let mut gaps = std::collections::BTreeMap::new();
    for item in &d.items {
        if let Some(code) = item.gap {
            if explain {
                writeln!(
                    out,
                    "未確認  #{} {}  {} ({code})",
                    item.file,
                    label(item.check),
                    reason(code)
                )?;
            }
            *gaps.entry((item.check, code)).or_insert(0usize) += 1;
        } else if explain {
            writeln!(
                out,
                "確認済  #{} {}  {}",
                item.file,
                label(item.check),
                item.policy
            )?;
        }
    }
    if !explain {
        for (&(check, code), count) in &gaps {
            writeln!(
                out,
                "未確認  {} {count}件  {} ({code})",
                label(check),
                reason(code)
            )?;
        }
    }
    if gaps.keys().any(|(_, code)| {
        matches!(
            *code,
            "approval_required"
                | "approval_expired"
                | "tool_missing"
                | "tool_revoked"
                | "tool_support_ended"
                | "tool_retired"
                | "opengrep_unavailable"
                | "zizmor_unavailable"
                | "key_revoked"
        )
    }) {
        writeln!(
            out,
            "検査器の準備状況は osv-concierge setup --guard で確認できます。"
        )?;
    }
    for (file, gap) in &report.review_gaps {
        writeln!(out, "更新案を見送り  #{file}  {} ({gap})", reason(gap))?;
    }
    for hint in &report.review {
        let kind = match hint.kind {
            Kind::Next => "next",
            Kind::Rust => "rust",
        };
        writeln!(
            out,
            "#{} の更新案を別途試すには  osv-concierge review --kind {kind} --package {}",
            hint.file, hint.package
        )?;
    }
    if !report.review.is_empty() {
        writeln!(
            out,
            "推薦は依存1件に限ります。自動適用はしません。ほかの指摘も修正後に guard で再確認してください。"
        )?;
    }
    Ok(())
}
