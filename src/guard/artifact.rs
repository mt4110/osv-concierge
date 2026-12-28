//! Display the release gate without exposing original archive member names.
use concierge_core::guard::{Check, artifact::Report};
use std::{
    io::{self, Write},
    path::Path,
};

pub(super) fn run(
    path: &Path,
    digest: Option<&str>,
    bundle: Option<(&Path, &str)>,
    json: bool,
    explain: bool,
) -> Result<u8, String> {
    let report = concierge_local::guard::artifact::inspect(path, digest, bundle);
    if json {
        crate::json::emit(&report)?;
    } else {
        display(&mut io::stdout().lock(), &report, explain)
            .map_err(|_| "成果物の検査結果を書き出せません。")?;
    }
    Ok(report.decision.exit_code)
}

fn display(out: &mut impl Write, report: &Report, explain: bool) -> io::Result<()> {
    let decision = &report.decision;
    let label = super::decision_label(decision);
    writeln!(out, "{label}  配布前の成果物 / 終了 {}", decision.exit_code)?;
    for error in &decision.errors {
        writeln!(out, "異常  {} ({error})", super::reason(error))?;
    }
    if let Some(digest) = &report.artifact_sha256 {
        writeln!(out, "成果物  {digest}")?;
    }
    if let Some(definitions) = &report.definitions {
        writeln!(
            out,
            "ClamAV LTS 1.4.7  daily v{}",
            definitions.daily_version
        )?;
        if explain {
            writeln!(
                out,
                "定義の期限 {}（Unix秒）  承認 {}",
                definitions.expires_at, definitions.approval_sha256
            )?;
        }
    }
    writeln!(
        out,
        "対象 {}件  一致を検出した対象 {}件",
        report.files.len(),
        report
            .files
            .iter()
            .filter(|file| !file.matches.is_empty())
            .count()
    )?;
    let limit = if explain { usize::MAX } else { 12 };
    for file in report
        .files
        .iter()
        .filter(|file| explain || !file.matches.is_empty())
        .take(limit)
    {
        if explain {
            writeln!(
                out,
                "項目 #{}  親 {}  {} バイト",
                file.number,
                file.parent
                    .map(|i| format!("#{i}"))
                    .as_deref()
                    .unwrap_or("なし"),
                file.bytes.unwrap_or(0)
            )?;
        }
        for hit in &file.matches {
            writeln!(out, "  #{}  {}", file.number, hit.signature)?;
        }
    }
    let definitions_gap = decision
        .items
        .iter()
        .find(|item| item.check == Check::ArtifactDefinitions)
        .and_then(|item| item.gap);
    let gaps = decision.items.iter().filter(|item| {
        item.gap.is_some()
            && (explain || item.check != Check::ArtifactMalware || item.gap != definitions_gap)
    });
    let count = gaps.clone().count();
    for item in gaps.take(limit) {
        let reason = item.gap.expect("selected gaps only");
        let scope = match item.check {
            Check::ArtifactOrigin => "生成記録".into(),
            Check::ArtifactDefinitions => "ClamAV 定義・承認".into(),
            _ => format!("項目 #{}", item.file),
        };
        writeln!(out, "未確認  {scope}  {} ({reason})", super::reason(reason))?;
    }
    if count > limit {
        writeln!(
            out,
            "未確認はほか{}件。--explain で全件を表示します。",
            count - limit
        )?;
    }
    Ok(())
}
