//! Human and JSON views of the same saved-image decision.
use concierge_core::guard::{
    Check,
    image::{Advisory, Healthcheck, Report, SecretSource, Secrets, User},
};
use std::{
    io::{self, Write},
    path::Path,
};

pub(super) fn run(
    path: &Path,
    db: Option<(&Path, &str)>,
    json: bool,
    explain: bool,
) -> Result<u8, String> {
    let report = concierge_local::guard::image::inspect(path, db);
    if json {
        crate::json::emit(&report)?;
    } else {
        display(&mut io::stdout().lock(), &report, explain)
            .map_err(|_| "イメージの判定を書き出せません。")?;
    }
    Ok(report.decision.exit_code)
}
fn display(out: &mut impl Write, report: &Report, explain: bool) -> io::Result<()> {
    let decision = &report.decision;
    let label = super::decision_label(decision);
    writeln!(out, "{label}  保存イメージ  /  終了 {}", decision.exit_code)?;
    if let Some(image) = &report.image {
        writeln!(
            out,
            "対象  {}  アーカイブ {}",
            image.platform, image.archive_sha256
        )?;
        if explain {
            writeln!(out, "設定のダイジェスト  {}", image.config_sha256)?;
        }
    }
    if let Some(scan) = &report.inventory {
        writeln!(
            out,
            "OS パッケージ  {} {}  パッケージ {}件  勧告 {}件",
            scan.family,
            scan.version,
            scan.packages,
            scan.advisories.len()
        )?;
        write_advisories(out, scan.advisories.iter().map(|a| (a, None)), explain)?;
    }
    if let Some(app) = &report.application {
        writeln!(
            out,
            "アプリ依存  収録済み npm パッケージ {}件  勧告 {}件",
            app.packages,
            app.advisories.len()
        )?;
        write_advisories(
            out,
            app.advisories
                .iter()
                .map(|a| (&a.advisory, Some(a.occurrence))),
            explain,
        )?;
    }
    if let Some(cfg) = &report.configuration {
        let user = match cfg.user {
            User::Root => "既定は root。非 root の数値 UID で再ビルドしてください",
            User::NumericNonRoot => "非 root の数値 UID",
            User::NameOnly => "ユーザー名指定。UID は未確認",
        };
        let health = match cfg.healthcheck {
            Healthcheck::Unspecified => "未指定",
            Healthcheck::Disabled => "無効",
            Healthcheck::Configured => "設定あり",
        };
        writeln!(out, "実行設定  {user}  ヘルスチェック {health}")?;
    }
    for (check, report) in [
        (Check::ImageMetadataSecrets, &report.metadata_secrets),
        (Check::ImageFinalSecrets, &report.final_secrets),
        (Check::ImageHistoricalSecrets, &report.historical_secrets),
    ] {
        if let Some(report) = report {
            write_secrets(out, scope(check), report, explain)?;
        }
    }
    for item in &decision.items {
        if let Some(code) = item.gap {
            let scope = scope(item.check);
            writeln!(out, "未確認  {scope}  {} ({code})", super::reason(code))?;
        }
    }
    if explain && let Some(db) = &report.database {
        writeln!(
            out,
            "DB {}  生成 {}  期限 {}（Unix秒）",
            db.sha256, db.updated_at, db.expires_at
        )?;
    }
    writeln!(
        out,
        "対象外  台帳のない依存、起動時の上書き、バイナリ・埋め込み・符号化された秘密、配布されない層"
    )
}

fn scope(check: Check) -> &'static str {
    match check {
        Check::ImageOs => "OS パッケージ",
        Check::ImageApplication => "アプリ依存",
        Check::ImageConfiguration => "実行設定",
        Check::ImageMetadataSecrets => "秘密情報（構成・ビルド履歴）",
        Check::ImageFinalSecrets => "秘密情報（最終状態）",
        Check::ImageHistoricalSecrets => "秘密情報（過去の層のみ）",
        _ => "イメージ",
    }
}

fn write_secrets(
    out: &mut impl Write,
    scope: &str,
    report: &Secrets,
    explain: bool,
) -> io::Result<()> {
    let count = report.findings.len();
    let limit = if explain { count } else { count.min(8) };
    writeln!(
        out,
        "{scope}  検査 {}件  省略 {}件  検出 {count}件",
        report.scanned, report.skipped
    )?;
    for hit in report.findings.iter().take(limit) {
        let source = match hit.source {
            SecretSource::RuntimeConfiguration => "実行構成",
            SecretSource::BuildHistory => "ビルド履歴",
            SecretSource::Filesystem => "ファイル",
        };
        write!(out, "  {source} #{}", hit.occurrence)?;
        if let Some(layer) = hit.layer {
            write!(out, "  層 {layer}")?;
        }
        writeln!(out, "  行 {}  {}", hit.line, hit.rule)?;
    }
    if count > limit {
        writeln!(
            out,
            "ほか{}件。--explain で全件を表示します。",
            count - limit
        )?;
    }
    Ok(())
}

pub(super) fn write_advisories<'a>(
    out: &mut impl Write,
    advisories: impl ExactSizeIterator<Item = (&'a Advisory, Option<usize>)>,
    explain: bool,
) -> io::Result<()> {
    let count = advisories.len();
    let limit = if explain { count } else { count.min(8) };
    for (advisory, occurrence) in advisories.take(limit) {
        if let Some(i) = occurrence {
            write!(out, "  #{} ", i)?;
        } else {
            write!(out, "  ")?;
        }
        writeln!(
            out,
            "{}  {} {}  {}  修正版 {}",
            advisory.id,
            advisory.package,
            advisory.installed,
            advisory.severity,
            advisory.fixed.as_deref().unwrap_or("未提示")
        )?;
    }
    if count > limit {
        writeln!(
            out,
            "ほか{}件。--explain で全件を表示します。",
            count - limit
        )?;
    }
    Ok(())
}
