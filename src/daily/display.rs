//! One screen for people. All findings stay available in check --json.
use concierge_core::{
    check::freshness::Freshness,
    check::{Check, Decision, Scan, Staged},
    osv::{Finding, Package},
    update::graph::Origin,
};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

const ROWS: usize = 5;

pub(crate) fn label(text: &str) -> &str {
    if text.len() <= 150
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@/._+-".contains(&b))
    {
        text
    } else {
        "(表示省略)"
    }
}

fn groups<'a>(
    out: &mut impl Write,
    findings: impl Iterator<Item = &'a Finding>,
    origins: &[Origin],
) -> io::Result<()> {
    let mut packages = BTreeMap::<&Package, (usize, &str)>::new();
    for f in findings {
        packages.entry(&f.package).or_insert((0, &f.id)).0 += 1;
    }
    let mut sorted: Vec<_> = packages.into_iter().collect();
    sorted.sort_by_key(|(_, (count, _))| std::cmp::Reverse(*count));
    let mut first = None;
    for (p, (count, id)) in sorted.iter().take(ROWS) {
        write!(
            out,
            "    {}@{}  {}件  {}",
            label(&p.name),
            label(&p.version),
            count,
            label(id)
        )?;
        match origins
            .iter()
            .find(|r| r.name == p.name && r.version == p.version)
        {
            Some(origin) => {
                first.get_or_insert(origin);
                if origin.depth == 1 {
                    writeln!(out, "  直接依存")?;
                } else {
                    writeln!(out, "  {} 経由", label(&origin.direct_dependency))?;
                }
            }
            None => writeln!(out, "  経路未確認")?,
        }
    }
    if sorted.len() > ROWS {
        writeln!(out, "    ほか {} 組", sorted.len() - ROWS)?;
    }
    if let Some(origin) = first {
        writeln!(
            out,
            "  更新を調べる起点  {}@{}（件数順）",
            label(&origin.direct_dependency),
            label(&origin.direct_version)
        )?;
    }
    Ok(())
}

fn reason(text: &str) -> &str {
    match text {
        "resolved source changed without a version change" => "同じ版の取得元が変わりました",
        "resolved source removed without a version change" => "同じ版の取得元が消えました",
        "integrity changed without a version change" => "同じ版の integrity が変わりました",
        "integrity removed" => "integrity が消えました",
        "install script added without a version change" => {
            "同じ版にインストールスクリプトが加わりました"
        }
        other => other,
    }
}

pub(super) fn write(out: &mut impl Write, check: &Check, decision: Decision) -> io::Result<()> {
    let findings = check.findings().next().is_some();
    let unsupported = check
        .gaps
        .iter()
        .any(|gap| gap.reason == "unsupported_lock");
    let headline = match decision {
        Decision::Clear => "検出なし  登録した DB では該当する勧告はありません。",
        Decision::Review if matches!(check.staged, Staged::Checked { blocks: 1.., .. }) => {
            if findings {
                "要確認（終了3）  OSV 勧告と Git の停止条件に該当する項目があります。"
            } else {
                "要確認（終了3）  コミットを止める条件に該当する変更があります。"
            }
        }
        Decision::Review => "要確認（終了3）  既知の勧告に該当する依存があります。",
        Decision::Incomplete if unsupported && check.locks.is_empty() => {
            "対象外（終了4）  このフォルダには検査対象外の依存形式があります。"
        }
        Decision::Incomplete if check.locks.is_empty() && check.gaps.is_empty() => {
            "対象なし  直下に対応するロックファイルがありません。"
        }
        Decision::Incomplete
            if check.gaps.is_empty()
                && check
                    .locks
                    .iter()
                    .all(|l| matches!(l.osv, Scan::Checked { .. })) =>
        {
            if check.locks.iter().any(|l| {
                matches!(
                    l.osv,
                    Scan::Checked {
                        freshness: Freshness::Unknown,
                        ..
                    }
                )
            }) {
                "検査済み・鮮度不明（終了4）  勧告は0件です。手動登録した DB の鮮度が不明なため、判定を保留します。"
            } else {
                "判定保留  勧告は0件ですが、DB の鮮度の確認が必要です。"
            }
        }
        Decision::Incomplete => "未検査あり  依存の安全性は判断できません。",
        Decision::Error => "検査エラー（終了2）  一部または全部を確認できませんでした。",
    };
    write!(out, "{headline}")?;
    if decision == Decision::Review
        && (!check.gaps.is_empty()
            || check
                .locks
                .iter()
                .any(|l| matches!(l.osv, Scan::NotConfigured | Scan::Empty)))
    {
        write!(out, "  OSV 未検査あり。")?;
    }
    writeln!(out)?;
    let mut needs_db = false;
    let mut empty = false;
    let mut scanned = false;
    let mut stale = false;
    let mut manual = false;
    for lock in &check.locks {
        write!(
            out,
            "  {}  名前と版の組み合わせ {}件",
            lock.file, lock.packages
        )?;
        if let Some(count) = lock.install_scripts {
            write!(out, "  インストールスクリプト {count}箇所")?;
        }
        write!(out, "\n  ")?;
        match &lock.osv {
            Scan::Checked {
                database_sha256,
                findings,
                origins,
                freshness,
                ..
            } => {
                scanned = true;
                writeln!(
                    out,
                    "  OSV 勧告 {}件  DB {}",
                    findings.len(),
                    database_sha256.get(7..19).unwrap_or("?")
                )?;
                groups(out, findings.iter(), origins)?;
                match freshness {
                    Freshness::Current { age_seconds, .. } => writeln!(
                        out,
                        "    DB 更新から {}時間{}分",
                        age_seconds / 3600,
                        (age_seconds % 3600) / 60
                    )?,
                    Freshness::Stale { age_seconds, .. } => {
                        stale = true;
                        writeln!(
                            out,
                            "    DB の期限超過  更新から {}時間",
                            age_seconds / 3600
                        )?;
                    }
                    Freshness::ClockError { .. } => writeln!(
                        out,
                        "    DB の時刻が未来です。端末の時計を確認してください。"
                    )?,
                    Freshness::Unknown => {
                        manual = true;
                        writeln!(out, "    DB の鮮度は不明です（手動登録）。")?;
                    }
                }
            }
            Scan::NotConfigured => {
                needs_db = true;
                writeln!(out, "  OSV 未検査（DB 未登録）")?;
            }
            Scan::Empty => {
                empty = true;
                writeln!(out, "  OSV 未検査（公開依存なし）")?;
            }
            Scan::Unavailable { reason } => {
                writeln!(out, "  OSV 未検査。{}", crate::guard::reason(reason))?
            }
            Scan::Failed => writeln!(out, "  OSV 検査失敗")?,
        }
    }
    for gap in concierge_local::check::guidance_gaps(&check.gaps) {
        let why = match gap.reason {
            "unsupported_lock" if matches!(gap.file, "go.mod" | "go.sum") => {
                "Go の依存は対象外です。"
            }
            "conflicting_npm_locks" => {
                "package-lock.json と併存。使用するロックを確認してください。"
            }
            "missing_lock" => "見つかりません。ロックファイルのある場所で実行してください。",
            _ => "未対応の形式です。",
        };
        writeln!(out, "  {}  未検査  {why}", gap.file)?;
    }
    let mut staged_attention = false;
    match check.staged {
        Staged::NotGitRoot => writeln!(out, "  Git  ルート外のためステージ差分は未検査")?,
        Staged::Failed => writeln!(out, "  Git  ステージ差分を取得できません")?,
        Staged::Checked {
            lockfiles: 0,
            configuration_changes: 0,
            ..
        } if check.locks.len() == 1 && check.locks[0].file == "Cargo.lock" => writeln!(
            out,
            "  Git  差分検査は npm 専用です。Cargo のステージ差分は対象外です。"
        )?,
        Staged::Checked {
            lockfiles: 0,
            configuration_changes: 0,
            ..
        } => writeln!(out, "  Git  ステージ済みの npm ロック・関連設定に変更なし")?,
        Staged::Checked {
            lockfiles,
            configuration_changes,
            blocks,
            warnings,
            first_block: ref first,
        } => {
            staged_attention = blocks + warnings > 0;
            writeln!(
                out,
                "  Git  ステージ済み npm ロック {lockfiles}件・設定 {configuration_changes}件  停止条件 {blocks}件・警告 {warnings}件"
            )?;
            if let Some(block) = first {
                writeln!(
                    out,
                    "    {}  {}",
                    label(&block.package),
                    block
                        .reasons
                        .iter()
                        .map(|r| reason(r))
                        .collect::<Vec<_>>()
                        .join(" / ")
                )?;
            }
        }
    }
    for error in &check.errors {
        writeln!(out, "  {}  {}", error.scope, error.reason)?;
    }
    if scanned {
        writeln!(
            out,
            "範囲  直下の作業ファイルと登録済み DB。実行時の影響は未確認です。"
        )?;
    }
    if staged_attention {
        writeln!(
            out,
            "次に  Git ルートで osv-concierge pre-commit を実行し、該当する変更を確認してください。"
        )?;
    }
    if findings {
        writeln!(
            out,
            "ID と経路は一例です。対象フォルダで次を実行できます。\n検出した勧告の一覧  osv-concierge check --json\n更新候補の調べ方    osv-concierge help review"
        )?;
    } else if !unsupported
        && check.locks.is_empty()
        && check.gaps.is_empty()
        && check.errors.is_empty()
    {
        writeln!(
            out,
            "package-lock.json、npm-shrinkwrap.json または Cargo.lock が必要です。\nロックがあるフォルダを指定して検査します。例  osv-concierge check DIR\nDB が未登録の場合は、対象フォルダで公開 DB を取得する osv-concierge setup、手元の ZIP を使う場合は osv-concierge help setup"
        )?;
    } else if empty {
        writeln!(
            out,
            "次に  使用中の依存が記録されたロックファイルか確認してください。"
        )?;
    }
    if needs_db {
        writeln!(
            out,
            "手元の ZIP を登録する手順  osv-concierge help setup\n公開 DB を取得して検査する場合  対象フォルダで osv-concierge setup"
        )?;
    } else if stale {
        writeln!(
            out,
            "DB の更新  外部から取得できる場合は対象フォルダで osv-concierge setup"
        )?;
    }
    if manual {
        writeln!(
            out,
            "公式 DB を取得して手動登録分を置き換える場合  osv-concierge setup --refresh"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use concierge_core::check::{Block, Gap, Lock, freshness::DAY};

    #[test]
    fn review_shows_git_blocks_and_findings_with_stale_and_unscanned_inputs() {
        let check = Check {
            locks: vec![Lock {
                file: "package-lock.json",
                lock_sha256: String::new(),
                packages: 1,
                install_scripts: Some(0),
                osv: Scan::Checked {
                    scanner: "native".into(),
                    database_sha256: String::new(),
                    findings: [Finding {
                        package: Package {
                            ecosystem: "npm".into(),
                            name: "example".into(),
                            version: "1.0.0".into(),
                        },
                        id: "OSV-EXAMPLE".into(),
                    }]
                    .into(),
                    origins: vec![],
                    freshness: Freshness::Stale {
                        modified_at: 1,
                        fetched_at: 2,
                        age_seconds: DAY,
                    },
                },
            }],
            staged: Staged::Checked {
                lockfiles: 1,
                configuration_changes: 0,
                blocks: 1,
                warnings: 0,
                first_block: Some(Block {
                    package: "example".into(),
                    reasons: vec!["integrity removed"],
                }),
            },
            gaps: vec![Gap {
                file: "Cargo.lock",
                reason: "missing_lock",
            }],
            errors: vec![],
        };
        let mut out = Vec::new();
        write(&mut out, &check, check.decision()).unwrap();
        let text = String::from_utf8(out).unwrap();
        let first = text.lines().next().unwrap();
        assert!(first.starts_with("要確認（終了3）") && first.contains("OSV 未検査あり"));
        assert!(text.contains("DB の期限超過") && text.contains("外部から取得できる場合"));
        assert!(text.contains("Cargo.lock  未検査") && text.contains("停止条件 1件"));
        assert!(text.contains("integrity が消えました") && text.contains("OSV-EXAMPLE"));
        assert!(text.contains("pre-commit") && text.contains("検出した勧告の一覧"));
    }
}
