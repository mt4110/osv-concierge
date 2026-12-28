//! Keep the current system decision separate from the two comparison roots.
use concierge_core::guard::nixos::{Disposition, Report, Scope};
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::Path,
};

pub(super) fn run(
    path: &Path,
    pin: &str,
    db: Option<(&Path, &str)>,
    review: Option<(&Path, &str)>,
    json: bool,
    explain: bool,
) -> Result<u8, String> {
    let report = concierge_local::guard::nixos::inspect_reviewed(path, pin, db, review);
    if json {
        crate::json::emit(&report)?
    } else {
        display(&mut io::stdout().lock(), &report, explain)
            .map_err(|_| "NixOS の判定を書き出せません。")?
    }
    Ok(report.decision.exit_code)
}

fn display(out: &mut impl Write, report: &Report, explain: bool) -> io::Result<()> {
    let d = &report.decision;
    let label = super::decision_label(d);
    writeln!(out, "{label}  NixOS 稼働世代 / 終了 {}", d.exit_code)?;
    let e = &report.evidence;
    if let (Some(version), Some(at)) = (&e.nixos_version, e.captured_at) {
        writeln!(
            out,
            "NixOS {version}  採取 {at}（Unix秒）  重複を除く {} パス",
            e.unique_paths
        )?;
    }
    if let Some(info) = &e.anchore {
        writeln!(
            out,
            "Syft {}  稼働側 {} 出力（{}名称）  未識別 {} パス  閉包外 {} 出力",
            info.syft,
            info.current_outputs,
            info.current_names,
            info.unmatched_current_paths,
            info.outside_closures
        )?;
        writeln!(
            out,
            "Grype {}  一致 {} パッケージ  Syftの版表記不一致 {} 出力",
            info.grype, info.current_advisory_packages, info.version_discrepancies
        )?;
    }
    for inv in &e.inventories {
        let scope = match inv.scope {
            Scope::Current => "稼働",
            Scope::Old => "旧世代（参考）",
            Scope::User => "ユーザープロファイル（参考）",
        };
        let mut ids = BTreeSet::new();
        let mut fixed = BTreeSet::new();
        let mut false_positives = BTreeSet::new();
        let mut uncertain = BTreeSet::new();
        for m in &inv.matches {
            match m.disposition {
                Disposition::Fixed { .. } => {
                    fixed.insert(&m.id);
                }
                Disposition::FalsePositive { .. } => {
                    false_positives.insert(&m.id);
                }
                Disposition::VersionUnverified { .. } => {
                    uncertain.insert(&m.id);
                }
                Disposition::Candidate => {
                    ids.insert(&m.id);
                }
            }
        }
        write!(out, "{scope}  ")?;
        if let Some(n) = inv.generation {
            write!(out, "第{n}世代  ")?;
        }
        if !e.advisories_evaluated {
            writeln!(out, "{} パス  勧告は未照合", inv.paths)?;
            continue;
        }
        writeln!(
            out,
            "{} パス  勧告候補 {}件  修正の裏付けあり {}件（出力別に判定）",
            inv.paths,
            ids.len(),
            fixed.len()
        )?;
        if e.anchore.is_some() {
            writeln!(
                out,
                "  誤検知 {}件  版の照合保留 {}件",
                false_positives.len(),
                uncertain.len()
            )?;
        }
        for m in inv.matches.iter().filter(|m| {
            explain
                || matches!(
                    m.disposition,
                    Disposition::Fixed { .. } | Disposition::FalsePositive { .. }
                )
        }) {
            let status = match &m.disposition {
                Disposition::Fixed { .. } => "修正済み",
                Disposition::FalsePositive { reason, .. } => match reason {
                    concierge_core::guard::nixos::anchore::Reason::PlatformMismatch => {
                        "誤検知（対象OSが異なる）"
                    }
                    _ => "誤検知（製品が異なる）",
                },
                Disposition::VersionUnverified { reported_version } => {
                    writeln!(
                        out,
                        "  版の照合保留  {}  {}  Syftの版 {}",
                        m.id, m.output, reported_version
                    )?;
                    continue;
                }
                Disposition::Candidate => "候補",
            };
            writeln!(out, "  {status}  {}  {}", m.id, m.output)?;
        }
        if !explain && !ids.is_empty() {
            writeln!(
                out,
                "  候補例  {}  詳細は --explain",
                ids.into_iter()
                    .take(4)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" / ")
            )?;
        }
    }
    for item in &d.items {
        if let Some(reason) = item.gap {
            writeln!(out, "未確認  {} ({reason})", super::reason(reason))?;
        }
    }
    Ok(())
}
