//! Human and machine output for a saved guest observation.
use concierge_core::guard::{Check, guest::Report};
use std::{
    io::{self, Write},
    path::Path,
};

pub(super) fn run(
    path: &Path,
    guest_id: &str,
    signer: &str,
    feed: Option<(&Path, &str)>,
    json: bool,
    explain: bool,
) -> Result<u8, String> {
    let report = concierge_local::guard::guest::inspect(path, guest_id, signer, feed);
    if json {
        crate::json::emit(&report)?;
    } else {
        display(&mut io::stdout().lock(), &report, explain)
            .map_err(|_| "VMゲストの判定を書き出せません。")?;
    }
    Ok(report.decision.exit_code)
}

fn display(out: &mut impl Write, report: &Report, explain: bool) -> io::Result<()> {
    let decision = &report.decision;
    let label = super::decision_label(decision);
    writeln!(
        out,
        "{label}  VMゲストの保存台帳 / 終了 {}",
        decision.exit_code
    )?;
    if let Some(guest) = &report.guest {
        writeln!(
            out,
            "Debian {} ({})  採取 {}（Unix秒）",
            guest.debian_release, guest.architecture, guest.captured_at
        )?;
        if explain {
            writeln!(
                out,
                "ゲスト {}  署名者 {}",
                guest.guest_id, guest.signer_sha256
            )?;
        }
    }
    if let Some(inventory) = &report.inventory {
        writeln!(
            out,
            "Debianの勧告  パッケージ {}件  勧告 {}件",
            inventory.packages,
            inventory.advisories.len()
        )?;
        super::image::write_advisories(
            out,
            inventory.advisories.iter().map(|advisory| (advisory, None)),
            explain,
        )?;
    }
    for item in &decision.items {
        if let Some(gap) = item.gap {
            let scope = match item.check {
                Check::GuestIdentity => "ゲストの照合",
                Check::GuestFreshness => "台帳の鮮度",
                _ => "OSパッケージ",
            };
            writeln!(out, "未確認  {scope}  {} ({gap})", super::reason(gap))?;
        }
    }
    if explain && let Some(database) = &report.database {
        writeln!(
            out,
            "DB {}  期限 {}（Unix秒）",
            database.sha256, database.expires_at
        )?;
    }
    writeln!(
        out,
        "検査範囲  採取時点の台帳。稼働中のカーネルとプロセスは未確認"
    )
}
