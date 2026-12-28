//! Human-readable pre-commit output. Count every notice even when truncating.
use concierge_core::staged::{Notice, Report};
use std::io;

const MAX_DETAILS: usize = 12;

pub(super) fn render(report: &Report, output: &mut impl io::Write) -> io::Result<u8> {
    let mut blocks = 0;
    let mut warnings = 0;
    for notice in report.notices() {
        match notice {
            Notice::Removed(path) => print_warning(
                output,
                &mut warnings,
                format_args!("{}: npm lockfile removed", path.label()),
            )?,
            Notice::Configuration(path, change) => print_warning(
                output,
                &mut warnings,
                format_args!("{}: configuration {:?}", path.label(), change),
            )?,
            Notice::Package {
                path,
                package,
                block,
                reasons,
            } => {
                let label = path.label();
                let reasons = reasons.join("; ");
                if block {
                    blocks += 1;
                    if blocks <= MAX_DETAILS {
                        writeln!(output, "osv-concierge BLOCK {label} {package:?}: {reasons}")?;
                    }
                } else {
                    print_warning(
                        output,
                        &mut warnings,
                        format_args!("{label} {package:?}: {reasons}"),
                    )?;
                }
            }
        }
    }
    if warnings > MAX_DETAILS {
        writeln!(
            output,
            "osv-concierge WARN {} more; run git-diff to review all changes",
            warnings - MAX_DETAILS
        )?;
    }
    if blocks > 0 {
        writeln!(
            output,
            "osv-concierge: commit blocked by {blocks} dependency change(s); review the staged lockfile and verify the package source"
        )?;
        Ok(3)
    } else {
        Ok(0)
    }
}

fn print_warning(
    output: &mut impl io::Write,
    total: &mut usize,
    message: std::fmt::Arguments<'_>,
) -> io::Result<()> {
    *total += 1;
    if *total <= MAX_DETAILS {
        writeln!(output, "osv-concierge WARN {message}")?;
    }
    Ok(())
}
