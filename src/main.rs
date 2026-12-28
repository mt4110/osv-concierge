//! Keep first use independent of the number of expert operations.
mod commands;
#[cfg(unix)]
mod daily;
mod diagnostics;
#[cfg(unix)]
mod fleet;
#[cfg(unix)]
mod guard;
mod help;
mod json;
#[cfg(unix)]
mod ledger;
#[cfg(unix)]
mod proof;
#[cfg(unix)]
mod review;
#[cfg(unix)]
mod watch;

use std::{env, process::ExitCode};

fn run(args: &[String]) -> Result<u8, String> {
    if help::show(args)? {
        return Ok(0);
    }
    match args.first().map(String::as_str) {
        Some("--version") if args.len() == 1 => {
            println!("osv-concierge {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        #[cfg(unix)]
        None | Some("check") => daily::check(args.get(1..).unwrap_or_default()),
        #[cfg(unix)]
        Some("setup") => daily::setup(&args[1..]),
        #[cfg(unix)]
        Some("review") => review::run(&args[1..]),
        #[cfg(unix)]
        Some("guard") => guard::run(&args[1..]),
        #[cfg(not(unix))]
        None | Some("check" | "setup" | "review") => {
            Err("check・setup・review は macOS / Linux に対応しています。".into())
        }
        _ => commands::run(args),
    }
}

fn main() -> ExitCode {
    let args = env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<Vec<_>, _>>();
    match args
        .map_err(|_| "expected UTF-8 arguments".to_owned())
        .and_then(|args| run(&args))
    {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("osv-concierge: {e}");
            ExitCode::from(2)
        }
    }
}
