//! Stable command and JSON contracts for automation and advanced workflows.
use super::{diagnostics, help, json};
#[cfg(unix)]
use super::{fleet, ledger, proof, watch};
use concierge_core::{ecs, osv::Report, replay};
use concierge_local::git;
use json::{emit, load};

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    let invalid = || help::invalid(args);
    #[cfg(unix)]
    if let Some(code) = fleet::run(args)? {
        return Ok(code);
    }
    #[cfg(unix)]
    if let Some(code) = watch::run(args)? {
        return Ok(code);
    }
    #[cfg(unix)]
    if let Some(code) = ledger::run(args)? {
        return Ok(code);
    }
    match args {
        #[cfg(unix)]
        [cmd, kind, dir, args @ ..] if cmd == "review-update" => {
            use concierge_core::digest::valid_digest;
            // Only the legacy positional form can select the host Cargo sandbox.
            let (legacy, options) = match args.split_first() {
                Some((id, rest)) if valid_digest(id) => (Some(id.as_str()), rest),
                _ => (None, args),
            };
            let (mut socket, options) = match options.split_first() {
                Some((path, rest)) if legacy.is_some() && !path.starts_with('-') => {
                    (Some(path.as_str()), rest)
                }
                _ => (None, options),
            };
            let mut start = None;
            let mut test = None;
            let mut test_image = None;
            let mut npm_cache = None;
            for argument in options.chunks(2) {
                match argument {
                    [_, value] if value.is_empty() || value.starts_with('-') => {
                        return Err(invalid());
                    }
                    [flag, value] if flag == "--test" && test.is_none() => {
                        test = Some(value.as_str());
                    }
                    [flag, value]
                        if flag == "--test-image"
                            && test_image.is_none()
                            && valid_digest(value) =>
                    {
                        test_image = Some(value.as_str());
                    }
                    [flag, value] if flag == "--socket" && legacy.is_none() && socket.is_none() => {
                        socket = Some(value.as_str());
                    }
                    [flag, value] if flag == "--start" && legacy.is_none() && start.is_none() => {
                        start = Some(value.as_str());
                    }
                    [flag, value] if flag == "--npm-cache" && npm_cache.is_none() => {
                        npm_cache = Some(value.as_ref());
                    }
                    _ => return Err(invalid()),
                }
            }
            let image = test_image.or(legacy).ok_or_else(invalid)?;
            let (report, recommended) = match (kind.as_str(), npm_cache) {
                ("rust", None) => concierge_local::review_rust_update(
                    dir.as_ref(),
                    socket,
                    start,
                    test,
                    test_image,
                ),
                ("next", Some(cache)) => concierge_local::review_next_update(
                    dir.as_ref(),
                    socket,
                    start,
                    test,
                    image,
                    cache,
                ),
                ("next", None) => Err("review-update next requires --npm-cache DIR".into()),
                _ => Err(invalid()),
            }?;
            emit(&report)?;
            Ok(if recommended { 0 } else { 4 })
        }
        #[cfg(unix)]
        [cmd, kind, lock, database] if cmd == "scan-lock" => {
            use concierge_core::release::Kind;
            let kind = match kind.as_str() {
                "next" => Kind::Next,
                "rust" => Kind::Rust,
                _ => return Err(invalid()),
            };
            let (scan, affected) =
                concierge_local::scan_lockfile(kind, lock.as_ref(), database.as_ref())?;
            emit(&scan)?;
            Ok(if affected { 3 } else { 0 })
        }
        #[cfg(unix)]
        [cmd, kind, dir, image, out, rest @ ..] if cmd == "plan-remediation" && rest.len() <= 1 => {
            use concierge_core::release::Kind;
            let kind = match kind.as_str() {
                "next" => Kind::Next,
                "rust" => Kind::Rust,
                _ => return Err(invalid()),
            };
            let result = concierge_local::plan_remediation(
                kind,
                dir.as_ref(),
                image,
                out.as_ref(),
                rest.first().map_or("/var/run/docker.sock", String::as_str),
            )?;
            emit(&result)?;
            Ok(if result["candidates"] == 0 { 3 } else { 0 })
        }
        #[cfg(unix)]
        [cmd, kind, dir, image, service, out, key, opts @ ..] if cmd == "build-remediation" => {
            use concierge_core::release::Kind;
            let (kind, runtime, binary, rest) = match (kind.as_str(), opts) {
                ("next", rest) => (Kind::Next, Some(image.as_str()), "server.js", rest),
                ("rust", [binary, rest @ ..]) => (Kind::Rust, None, binary.as_str(), rest),
                _ => return Err(invalid()),
            };
            if rest.len() > 1 {
                return Err(invalid());
            }
            emit(&concierge_local::build_remediation(
                concierge_local::Release {
                    kind,
                    runtime,
                    binary,
                    dir: dir.as_ref(),
                    service,
                    out: out.as_ref(),
                    key: key.as_ref(),
                    socket: rest.first().map_or("/var/run/docker.sock", String::as_str),
                },
                image,
            )?)?;
            Ok(0)
        }
        #[cfg(unix)]
        [cmd, dir, pin, key, history, out, options @ ..] if cmd == "rescan-remediation" => {
            let (rest, plan) = match options {
                [rest @ .., flag, input] if flag == "--plan" => (rest, Some(input.as_ref())),
                _ => (options, None),
            };
            let socket = match rest {
                [] => "/var/run/docker.sock",
                [s] if s != "--plan" => s,
                _ => return Err(invalid()),
            };
            let (report, status) = concierge_local::rescan_remediation(concierge_local::Rescan {
                proof: dir.as_ref(),
                pin,
                key: key.as_ref(),
                history: history.as_ref(),
                out: out.as_ref(),
                socket,
                plan,
            })?;
            emit(&report)?;
            Ok(status.exit())
        }
        #[cfg(unix)]
        [cmd, dir, pin, key] if cmd == "verify-remediation" => {
            emit(&concierge_local::verify_remediation(
                dir.as_ref(),
                pin,
                key.as_ref(),
            )?)?;
            Ok(0)
        }
        #[cfg(unix)]
        [cmd, dir, pin, key, capture, at, age] if cmd == "trace-remediation" => {
            let (report, status) = concierge_local::trace_remediation(
                dir.as_ref(),
                pin,
                key.as_ref(),
                &json::read(capture)?,
                at.parse().map_err(|_| "invalid AS_OF")?,
                age.parse().map_err(|_| "invalid MAX_AGE")?,
            )?;
            emit(&report)?;
            Ok(replay_exit(status))
        }
        #[cfg(unix)]
        [cmd, kind, dir, service, out, key, param, opts @ ..]
            if cmd == "build-release" && opts.len() <= 1 =>
        {
            use concierge_core::release::Kind;
            let (kind, runtime, binary) = match kind.as_str() {
                "next" => (Kind::Next, Some(param.as_str()), "server.js"),
                "rust" => (Kind::Rust, None, param.as_str()),
                _ => return Err(invalid()),
            };
            emit(&concierge_local::build_release(concierge_local::Release {
                kind,
                runtime,
                binary,
                dir: dir.as_ref(),
                service,
                out: out.as_ref(),
                key: key.as_ref(),
                socket: opts.first().map_or("/var/run/docker.sock", String::as_str),
            })?)?;
            Ok(0)
        }
        #[cfg(unix)]
        [cmd, dir, pin, key, source @ ..] if cmd == "verify-release" && source.len() <= 1 => {
            emit(&concierge_local::verify_release(
                dir.as_ref(),
                pin,
                key.as_ref(),
                source.first().map(|s| s.as_ref()),
            )?)?;
            Ok(0)
        }
        #[cfg(unix)]
        [cmd, dir, pin, key, capture, at, age] if cmd == "trace-release" => {
            let (report, code) = concierge_local::trace_release(
                dir.as_ref(),
                pin,
                key.as_ref(),
                &json::read(capture)?,
                at.parse().map_err(|_| "invalid AS_OF")?,
                age.parse().map_err(|_| "invalid MAX_AGE")?,
            )?;
            emit(&report)?;
            Ok(code)
        }
        #[cfg(unix)]
        [cmd, dir] if cmd == "keygen" => {
            let signer = concierge_local::keygen(dir.as_ref())?;
            emit(&serde_json::json!({"signer_sha256":signer}))?;
            Ok(0)
        }
        #[cfg(unix)]
        [cmd, dir, pin, key] if cmd == "verify-proof" => {
            emit(&concierge_local::verify_proof(
                dir.as_ref(),
                pin,
                key.as_ref(),
            )?)?;
            Ok(0)
        }
        #[cfg(unix)]
        [cmd, dir, image, service, out, opts @ ..] if cmd == "build-proof" => {
            proof::build(dir, image, service, out, opts)
        }
        #[cfg(unix)]
        [cmd, dir, pin, capture, as_of, max_age, opts @ ..] if cmd == "trace-ecs" => {
            let key = match opts {
                [] => None,
                [flag, path] if flag == "--verify-key" => Some(path.as_ref()),
                _ => return Err(invalid()),
            };
            let trace = concierge_local::trace_ecs(
                dir.as_ref(),
                pin,
                &json::read(capture)?,
                as_of.parse().map_err(|_| "invalid AS_OF")?,
                max_age.parse().map_err(|_| "invalid MAX_AGE")?,
                key,
            )?;
            emit(&trace)?;
            Ok(replay_exit(trace.result.replay.status))
        }
        #[cfg(unix)]
        [cmd, dir, image, socket @ ..] if cmd == "validate-update" && socket.len() <= 1 => {
            let socket = socket
                .first()
                .map_or("/var/run/docker.sock", String::as_str);
            let result = concierge_local::validate(std::path::Path::new(dir), image, socket)?;
            emit(&result)?;
            Ok(if result.recommended.is_some() { 0 } else { 4 })
        }
        [cmd, dir @ ..] if cmd == "pre-commit" && dir.len() <= 1 => {
            let dir = std::path::Path::new(dir.first().map_or(".", String::as_str));
            let report =
                git::inspect(dir).map_err(|e| format!("pre-commit inspection failed: {e}"))?;
            if report.lockfile_count() > 0 {
                eprintln!("ステージ済み npm 差分のみ。既知の勧告は未検査です。");
            }
            if report.lockfile_count() == 0 && std::env::var_os("GIT_INDEX_FILE").is_none() {
                eprintln!(
                    "ステージ済みの npm ロックに変更はありません。Cargo と OSV の検査には osv-concierge check を使ってください。"
                );
            }
            diagnostics::render(&report, &mut std::io::stderr().lock())
                .map_err(|e| format!("cannot write pre-commit results: {e}"))
        }
        [cmd, action, dir @ ..] if cmd == "hook" && action == "install" && dir.len() <= 1 => {
            let dir = std::path::Path::new(dir.first().map_or(".", String::as_str));
            let path = git::install(dir)?;
            println!("Installed pre-commit at {path:?}");
            Ok(0)
        }
        [cmd, dir @ ..] if cmd == "git-diff" && dir.len() <= 1 => {
            let dir = dir.first().map_or(".", String::as_str);
            emit(&git::inspect(std::path::Path::new(dir))?)?;
            Ok(0)
        }
        [cmd, a, b] if cmd == "diff" => {
            let before = load::<Report>(a)?.inventory()?;
            let after = load::<Report>(b)?.inventory()?;
            let delta = before.compare(&after);
            emit(&delta)?;
            Ok(if delta.appeared.is_empty() { 0 } else { 3 })
        }
        [cmd, path] if cmd == "replay" => {
            let output = replay::replay(&load(path)?)?;
            emit(&output)?;
            Ok(replay_exit(output.status))
        }
        [cmd, case, flag, capture] if cmd == "replay" && flag == "--ecs" => {
            if case == "-" && capture == "-" {
                return Err("only one ECS replay input can use stdin".into());
            }
            let output = ecs::replay_saved(&json::read(case)?, &json::read(capture)?)?;
            emit(&output)?;
            Ok(replay_exit(output.replay.status))
        }
        [cmd, dir] if cmd == "assemble" => {
            #[cfg(unix)]
            {
                json::write_case(
                    &concierge_local::assemble(dir)?,
                    &mut std::io::stdout().lock(),
                )?;
                Ok(0)
            }
            #[cfg(not(unix))]
            {
                let _ = dir;
                Err("assemble requires Unix file access".into())
            }
        }
        _ => Err(invalid()),
    }
}

fn replay_exit(status: replay::Status) -> u8 {
    match status {
        replay::Status::Fixed => 0,
        replay::Status::Unknown => 4,
        replay::Status::Pending | replay::Status::Reopened => 3,
    }
}
