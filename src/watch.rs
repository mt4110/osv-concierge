//! Foreground loop only. No daemon registration, webhook or external send.
use super::json::emit;
use concierge_local::ledger::watch::{self, Action};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn number(s: &str) -> Result<u64, String> {
    s.parse()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| "expected positive integer".into())
}
fn now(opt: &[String]) -> Result<u64, String> {
    match opt {
        [] => Ok(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs()),
        [t] => number(t),
        _ => Err("expected optional evaluation time".into()),
    }
}
pub(super) fn run(args: &[String]) -> Result<Option<u8>, String> {
    let [cmd, file, root, opts @ ..] = args else {
        return Ok(None);
    };
    use watch::{archive, delivery};
    let history =
        match (cmd.as_str(), opts) {
            ("history-seal", [head]) => Some(archive::seal(file.as_ref(), root.as_ref(), head)?),
            ("history-check", [head]) => {
                Some(archive::check(file.as_ref(), root.as_ref(), head, false)?)
            }
            ("history-check", [head, flag]) if flag == "--full" => {
                Some(archive::check(file.as_ref(), root.as_ref(), head, true)?)
            }
            ("archive-export", [head, dest]) => Some(archive::export(
                file.as_ref(),
                root.as_ref(),
                head,
                dest.as_ref(),
            )?),
            ("archive-retire", [head, backup, flag]) if flag == "--compact" => Some(
                archive::retire(file.as_ref(), root.as_ref(), head, backup.as_ref())?,
            ),
            ("archive-media-init", [mount]) => Some(archive::enroll_media(
                file.as_ref(),
                root.as_ref(),
                mount.as_ref(),
            )?),
            ("archive-maintain", [policy, head, media_head, options @ ..]) => {
                let compact = options.last().is_some_and(|s| s == "--compact");
                let time = &options[..options.len() - usize::from(compact)];
                Some(archive::maintain(archive::Maintenance {
                    config: file.as_ref(),
                    anchor: root.as_ref(),
                    policy: policy.as_ref(),
                    expected: head,
                    media_expected: media_head,
                    now: now(time)?,
                    compact,
                })?)
            }
            ("archive-list", [head]) => Some(archive::list(file.as_ref(), root.as_ref(), head)?),
            ("archive-verify", [head]) => Some(archive::recover(
                file.as_ref(),
                root.as_ref(),
                head,
                None,
                None,
            )?),
            ("archive-restore", [head, dest]) => Some(archive::recover(
                file.as_ref(),
                root.as_ref(),
                head,
                Some(dest.as_ref()),
                None,
            )?),
            ("archive-restore", [head, dest, flag, n]) if flag == "--generation" => {
                Some(archive::recover(
                    file.as_ref(),
                    root.as_ref(),
                    head,
                    Some(dest.as_ref()),
                    Some(number(n)?),
                )?)
            }
            _ => None,
        };
    if let Some(v) = history {
        emit(&v)?;
        return Ok(Some(0));
    }
    let source = match (cmd.as_str(), opts) {
        ("space-status", [head, time @ ..]) => Some(delivery::capacity(
            file.as_ref(),
            root.as_ref(),
            head,
            now(time)?,
        )?),
        ("collector-ingest", [head, start, count, dir, time @ ..]) => Some(delivery::ingest(
            file.as_ref(),
            delivery::Intake {
                checkpoint: root,
                head,
                first: number(start)?,
                count: number(count)?,
                inputs: dir.as_ref(),
                now: now(time)?,
            },
        )?),
        ("collector-batch", [head, start, count, dir, time @ ..]) => Some(delivery::batch(
            file.as_ref(),
            root,
            head,
            number(start)?,
            number(count)?,
            dir.as_ref(),
            now(time)?,
        )?),
        ("collector-check", [head]) => {
            Some(delivery::collector_check(file.as_ref(), root, head, false)?)
        }
        ("collector-check", [head, flag]) if flag == "--full" => {
            Some(delivery::collector_check(file.as_ref(), root, head, true)?)
        }
        ("collector-seal", [head]) => Some(delivery::seal(file.as_ref(), root, head)?),
        ("collector-export", [dest]) => Some(delivery::export(file.as_ref(), root, dest.as_ref())?),
        ("collector-retire", [base, flag]) if flag == "--compact" => {
            Some(delivery::retire(file.as_ref(), root, base.as_ref())?)
        }
        ("collector-restore", [head, dest]) => Some(delivery::restore(
            file.as_ref(),
            root.as_ref(),
            head,
            dest.as_ref(),
        )?),
        ("collector-init", time) => Some(delivery::init(file.as_ref(), root.as_ref(), now(time)?)?),
        ("collector-put", [capture, time @ ..]) => Some(delivery::collect(
            file.as_ref(),
            number(root)?,
            Some(capture.as_ref()),
            now(time)?,
        )?),
        ("collector-beat", time) => Some(delivery::collect(
            file.as_ref(),
            root.parse().map_err(|_| "expected planned sequence")?,
            None,
            now(time)?,
        )?),
        ("collector-send", time) => Some(delivery::send(file.as_ref(), root.as_ref(), now(time)?)?),
        ("verify-delivery", [head, time @ ..]) => Some(delivery::verify(
            file.as_ref(),
            root.as_ref(),
            head,
            now(time)?,
        )?),
        ("watch-guard", time) => Some(delivery::check(file.as_ref(), root.as_ref(), now(time)?)?),
        _ => None,
    };
    if let Some(v) = source {
        emit(&v)?;
        return Ok(Some(0));
    }
    let invoke = |a| watch::run(file.as_ref(), root.as_ref(), a);
    let action = match (cmd.as_str(), opts) {
        ("watch-put", [seq, capture, time @ ..]) => {
            emit(&watch::enqueue(
                file.as_ref(),
                root.as_ref(),
                number(seq)?,
                capture.as_ref(),
                now(time)?,
            )?)?;
            return Ok(Some(0));
        }
        ("watch-init", [database, journal]) => Action::Init { database, journal },
        ("watch-status", []) => Action::Status,
        ("watch-once", values) => Action::Tick(now(values)?),
        ("watch-update", [bundle, pin, time @ ..]) => Action::Update {
            bundle: bundle.as_ref(),
            pin,
            now: now(time)?,
        },
        ("watch", values) => {
            let limit = match values {
                [] => None,
                [n] => Some(number(n)?),
                _ => return Err("expected optional tick count".into()),
            };
            let mut count = 0;
            let mut error = None;
            let mut interval = invoke(Action::Status)
                .ok()
                .and_then(|v| v["interval"].as_u64())
                .unwrap_or(30);
            loop {
                count += 1;
                match invoke(Action::Tick(now(&[])?)) {
                    Ok(v) => {
                        error = None;
                        interval = v["interval"].as_u64().ok_or("missing interval")?;
                        if v["notification"].is_string() && v["action"] != "not_due" {
                            emit(&v)?;
                        }
                    }
                    Err(e) => {
                        if error.as_ref() != Some(&e) {
                            eprintln!("watch paused: {e}");
                        }
                        error = Some(e);
                    }
                }
                if limit == Some(count) {
                    return Ok(Some(if error.is_some() { 2 } else { 0 }));
                }
                let delay = if limit.is_none() && error.as_deref() == Some(watch::ANCHOR_BUSY) {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(interval)
                };
                std::thread::sleep(delay);
            }
        }
        _ => return Ok(None),
    };
    emit(&invoke(action)?)?;
    Ok(Some(0))
}
