//! Independent supervisors. A slow worker does not delay the next tick of a peer.
use super::json;
use concierge_core::update::rescan::fleet::Fleet;
use concierge_local::fleet::{self, Mode};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::mpsc, thread, time::Duration};

fn number(s: &str) -> Result<u64, String> {
    s.parse()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| "positive integer required".into())
}
pub(super) fn run(args: &[String]) -> Result<Option<u8>, String> {
    let [cmd, path, rest @ ..] = args else {
        return Ok(None);
    };
    let (mode, continuous, limit) = match (cmd.as_str(), rest) {
        ("fleet-guard-once", []) => (Mode::Guard(None), false, Some(1)),
        ("fleet-guard-once", [now]) => (Mode::Guard(Some(number(now)?)), false, Some(1)),
        ("fleet-guard", []) => (Mode::Guard(None), true, None),
        ("fleet-guard", [limit]) => (Mode::Guard(None), true, Some(number(limit)?)),
        ("fleet-forward", []) => (Mode::Send(None), true, None),
        ("fleet-forward", [limit]) => (Mode::Send(None), true, Some(number(limit)?)),
        ("fleet-send", []) => (Mode::Send(None), false, Some(1)),
        ("fleet-send", [now]) => (Mode::Send(Some(number(now)?)), false, Some(1)),
        ("fleet-once", []) => (Mode::Tick(None), false, Some(1)),
        ("fleet-once", [now]) => (Mode::Tick(Some(number(now)?)), false, Some(1)),
        ("fleet-status", []) => (Mode::Status, false, Some(1)),
        ("fleet-watch", []) => (Mode::Tick(None), true, None),
        ("fleet-watch", [limit]) => (Mode::Tick(None), true, Some(number(limit)?)),
        _ => return Ok(None),
    };
    let f = Fleet::parse(&json::read(path)?)?;
    let stores = fleet::Stores::new(&f.projects);
    let mut results = BTreeMap::new();
    let (tx, rx) = mpsc::sync_channel(f.projects.len());
    thread::scope(|scope| -> Result<(), String> {
        for (index, p) in f.projects.iter().enumerate() {
            let stores = &stores;
            let sender = tx.clone();
            let mode = &mode;
            let run = move || {
                let mut count = 0;
                loop {
                    count += 1;
                    let result = stores
                        .check(index, p)
                        .and_then(|_| fleet::worker(p, mode, f.timeout_seconds));
                    let value = match result {
                        Ok(v) => json!({"ok":true,"result":v}),
                        Err(e) => json!({"ok":false,"error":e}),
                    };
                    if sender.send((p.id.clone(), value)).is_err() || limit == Some(count) {
                        break;
                    }
                    thread::sleep(Duration::from_secs(f.poll_seconds));
                }
            };
            if thread::Builder::new().spawn_scoped(scope, run).is_err() {
                tx.send((
                    p.id.clone(),
                    json!({"ok":false,"error":"cannot start supervisor"}),
                ))
                .map_err(|_| "supervisor failure")?;
            }
        }
        drop(tx);
        for (id, v) in rx {
            let prior: Option<&Value> = results.get(&id);
            if continuous
                && (prior.map_or(v["ok"] != true || matches!(mode, Mode::Tick(_)), |p| {
                    p["ok"] != v["ok"] || p["error"] != v["error"]
                }) || v["result"]["sent"].as_u64().is_some_and(|sent| sent > 0)
                    || (v["result"]["action"] != "not_due"
                        && v["result"]["notification"].is_string()))
            {
                json::emit(&json!({"project":id,"outcome":v}))?;
            }
            results.insert(id, v);
        }
        Ok(())
    })?;
    let failed = results.values().filter(|v| v["ok"] != true).count();
    if !continuous {
        json::emit(&json!({"schema":1,"failed":failed,"projects":results}))?;
    }
    Ok(Some(if failed == 0 { 0 } else { 2 }))
}
