//! CLI bindings for authenticated offline updates and rescan journals.
use super::{help, json::emit};
use concierge_core::{release::Kind, update::rescan::ledger::Release};
use concierge_local::{
    Rescan,
    ledger::{self, Database, Journal},
};

fn kind(s: &str) -> Result<Kind, String> {
    match s {
        "next" => Ok(Kind::Next),
        "rust" => Ok(Kind::Rust),
        _ => Err("expected next or rust".into()),
    }
}
fn number(s: &str) -> Result<u64, String> {
    s.parse().map_err(|_| "expected a positive integer".into())
}

pub(super) fn run(args: &[String]) -> Result<Option<u8>, String> {
    let value = match args {
        [
            cmd,
            k,
            path,
            sha,
            serial,
            published,
            expires,
            prev,
            out,
            key,
        ] if cmd == "sign-database" => {
            let release = Release {
                schema: 1,
                kind: kind(k)?,
                serial: number(serial)?,
                previous: prev.clone(),
                published: number(published)?,
                expires: number(expires)?,
                sha256: sha.clone(),
            };
            ledger::issue_database(release, path.as_ref(), out.as_ref(), key.as_ref())?
        }
        [cmd, k, input, pin, root, head, public, now] if cmd == "update-database" => {
            ledger::update_database(
                Database {
                    root: root.as_ref(),
                    head,
                    public: public.as_ref(),
                },
                kind(k)?,
                input.as_ref(),
                pin,
                number(now)?,
            )?
        }
        [cmd, journal, head, log_key, root, db_head, public] if cmd == "verify-history" => {
            let database = Database {
                root: root.as_ref(),
                head: db_head,
                public: public.as_ref(),
            };
            ledger::verify_history(
                Journal {
                    root: journal.as_ref(),
                    head,
                    database,
                },
                log_key.as_ref(),
            )?
        }
        [
            cmd,
            proof,
            pin,
            key,
            hist,
            out,
            head,
            root,
            db_head,
            public,
            secret,
            now,
            options @ ..,
        ] if cmd == "rescan-signed" => {
            let database = Database {
                root: root.as_ref(),
                head: db_head,
                public: public.as_ref(),
            };
            let (rest, plan) = match options {
                [rest @ .., flag, input] if flag == "--plan" => (rest, Some(input.as_ref())),
                _ => (options, None),
            };
            let socket = match rest {
                [] => "/var/run/docker.sock",
                [s] if s != "--plan" => s,
                _ => return Err(help::invalid(args)),
            };
            let spec = Rescan {
                proof: proof.as_ref(),
                pin,
                key: key.as_ref(),
                history: hist.as_ref(),
                out: out.as_ref(),
                socket,
                plan,
            };
            let (value, status) =
                ledger::append(spec, head, database, secret.as_ref(), number(now)?)?;
            emit(&value)?;
            return Ok(Some(status.exit()));
        }
        _ => return Ok(None),
    };
    emit(&value)?;
    Ok(Some(0))
}
