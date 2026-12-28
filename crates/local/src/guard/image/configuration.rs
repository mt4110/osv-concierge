//! Inspect declared configuration and pass decoded text to the offline scanner.
use super::{Issue, Result, secret_batch::Batch};
use concierge_core::guard::image::{
    Configuration, Healthcheck, SecretFinding, SecretSource, Secrets, User,
};
use serde_json::Value;
use std::path::Path;

const BAD: Issue = Issue::Error("image_configuration_invalid");

pub(super) fn inspect(image: &Value) -> Result<(Configuration, Option<&'static str>)> {
    let configured = image["config"].as_object();
    if configured.is_none() && !image["config"].is_null() {
        return Err(BAD);
    }
    let raw = match &image["config"]["User"] {
        Value::Null => "",
        Value::String(raw) => raw.as_str(),
        _ => return Err(BAD),
    };
    let (user, group) = raw.split_once(':').unwrap_or((raw, ""));
    if user.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || group.contains(':')
        || group
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || (user.is_empty() && !raw.is_empty())
    {
        return Err(BAD);
    }
    let (user, gap) = match user {
        "" | "root" => (User::Root, None),
        user if user.bytes().all(|b| b.is_ascii_digit()) => match user.parse::<u32>() {
            Ok(0) => (User::Root, None),
            Ok(_) => (User::NumericNonRoot, None),
            Err(_) => return Err(BAD),
        },
        _ => (User::NameOnly, Some("image_user_id_unresolved")),
    };
    let health = &image["config"]["Healthcheck"];
    if !health.is_null() && !health.is_object() {
        return Err(BAD);
    }
    let healthcheck = match array(&health["Test"])? {
        [] => Healthcheck::Unspecified,
        [disabled] if disabled == "NONE" => Healthcheck::Disabled,
        [mode, command @ ..]
            if (mode == "CMD" || mode == "CMD-SHELL")
                && !command.is_empty()
                && command.iter().all(Value::is_string) =>
        {
            Healthcheck::Configured
        }
        _ => return Err(BAD),
    };
    Ok((Configuration { user, healthcheck }, gap))
}

pub(super) fn secrets(
    root: &Path,
    exe: &Path,
    image: &Value,
) -> Result<(Secrets, Option<&'static str>)> {
    use SecretSource::{BuildHistory, RuntimeConfiguration};
    if !image["config"].is_null() && !image["config"].is_object() {
        return Err(BAD);
    }
    let mut batch = Batch::new(root)?;
    let mut origins = Vec::new();
    let mut skipped = 0;
    let mut stage = |field: &Value, origin| -> Result<()> {
        match field {
            Value::Null => (),
            Value::String(text) if text.is_empty() => (),
            Value::String(text) => {
                if batch.add(text.as_bytes())?.is_some() {
                    origins.push(origin);
                } else {
                    skipped += 1;
                }
            }
            _ => skipped += 1,
        }
        Ok(())
    };
    let cfg = &image["config"];
    for field in ["User", "WorkingDir", "StopSignal"] {
        stage(&cfg[field], RuntimeConfiguration)?;
    }
    for field in [
        &cfg["Env"],
        &cfg["Entrypoint"],
        &cfg["Cmd"],
        &cfg["Healthcheck"]["Test"],
    ] {
        for value in array(field)? {
            stage(value, RuntimeConfiguration)?;
        }
    }
    if let Some(labels) = cfg["Labels"].as_object() {
        for value in labels.values() {
            stage(value, RuntimeConfiguration)?;
        }
    } else if !cfg["Labels"].is_null() {
        return Err(BAD);
    }
    stage(&image["author"], BuildHistory)?;
    for row in array(&image["history"])? {
        if !row.is_object() {
            return Err(BAD);
        }
        for field in ["created_by", "comment", "author"] {
            stage(&row[field], BuildHistory)?;
        }
    }
    let findings = batch
        .scan(root, exe)?
        .into_iter()
        .map(|hit| SecretFinding {
            rule: hit.rule,
            source: origins[hit.index],
            layer: None,
            occurrence: hit.index + 1,
            line: hit.line,
        })
        .collect();
    Ok((
        Secrets {
            scanned: batch.len(),
            skipped,
            findings,
        },
        (skipped > 0).then_some("image_secret_scan_incomplete"),
    ))
}

fn array(value: &Value) -> Result<&[Value]> {
    if value.is_null() {
        Ok(&[])
    } else {
        value.as_array().map(Vec::as_slice).ok_or(BAD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn user_reports_categories_without_emitting_user_strings() {
        for (raw, expected, gap) in [
            ("", "root", None),
            ("00:1000", "root", None),
            ("root:wheel", "root", None),
            ("10001:10001", "numeric_non_root", None),
            (
                "masked-user:group",
                "name_only",
                Some("image_user_id_unresolved"),
            ),
        ] {
            let (cfg, actual_gap) = inspect(&json!({"config":{"User":raw}})).unwrap();
            assert_eq!(
                serde_json::to_value(&cfg).unwrap(),
                json!({"user":expected,"healthcheck":"unspecified"})
            );
            assert_eq!(actual_gap, gap);
        }
        assert!(inspect(&json!({"config":{"User":":0"}})).is_err());
        let (cfg, _) = inspect(&json!({
            "config":{"Healthcheck":{"Test":["CMD-SHELL","never output this command"]}}
        }))
        .unwrap();
        assert_eq!(
            serde_json::to_value(cfg).unwrap()["healthcheck"],
            "configured"
        );
    }
}
