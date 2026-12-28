//! The only network input for daily DB setup. No project paths, credentials or custom URLs.
use super::super::{bundle::DATABASE_LIMIT, runner::limited};
use concierge_core::{
    release::Kind,
    update::{Capture, Failure},
};
use serde_json::Value;
use std::{env, process::Command, time::Duration};

const TIMEOUT: u64 = 180;
const BAD_DATE: &str = "OSV DB の公開日時を確認できません。登録済みの DB は変更しません。";

pub(super) fn fetch(kind: Kind) -> Result<(Vec<u8>, u64), String> {
    let output = limited(
        command(kind)?,
        None,
        Duration::from_secs(TIMEOUT + 5),
        DATABASE_LIMIT,
    )
    .map_err(
        |_| "OSV DB の取得には curl 7.83 以降が必要です。インストールと PATH を確認してください。",
    )?;
    unpack(output).map_err(str::to_owned)
}

fn command(kind: Kind) -> Result<Command, String> {
    let url = match kind {
        Kind::Next => "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
        Kind::Rust => "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip",
    };
    let paths = env::var_os("PATH").unwrap_or_default();
    let exe = env::split_paths(&paths)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("curl"))
        .find(|file| file.is_file())
        .ok_or(
            "OSV DB の取得には curl 7.83 以降が必要です。インストールと PATH を確認してください。",
        )?;
    let mut cmd = Command::new(exe);
    // Disable .curlrc before all other options, including any proxy or redirect policy.
    // Keep the body in its original stdout buffer and parse metadata separately.
    cmd.env_clear().args([
        "--disable",
        "--silent",
        "--fail",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "15",
        "--max-time",
        &TIMEOUT.to_string(),
        "--max-filesize",
        &DATABASE_LIMIT.to_string(),
        "--write-out",
        r"%{stderr}%{http_code}\n%{header_json}",
        "--url",
        url,
    ]);
    Ok(cmd)
}

fn unpack(output: Capture) -> Result<(Vec<u8>, u64), &'static str> {
    match (output.failure, output.code) {
        (Some(Failure::Timeout), _) | (_, Some(28)) => {
            return Err("OSV DB の取得が時間切れになりました。回線を確認して再試行してください。");
        }
        (Some(Failure::OutputLimit), _) | (_, Some(63)) => {
            return Err("OSV DB の取得サイズが上限を超えました。");
        }
        (None, Some(0)) => {}
        _ => return Err("OSV DB の HTTPS 取得に失敗しました。接続と証明書を確認してください。"),
    }
    let meta = output
        .stderr
        .strip_prefix(b"200\n")
        .ok_or("OSV DB の配布元から正常な応答がありません。リダイレクトは許可していません。")?;
    let headers: Value = serde_json::from_slice(meta)
        .map_err(|_| "HTTP ヘッダーを読めません。curl 7.83 以降が必要です。")?;
    let single = |name: &str| match headers[name].as_array()?.as_slice() {
        [v] => v.as_str(),
        _ => None,
    };
    let modified = single("last-modified")
        .and_then(http_date)
        .ok_or(BAD_DATE)?;
    let body = output.stdout;
    if !body.starts_with(b"PK\x03\x04")
        || (headers.get("content-length").is_some()
            && single("content-length").and_then(|s| s.parse().ok()) != Some(body.len()))
    {
        return Err("OSV DB の ZIP 形式または取得サイズが不正です。");
    }
    Ok((body, modified))
}

// Strict IMF-fixdate, e.g. Sun, 06 Nov 1994 08:49:37 GMT. Never infer freshness
// from the download time, local timezone or filesystem timestamps.
fn http_date(s: &str) -> Option<u64> {
    if !s.is_ascii()
        || s.len() != 29
        || &s[3..5] != ", "
        || &s[7..8] != " "
        || &s[11..12] != " "
        || &s[16..17] != " "
        || &s[19..20] != ":"
        || &s[22..23] != ":"
        || &s[25..] != " GMT"
    {
        return None;
    }
    let number = |field: &str| {
        field
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| field.parse::<u64>().ok())
            .flatten()
    };
    let day = number(&s[5..7])?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == &s[8..11])?;
    let year = number(&s[12..16])?;
    let hour = number(&s[17..19])?;
    let minute = number(&s[20..22])?;
    let second = number(&s[23..25])?;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let lengths = [
        31,
        28 + u64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year < 1970
        || !(1..=lengths[month]).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let leaps = |n: u64| n / 4 - n / 100 + n / 400;
    let days = (year - 1970) * 365 + leaps(year - 1) - leaps(1969)
        + lengths[..month].iter().sum::<u64>()
        + day
        - 1;
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];
    (weekday == &s[..3]).then_some(days * 86400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_exact_utc_dates_with_consistent_weekdays() {
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784111777));
        assert_eq!(http_date("Tue, 29 Feb 2000 00:00:00 GMT"), Some(951782400));
        for invalid in [
            "Tue, 29 Feb 2100 00:00:00 GMT",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 06 Nov 1994 +8:49:37 GMT",
            "Mon, 06 Nov 1994 08:49:37 GMT",
            "Thu, 01 Jan 1970 24:00:00 GMT",
            "Thu, 01 Jan 1970 00:00:60 GMT",
            "invalid",
        ] {
            assert_eq!(http_date(invalid), None, "{invalid}");
        }
    }

    fn response() -> Capture {
        let data = include_bytes!("../../../../../tests/fixtures/update/npm-osv.zip");
        let metadata = json!({
            "last-modified": ["Sun, 06 Nov 1994 08:49:37 GMT"],
            "content-length": [data.len().to_string()]
        });
        Capture {
            code: Some(0),
            failure: None,
            stdout: data.to_vec(),
            stderr: format!("200\n{metadata}").into_bytes(),
        }
    }

    #[test]
    fn reject_redirects_missing_or_ambiguous_headers_and_incomplete_bodies() {
        let result = response();
        let ptr = result.stdout.as_ptr();
        let (data, stamp) = unpack(result).unwrap();
        assert_eq!(ptr, data.as_ptr());
        assert_eq!(stamp, 784111777);
        for bad in [
            "302\n{}",
            "200\n{}",
            "200\n%{header_json}",
            "200\n{\"last-modified\":[\"Sun, 06 Nov 1994 08:49:37 GMT\",\"Sun, 06 Nov 1994 08:49:37 GMT\"]}",
        ] {
            let mut output = response();
            output.stderr = bad.as_bytes().to_vec();
            assert!(unpack(output).is_err());
        }
        let mut bad = response();
        bad.stdout[0] = 0;
        assert!(unpack(bad).is_err());
        let mut short = response();
        short.stdout.pop();
        assert!(unpack(short).is_err());
        let mut failed = response();
        failed.failure = Some(Failure::Timeout);
        assert!(unpack(failed).is_err());
    }
}
