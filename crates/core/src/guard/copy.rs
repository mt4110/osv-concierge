//! Optional explanatory link only. Ambiguous build contexts never affect detection.
use alloc::{collections::BTreeMap, string::String};

pub fn copies(dockerfile: &[u8]) -> BTreeMap<String, u32> {
    parse(dockerfile).unwrap_or_default()
}

fn parse(bytes: &[u8]) -> Option<BTreeMap<String, u32>> {
    let src = core::str::from_utf8(bytes).ok()?;
    if src.contains(['\\', '\0', '`']) || src.contains("<<") {
        return None;
    }
    let mut found = BTreeMap::new();
    let mut from = false;
    for (idx, line) in src.lines().enumerate() {
        let mut words = line.split_ascii_whitespace();
        let Some(op) = words.next() else { continue };
        if op.starts_with('#') {
            if line.contains('=') {
                return None;
            }
            continue;
        }
        if op.eq_ignore_ascii_case("FROM") {
            if from || words.count() != 1 {
                return None;
            }
            from = true;
        } else if from && op.eq_ignore_ascii_case("COPY") {
            let source = words.next()?;
            if words.count() != 1 || source.starts_with('-') {
                continue;
            }
            let clean = source.strip_prefix("./").unwrap_or(source);
            if clean.split('/').any(|c| matches!(c, "" | "." | ".."))
                || !clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
            {
                continue;
            }
            if found.insert(String::from(clean), idx as u32 + 1).is_some() {
                return None;
            }
        }
    }
    Some(found)
}

#[cfg(test)]
#[test]
fn only_literal_sources_in_one_unambiguous_stage() {
    let parsed = copies(b"FROM scratch\nCOPY ./app.env /etc/app.env\n");
    assert_eq!(parsed.get("app.env"), Some(&2));
    for input in [
        "FROM base\nCOPY --from=build app.env /app",
        "FROM base\nCOPY *.env /app",
        "FROM base\nCOPY app.env /app\nCOPY ./app.env /etc",
        "FROM base\nCOPY app.env /app\nFROM scratch",
        "FROM base\nCOPY $FILE /app",
        "FROM base\nRUN <<END\nCOPY app.env /app\nEND",
        "FROM base\nCOPY ../app.env /app",
        "# syntax=custom\nFROM base\nCOPY app.env /app",
    ] {
        assert!(copies(input.as_bytes()).is_empty());
    }
}
