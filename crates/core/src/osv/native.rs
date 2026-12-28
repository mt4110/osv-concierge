//! Match OSV records against only the locked coordinates, independent of ZIP and IO.
#[cfg(test)]
mod tests;
use super::{
    Advisory, Entry, Package, Report, Source,
    ranges::{Range, affected},
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec,
    vec::Vec,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Record {
    id: String,
    schema_version: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<Identity>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ranges: Vec<Range>,
}

#[derive(Deserialize)]
struct Identity {
    ecosystem: String,
    name: String,
}

type Hits<'a> = BTreeMap<&'a Package, BTreeMap<String, Vec<String>>>;

/// The control is evaluated alongside real dependencies, but never enters the report.
pub struct Matcher<'a> {
    packages: BTreeMap<&'a str, Hits<'a>>,
    ecosystem: &'static str,
    seen_ecosystem: bool,
    control: Option<(&'static str, &'static str, &'static str)>,
}

impl<'a> Matcher<'a> {
    pub fn new(
        kind: crate::release::Kind,
        packages: &'a BTreeSet<Package>,
        require_control: bool,
    ) -> Result<Self, &'static str> {
        use crate::release::Kind;
        let (ecosystem, control) = match kind {
            Kind::Next => ("npm", ("lodash", "4.17.15", "GHSA-35jh-r3h4-6jhm")),
            Kind::Rust => ("crates.io", ("time", "0.1.44", "RUSTSEC-2020-0071")),
        };
        let mut index = BTreeMap::<&str, Hits<'a>>::new();
        for p in packages {
            if p.ecosystem != ecosystem
                || p.name.is_empty()
                || semver::Version::parse(&p.version).is_err()
            {
                return Err("依存の種類またはバージョンを解釈できません。");
            }
            index.entry(&p.name).or_default().insert(p, BTreeMap::new());
        }
        Ok(Self {
            packages: index,
            ecosystem,
            seen_ecosystem: false,
            control: require_control.then_some(control),
        })
    }

    pub fn push(&mut self, filename_id: &str, bytes: &[u8]) -> Result<(), &'static str> {
        let record: Record = serde_json::from_slice(bytes)
            .map_err(|_| "OSV レコードの JSON または型が不正です。")?;
        if record.id != filename_id
            || record.id.is_empty()
            || record.id.chars().any(char::is_control)
            || record
                .schema_version
                .as_ref()
                .is_some_and(|v| !semver::Version::parse(v).is_ok_and(|version| version.major == 1))
        {
            return Err("OSV レコードの ID またはスキーマが不正です。");
        }
        if let Some(t) = record.withdrawn {
            // Parse offset dates with the existing TOML parser, requiring RFC 3339 time and zone.
            if !matches!(t.as_bytes().get(10), Some(b'T' | b't'))
                || t.as_bytes().get(16) != Some(&b':')
                || !t
                    .parse::<toml::value::Datetime>()
                    .is_ok_and(|d| d.date.is_some() && d.time.is_some() && d.offset.is_some())
            {
                return Err("OSV の取り下げ日時が不正です。");
            }
            return Ok(());
        }
        for item in record.affected {
            let Some(p) = item.package else { continue };
            if p.ecosystem != self.ecosystem {
                continue;
            }
            self.seen_ecosystem = true;
            if let Some((name, version, id)) = self.control
                && p.name == name
                && record.id == id
                && affected(&item.versions, &item.ranges, version)?
            {
                self.control = None;
            }
            let Some(versions) = self.packages.get_mut(p.name.as_str()) else {
                continue;
            };
            for (package, hits) in versions.iter_mut() {
                if affected(&item.versions, &item.ranges, &package.version)? {
                    hits.entry(record.id.clone())
                        .or_insert_with(|| record.aliases.clone());
                }
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Report, &'static str> {
        if !self.seen_ecosystem || self.control.is_some() {
            return Err(
                "対象の OSV DB または確認用勧告が見つかりません。DB の種類・収録範囲を確認してください。",
            );
        }
        let packages = self
            .packages
            .into_values()
            .flatten()
            .map(|(p, hits)| Entry {
                package: p.clone(),
                vulnerabilities: hits
                    .into_iter()
                    .map(|(id, aliases)| Advisory { id, aliases })
                    .collect(),
                groups: Vec::new(),
            })
            .collect();
        Ok(Report {
            results: vec![Source { packages }],
        })
    }
}
