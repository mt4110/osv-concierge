//! npm installation and the selected project script run inside the same sandbox.
mod cache;

use super::review_sandbox::Sandbox;
use cache::Cache;
use concierge_core::update::Capture;
use std::{fs::File, io, path::Path};

pub(in crate::update) const LOOPBACK_PROBE: &[u8] = include_bytes!("loopback_probe.cjs");
const SCRIPT: &str = r#"
cd /work
tar -xf -
node /work/net-probe.cjs || exit 24
cd /work/project
node -e 'const scripts = require("./package.json").scripts;
if (typeof scripts?.[process.argv[1]] !== "string" || !scripts[process.argv[1]].trim()) process.exit(1)' "$1" || exit 25
npm ci --offline --ignore-scripts --no-audit --no-fund --include=dev || exit 20
node -e '
const [name, version] = process.argv.slice(1);
const pkg = require("./node_modules/" + name + "/package.json");
if (pkg.name !== name || pkg.version !== version) process.exit(1);
' "$2" "$3" || exit 21
printf '%s\n' 'concierge: npm ci passed'
npm run --offline --ignore-scripts --no-audit --no-fund "$1" || exit 22
"#;

pub(in crate::update) struct NpmReview<'a> {
    sandbox: Sandbox<'a>,
    cache: Cache,
}

impl<'a> NpmReview<'a> {
    pub(in crate::update) fn new(
        image: &'a str,
        socket: &str,
        cache: &Path,
    ) -> Result<Self, String> {
        Ok(Self {
            sandbox: Sandbox::new(image, socket)?,
            cache: Cache::open(cache)?,
        })
    }

    pub(in crate::update) fn recipe(&self, scope: &str) -> String {
        self.sandbox.recipe("npm/v1", scope, SCRIPT, LOOPBACK_PROBE)
    }

    pub(in crate::update) fn append_cache(
        &self,
        tar: &mut tar::Builder<File>,
        lock: &[u8],
    ) -> io::Result<()> {
        self.cache.append(tar, lock)
    }

    pub(in crate::update) fn test(
        &self,
        archive: File,
        script: &str,
        package: &str,
        version: &str,
    ) -> Result<Capture, String> {
        self.sandbox.run(
            archive,
            SCRIPT,
            &[script, package, version],
            &[
                "npm_config_cache=/work/npm-cache",
                "npm_config_offline=true",
                "npm_config_ignore_scripts=true",
                "npm_config_registry=https://registry.npmjs.org/",
                "npm_config_userconfig=/dev/null",
                "npm_config_globalconfig=/work/home/npm-global.rc",
                "npm_config_update_notifier=false",
                "NEXT_TELEMETRY_DISABLED=1",
                "CI=true",
            ],
        )
    }
}
