//! Cargo recipe for the offline loopback sandbox.
use super::review_sandbox::Sandbox;
use concierge_core::update::Capture;
use std::fs::File;

pub(in crate::update) const LOOPBACK_PROBE: &[u8] = include_bytes!("loopback_probe.rs");
const SCRIPT: &str = r#"
cd /work
if command -v rustup >/dev/null; then
    rustc_path=$(rustup which rustc) || exit 24
    export PATH="${rustc_path%/*}:$PATH"
fi
tar -xf -
rustc --edition=2024 /work/net-probe.rs -o /work/net-probe || exit 24
/work/net-probe || exit 24
rustc --version
cd /work/project
exec cargo test --workspace --frozen --jobs 1 --no-fail-fast "$@"
"#;

pub(in crate::update) struct RustReview<'a> {
    sandbox: Sandbox<'a>,
}

impl<'a> RustReview<'a> {
    pub(in crate::update) fn new(image: &'a str, socket: &str) -> Result<Self, String> {
        Ok(Self {
            sandbox: Sandbox::new(image, socket)?,
        })
    }

    pub(in crate::update) fn recipe(&self, scope: &str) -> String {
        self.sandbox
            .recipe("cargo/v2", scope, SCRIPT, LOOPBACK_PROBE)
    }

    pub(in crate::update) fn test(
        &self,
        archive: File,
        test: Option<&str>,
    ) -> Result<Capture, String> {
        let args = match test {
            Some(name) => vec!["--test", name],
            None => vec!["--all-targets"],
        };
        self.sandbox.run(
            archive,
            SCRIPT,
            &args,
            &[
                "CARGO_HOME=/work/home/cargo",
                "CARGO_NET_OFFLINE=true",
                "CARGO_CACHE_AUTO_CLEAN_FREQUENCY=never",
                "CARGO_TARGET_DIR=/work/build",
                "CARGO_INCREMENTAL=0",
                "CARGO_TERM_COLOR=never",
                "RUST_TEST_THREADS=1",
            ],
        )
    }
}
