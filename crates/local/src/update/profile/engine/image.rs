//! Resolve only an explicit local ID or a built-in content pin. Never pull, build,
//! enumerate images or use a mutable tag from the project or the local daemon.
use super::{Docker, Engine, valid_digest};
use crate::update::runner::limited;
use concierge_core::release::Kind;
use std::time::Duration;

struct Pin {
    repository: &'static str,
    tag: &'static str,
    digest: &'static str,
}

// Linux test images. Pin the distribution digest rather than a mutable tag.
const NODE: Pin = Pin {
    repository: "node",
    tag: "22-bookworm-slim",
    digest: "sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e",
};
const RUST: Pin = Pin {
    repository: "rust",
    tag: "1.98",
    digest: "sha256:a8a5f0a1e5fe7dfe1d352591e4a1c7dd2c08fd70475cae872cf3458ba0df0546",
};

impl Engine<'_> {
    pub(in crate::update) fn test_image(
        self,
        kind: Kind,
        explicit: Option<&str>,
    ) -> Result<(String, String), String> {
        let pin = match kind {
            Kind::Next => NODE,
            Kind::Rust => RUST,
        };
        let requested = explicit.unwrap_or(pin.digest);
        let socket = self.resolve(requested)?;
        let docker = Docker::local(requested, &socket)?;
        let id = choose(
            requested,
            explicit.is_none().then_some(&pin),
            &socket,
            |reference| {
                let mut inspect = docker.command();
                inspect.current_dir("/").args([
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}} {{.Os}} {{json .RepoDigests}}",
                    reference,
                ]);
                let output = limited(inspect, None, Duration::from_secs(10), 64 * 1024)?;
                if output.failure.is_some() {
                    return Err(
                        "テストイメージの確認が中断されました。Docker を確認してください。".into(),
                    );
                }
                Ok((output.code == Some(0)).then_some(output.stdout))
            },
        )?;
        Ok((id, socket))
    }
}

const INVALID: &str = "Linux テストイメージの ID を検証できません。--test-image で信頼できるローカルイメージの完全な sha256 ID を指定してください。";

fn choose(
    requested: &str,
    default: Option<&Pin>,
    socket: &str,
    mut inspect: impl FnMut(&str) -> Result<Option<Vec<u8>>, String>,
) -> Result<String, String> {
    if !valid_digest(requested) {
        return Err(INVALID.into());
    }
    // The containerd image store can expose the pinned digest as the ID itself,
    // including for an image without any tags or repository names.
    if let Some(bytes) = inspect(requested)? {
        let (id, _) = linux_image(&bytes)?;
        return if id == requested {
            Ok(id.into())
        } else {
            Err(INVALID.into())
        };
    }
    let pin = default.ok_or("指定したテストイメージが見つかりません。--socket と --test-image の ID を確認してください。")?;
    let name = format!("{}@{}", pin.repository, pin.digest);
    let full = format!("docker.io/library/{name}");
    // Other stores distinguish the pulled digest from the local config ID.
    // Bind both to the same inspection, then run only by the immutable ID.
    if let Some(bytes) = inspect(&full)? {
        let (id, digests) = linux_image(&bytes)?;
        let digests: Vec<String> = serde_json::from_str(digests).map_err(|_| INVALID)?;
        // Docker can retain a tag in RepoDigests even after a pull by digest.
        let tagged = format!("{}:{}@{}", pin.repository, pin.tag, pin.digest);
        if digests.iter().any(|d| {
            let d = d.strip_prefix("docker.io/library/").unwrap_or(d);
            d == name || d == tagged
        }) {
            return Ok(id.into());
        }
        return Err(INVALID.into());
    }
    // No implicit network access. Show a command for this daemon only.
    let host = socket.replace('\'', "'\\''");
    Err(format!(
        "隔離テスト用の {} イメージがありません。取得できる環境で次を実行して再試行してください。\n  docker --host 'unix://{host}' pull {full}\n既存のイメージを使う場合は --test-image に完全な sha256 ID を指定してください。",
        pin.repository
    ))
}

fn linux_image(bytes: &[u8]) -> Result<(&str, &str), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?.trim();
    let (id, digests) = text.split_once(" linux ").ok_or(INVALID)?;
    if !valid_digest(id) || digests.contains(['\n', '\r']) {
        return Err(INVALID.into());
    }
    Ok((id, digests))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_pins_need_no_tag() {
        for pin in [NODE, RUST] {
            let id = choose(pin.digest, Some(&pin), "/s", |reference| {
                assert_eq!(reference, pin.digest);
                Ok(Some(format!("{} linux null\n", pin.digest).into_bytes()))
            })
            .unwrap();
            assert_eq!(id, pin.digest);
        }
    }

    #[test]
    fn only_the_official_reference_can_resolve_a_different_local_id() {
        let id = format!("sha256:{}", "1".repeat(64));
        for (repo, ok) in [
            ("node", true),
            ("node:22-bookworm-slim", true),
            ("docker.io/library/node", true),
            ("docker.io/library/node:22-bookworm-slim", true),
            ("node:latest", false),
            ("example.org/node", false),
            ("rust", false),
        ] {
            let result = choose(NODE.digest, Some(&NODE), "/s", |reference| {
                if reference == NODE.digest {
                    return Ok(None);
                }
                assert_eq!(reference, format!("docker.io/library/node@{}", NODE.digest));
                Ok(Some(
                    format!("{id} linux [\"{repo}@{}\"]\n", NODE.digest).into_bytes(),
                ))
            });
            assert_eq!(result.as_deref().ok(), ok.then_some(id.as_str()));
        }
    }

    #[test]
    fn never_fall_back_from_an_explicit_id_or_accept_ambiguous_output() {
        assert!(
            Engine::Start("desktop")
                .test_image(Kind::Rust, Some("rust:1"))
                .is_err()
        );
        assert!(choose("rust:1", None, "/s", |_| panic!()).is_err());
        for output in [
            None,
            Some(format!("{} linux []", RUST.digest)),
            Some(format!("{} windows []", NODE.digest)),
            Some(format!(
                "{} linux []\n{} linux []",
                NODE.digest, NODE.digest
            )),
        ] {
            let err = choose(NODE.digest, None, "/s", |reference| {
                assert_eq!(reference, NODE.digest);
                Ok(output.clone().map(String::into_bytes))
            })
            .unwrap_err();
            assert!(!err.contains("pull"));
        }
    }

    #[test]
    fn missing_default_explains_how_to_install_without_running_pull() {
        let err = choose(RUST.digest, Some(&RUST), "/a'b", |_| Ok(None)).unwrap_err();
        assert!(
            err.contains("docker --host 'unix:///a'\\''b' pull docker.io/library/rust@sha256:")
        );
        assert!(err.contains("--test-image"));
        assert!(!err.contains("latest"));
    }
}
