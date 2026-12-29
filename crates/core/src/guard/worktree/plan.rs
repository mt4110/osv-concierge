//! Required checks are determined entirely by the frozen input.
use crate::guard::{Check, Key, paths};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Inventory the root before planning individual files. A manifest without a
/// corresponding lock still requires a dependency result, even if it is empty.
#[derive(Default)]
pub struct RootLocks {
    npm: usize,
    cargo: bool,
}

impl RootLocks {
    pub fn collect<'a>(paths: impl Iterator<Item = &'a [u8]>) -> Self {
        let mut locks = Self::default();
        for path in paths {
            match path {
                b"package-lock.json" | b"npm-shrinkwrap.json" => locks.npm += 1,
                b"Cargo.lock" => locks.cargo = true,
                _ => {}
            }
        }
        locks
    }

    pub fn conflicting_npm(&self) -> bool {
        self.npm > 1
    }

    pub fn plan(
        &self,
        file: usize,
        path: &[u8],
        bytes: Option<&[u8]>,
        gap: Option<&'static str>,
    ) -> Vec<Key> {
        let mut keys = tasks(file, path, bytes, gap);
        let missing = match path {
            b"package.json" if self.npm == 0 => "npm_lock_missing",
            b"Cargo.toml" if !self.cargo => "cargo_lock_missing",
            _ => return keys,
        };
        keys.push(Key {
            file,
            check: Check::Dependency,
            input: keys
                .first()
                .map(|task| task.input)
                .unwrap_or_else(|| Sha256::digest([]).into()),
            policy: missing,
        });
        keys
    }
}

/// Checks for one file. Use RootLocks::plan when planning a whole snapshot.
pub fn tasks(
    file: usize,
    path: &[u8],
    bytes: Option<&[u8]>,
    gap: Option<&'static str>,
) -> Vec<Key> {
    let mut required = Vec::new();
    if paths::private(path) {
        return required;
    }

    let input = Sha256::digest(bytes.unwrap_or_default()).into();
    let mut require = |check, policy| {
        required.push(Key {
            file,
            check,
            input,
            policy,
        });
    };
    let Some(bytes) = bytes.filter(|_| gap.is_none()) else {
        require(Check::Input, gap.unwrap_or("unknown_input"));
        return required;
    };

    if !bytes.is_empty() {
        require(Check::Secret, crate::guard::GITLEAKS_POLICY);
    }
    // A name such as dockerfile.rs or .github/workflows/Dockerfile.yml
    // also requires its language-specific check, even if Trivy cannot parse it.
    if paths::dockerfile(path) {
        require(Check::Dockerfile, "trivy-0.77.0-embedded");
    }

    let name = path.rsplit(|b| *b == b'/').next().unwrap_or_default();
    let suffix = name
        .iter()
        .rposition(|b| *b == b'.')
        .map(|dot| name[dot + 1..].to_ascii_lowercase())
        .unwrap_or_default();
    let gap = match name {
        b"Cargo.lock" | b"package-lock.json" | b"npm-shrinkwrap.json" if path == name => {
            require(Check::Dependency, "osv-lock-v1");
            None
        }
        b"Cargo.lock" | b"package-lock.json" | b"npm-shrinkwrap.json" => Some("nested_lockfile"),
        b"pnpm-lock.yaml"
        | b"bun.lockb"
        | b"go.mod"
        | b"go.sum"
        | b"Package.resolved"
        | b"packages.lock.json"
        | b"conda-lock.yml"
        | b"conda-lock.yaml"
        | b"vcpkg-lock.json"
        | b".terraform.lock.hcl" => Some("unsupported_lockfile"),
        b"action.yml" | b"action.yaml" => {
            require(Check::Workflow, "zizmor-local-v1");
            None
        }
        _ => match suffix.as_slice() {
            b"yml" | b"yaml" if path.strip_prefix(b".github/workflows/") == Some(name) => {
                require(Check::Workflow, "zizmor-local-v1");
                None
            }
            b"rs" | b"js" | b"jsx" | b"ts" | b"tsx" | b"mjs" | b"cjs" => {
                require(Check::Code, "opengrep-local-v1");
                None
            }
            b"lock" | b"lockfile" => Some("unsupported_lockfile"),
            b"sh" | b"bash" | b"zsh" | b"fish" | b"ps1" | b"py" | b"pyi" | b"go" | b"rb"
            | b"php" | b"java" | b"kt" | b"kts" | b"scala" | b"groovy" | b"cs" | b"fs" | b"fsx"
            | b"c" | b"h" | b"cc" | b"cpp" | b"hpp" | b"m" | b"mm" | b"swift" | b"dart"
            | b"lua" | b"pl" | b"pm" | b"ex" | b"exs" | b"erl" | b"hrl" | b"clj" | b"cljs"
            | b"hs" | b"ml" | b"mli" | b"zig" | b"sol" | b"r" | b"jl" | b"vue" | b"svelte"
            | b"sql" | b"mts" | b"cts" => Some("unsupported_language"),
            _ => None,
        },
    };
    if let Some(gap) = gap.or_else(|| bytes.is_empty().then_some("empty_file")) {
        require(Check::Input, gap);
    }
    required
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freezes_exact_checks_for_supported_formats() {
        for (path, expected) in [
            (b"Cargo.lock".as_slice(), Check::Dependency),
            (b"package-lock.json", Check::Dependency),
            (b"npm-shrinkwrap.json", Check::Dependency),
            (b"images/test.Dockerfile", Check::Dockerfile),
            (b"src/a.rs", Check::Code),
            (b"src/\xff.tsx", Check::Code),
            (b".github/workflows/build.yml", Check::Workflow),
            (b"tools/custom/action.yaml", Check::Workflow),
        ] {
            let keys = tasks(3, path, Some(b"fixture\n"), None);
            assert_eq!(keys.len(), 2);
            assert_eq!(keys[0].check, Check::Secret);
            assert_eq!(keys[1].check, expected);
            assert!(keys.iter().all(|key| key.file == 3));
            assert_eq!(keys[0].input, keys[1].input);
            assert_ne!(
                keys[0].input,
                tasks(3, path, Some(b"changed"), None)[0].input
            );
        }
        let keys = tasks(3, b"configs/build.yml", Some(b"fixture"), None);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].check, Check::Secret);
    }

    #[test]
    fn ambiguous_names_keep_both_checks() {
        for (path, check) in [
            (b"src/dockerfile.rs".as_slice(), Check::Code),
            (b"Dockerfile.prod.ts", Check::Code),
            (b".github/workflows/Dockerfile.yml", Check::Workflow),
        ] {
            let keys = tasks(1, path, Some(b"source"), None);
            assert_eq!(
                keys.iter().map(|key| key.check).collect::<Vec<_>>(),
                [Check::Secret, Check::Dockerfile, check]
            );
            let empty = tasks(1, path, Some(b""), None);
            assert_eq!(empty.len(), 3);
            assert_eq!(empty[2].policy, "empty_file");
        }
    }

    #[test]
    fn gaps_do_not_silence_secret_checks_or_hide_empty_inputs() {
        for (path, reason) in [
            (b"nested/Cargo.lock".as_slice(), "nested_lockfile"),
            (b"pnpm-lock.yaml", "unsupported_lockfile"),
            (b"go.mod", "unsupported_lockfile"),
            (b"src/example.go", "unsupported_language"),
        ] {
            let keys = tasks(1, path, Some(b"fixture"), None);
            assert_eq!(keys.len(), 2);
            assert_eq!(keys[0].check, Check::Secret);
            assert_eq!((keys[1].check, keys[1].policy), (Check::Input, reason));
            let empty = tasks(1, path, Some(b""), None);
            assert_eq!(empty.len(), 1);
            assert_eq!((empty[0].check, empty[0].policy), (Check::Input, reason));
        }
        let keys = tasks(1, b"Dockerfile", None, Some("symlink_input"));
        assert_eq!(keys.len(), 1);
        assert_eq!(
            (keys[0].check, keys[0].policy),
            (Check::Input, "symlink_input")
        );
        for (path, check) in [
            (b"Cargo.lock".as_slice(), Check::Dependency),
            (b"app.ts", Check::Code),
            (b".github/workflows/build.yml", Check::Workflow),
        ] {
            let keys = tasks(1, path, Some(b""), None);
            assert_eq!(keys[0].check, check);
            assert_eq!(
                (keys[1].check, keys[1].policy),
                (Check::Input, "empty_file")
            );
        }
        assert!(tasks(1, b"deep/.private_docs/a.rs", Some(b"fixture"), None).is_empty());
    }
}
