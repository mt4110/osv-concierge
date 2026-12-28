# osv-concierge

[日本語のREADME](README.md) · [MIT License](LICENSE)

A free, local security tool for everyday development. Check staged changes, dependencies, source code, configuration, container images and distribution artifacts, and test proposed dependency updates in isolation. The tool verifies managed scanners and reports gaps in coverage.

The [Apple Silicon and GNU/Linux x86_64 preview](docs/guard.md) adds `guard` for working files and `guard --staged` for the Git index. Linux testing used a Debian-compatible x86_64 VM, Bubblewrap and unprivileged user namespaces. For dependency checks within `guard`, install the official root-owned executable at `/usr/local/bin/osv-scanner` on Linux. If you received the private signed Linux kit, follow the [offline installation steps](docs/guard.md#linux-配布版の初回導入). The kit is not publicly distributed. A root package.json or Cargo.toml without its lockfile leaves dependency coverage incomplete. `setup` prepares OSV data. `setup --guard` checks the local kit without installing it. The commands below work without that kit.

## Everyday use

[Automatic LTS updates](docs/ci-lts.md) require a separate opt-in installation. No stable LTS is available yet. Source installs do not schedule network requests.

Install from the repository root with `cargo install --path . --locked` and put [OSV-Scanner v2](https://google.github.io/osv-scanner/installation/) on your PATH. The source build requires a toolchain that supports Rust 2024 and a system linker.

1. **Check dependencies.** Run this in the directory containing the lockfile.

   ```sh
   osv-concierge check
   ```

   The scan uses a registered local database. To explicitly fetch the public database and scan, run `osv-concierge setup`. See the [Japanese guide](docs/daily-use.md) for registering a local ZIP. Exit 3 means an advisory or blocking Git change was found. Exit 4 means the result is incomplete.

2. **Inspect what you staged.** After staging your changes, run this at the Git root.

   ```sh
   osv-concierge pre-commit
   ```

   This checks changes to npm dependency sources, integrity values and install-script flags. Warnings alone or no applicable changes return 0. The installed hook runs this npm-only check. Use `osv-concierge git-diff` for JSON and `check` for advisories.

3. **Evaluate an update.** Prepare local Docker, the test image and the dependency cache, then run this from the project directory.

   ```sh
   osv-concierge review
   ```

   Use `--package NAME` to focus on a known dependency. Verify the remaining advisories and the test scope before adopting a candidate. Exit 0 can mean either no advisories (tests skipped) or one recommended update. Other advisories can remain. Changes are applied manually.

Docker provides the isolated update-test environment. The guard preview scans saved Docker images offline for Debian and Alpine OS packages, installed npm dependencies, declared runtime settings, and secrets. Results distinguish secrets in the final filesystem from those in historical layers. [Offline image scanning guide](docs/guard.md#保存済みイメージの中身を見る)

In the preview, `guard --artifact` uses a separately approved ClamAV LTS bundle. Passing requires a trusted artifact digest. The report identifies stale definitions, encrypted members, and skipped content. [Artifact scanning guide](docs/guard.md#配布前の成果物を調べる)

In the preview, use `guard --guest-inventory` with Trivy and its local database to scan a signed Debian VM inventory offline. Guest identity, capture freshness, and Debian package advisories are checked separately. [VM inventory scanning guide](docs/guard.md#保存したvmゲスト台帳を見る)

Use `guard --nix-closure` to check a saved NixOS system closure offline with a Syft/Grype snapshot or a curated version list. One older generation and one selected user profile are reported separately. Coverage is partial. Only reviewed evidence for the exact current output can mark a match as patched or a false positive. [NixOS guide](docs/guard.md#保存したnixosの参照閉包を見る)

The [Japanese README](README.md) has the full instructions and supported scope. See [contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md).
