# osv-concierge

[日本語のREADME](README.md) · [MIT License](LICENSE)

A local CLI for checking staged npm lockfile changes and evaluating one npm or Cargo dependency update. Known advisories are scanned with the official OSV-Scanner v2.

## Everyday use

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

   This checks changes to npm dependency sources, integrity values and install-script flags. Use `osv-concierge git-diff` for JSON and `check` for advisories.

3. **Evaluate an update.** Prepare local Docker, the test image and the dependency cache, then run this from the project directory.

   ```sh
   osv-concierge review
   ```

   Use `--package NAME` to focus on a known dependency. Verify the remaining advisories and the test scope before adopting a candidate. Changes are applied manually.

Docker provides the isolated test environment. Container and VM OS packages, including packages managed by NixOS, are outside Concierge's scanning scope. For supported container images, see [OSV-Scanner image scanning](https://google.github.io/osv-scanner/usage/scan-image).

The [Japanese README](README.md) has the full instructions and supported scope. See [contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md).
