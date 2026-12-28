#!/usr/bin/env bash
# Reuse the pinned Rust toolchain and locked registry, but link against Debian 12.
set -euo pipefail
work=${1:?private output directory required}
# Docker Official Image buildpack-deps:bookworm, linux/amd64
image=docker.io/library/buildpack-deps@sha256:d58d31e7fb9803d0479ba69caa3e077e2653152ab179caa7f8dce7405d60a1d6
mkdir "$work"/{target,cargo,home}
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" --read-only --tmpfs /tmp:rw,exec,nosuid,nodev \
  -v "$PWD:/opt/concierge-build-root:ro" -w /opt/concierge-build-root -v "$work/target:/opt/concierge-build-root/target" -v "$work:/dist" \
  -v "$(rustc --print sysroot):/rust:ro" \
  -v "${CARGO_HOME:-$HOME/.cargo}/registry:/dist/cargo/registry:ro" \
  -e PATH=/rust/bin:/usr/bin:/bin -e HOME=/dist/home -e CARGO_HOME=/dist/cargo \
  "$image" bash -euo pipefail -c '
    test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.36"
    cargo run --locked --offline -p concierge-dist -- /dist/tap
    bin=target/dist-build/x86_64-unknown-linux-gnu/release/osv-concierge
    readelf --version-info "$bin" > /dist/versions
    awk "/Name: GLIBC_/ {print \$3}" /dist/versions | sort -Vu > /dist/required
    test -s /dist/required
    test "$(echo GLIBC_2.36 | sort -V - /dist/required | tail -1)" = GLIBC_2.36
    "$bin" --version 2>/dist/stderr
    "$bin" --help >/dev/null 2>>/dist/stderr
    if test -s /dist/stderr; then cat /dist/stderr >&2; exit 1; fi
  '
