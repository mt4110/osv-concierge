#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
tag=${1:?version tag}
target=$(rustc -vV | awk '/^host: / {print $2}')
case "$target" in
  aarch64-apple-darwin|x86_64-unknown-linux-gnu) ;;
  *) exit 1 ;;
esac
work=$(mktemp -d "${RUNNER_TEMP:?}/dist.XXXXXXXX")
if [[ $target == x86_64-unknown-linux-gnu ]]; then
  bash "$(dirname "$0")/bookworm.sh" "$work"
else
  cargo run --locked --offline -p concierge-dist -- "$work/tap"
fi
archive="osv-concierge-${tag#v}-$target.tar.gz"
out="$work/output"
mkdir "$out" "$work/check"
cd "$work/tap"
shasum -a 256 -c SHA256SUMS
cp "$archive" "$out/"
cd "$out"
tar -tzf "$archive" | diff -u <(printf '%s\n' osv-concierge LICENSE INSTALL.md THIRD-PARTY-NOTICES.txt) -
tar -xzf "$archive" -C "$work/check"
[[ $("$work/check/osv-concierge" --version) = "osv-concierge ${tag#v}" ]] || exit 1
shasum -a 256 "$archive" > SHA256SUMS
printf 'directory=%s\ntarget=%s\n' "$out" "$target" >> "${GITHUB_OUTPUT:?}"
