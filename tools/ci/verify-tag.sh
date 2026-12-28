#!/usr/bin/env bash
# Run this policy from the trusted checkout, before building the selected tree.
set -euo pipefail
export LC_ALL=C GIT_NO_REPLACE_OBJECTS=1
tag=${1:?tag required}
expected=${2:?expected commit required}
key="$(cd "$(dirname "$0")" && pwd)/allowed_signers"
number='(0|[1-9][0-9]{0,8})'
[[ $tag =~ ^v$number\.$number\.$number(-rc\.[1-9][0-9]{0,8})?$ ]] || exit 1
ref="refs/tags/$tag"
[[ $(git cat-file -t "$ref") = tag ]] || exit 1
git cat-file tag "$ref" | grep -Fx -- "-----BEGIN SSH SIGNATURE-----" >/dev/null
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$key" verify-tag "$ref"
# Ref aliases, nested tags, and signed objects from another version are invalid.
[[ $(git for-each-ref --format='%(tag) %(objecttype) %(*objecttype)' "$ref") = "$tag tag commit" ]] || exit 1
commit=$(git rev-parse --verify "$ref^{commit}")
[[ $commit = "$expected" ]] || exit 1
git merge-base --is-ancestor "$commit" refs/remotes/origin/main
version=$(git show "$commit:Cargo.toml" | awk '
  /^\[/ { workspace = ($0 == "[workspace.package]") }
  workspace && /^version = "/ { split($0, a, "\""); print a[2] }
')
[[ "v$version" = "$tag" ]] || exit 1
printf 'Verified %s at %s\n' "$tag" "$commit"
