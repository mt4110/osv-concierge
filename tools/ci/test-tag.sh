#!/usr/bin/env bash
set -euo pipefail
policy="$(cd "$(dirname "$0")" && pwd)/verify-tag.sh"
tag=v0.20.0-rc.1
commit=da8f45ece083d2e97c1109c6e7895b85a44124f1
repo=$(mktemp -d "${RUNNER_TEMP:?}/tags.XXXXXXXX")
main=$(git rev-parse refs/remotes/origin/main)
git clone -q --local --no-checkout . "$repo"
cd "$repo"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git update-ref refs/remotes/origin/main "$main"
bash "$policy" "$tag" "$commit"
reject() {
  if bash "$policy" "$1" "$2" >/dev/null 2>&1; then
    echo "accepted unexpected tag $1" >&2
    exit 1
  fi
}
reject "$tag" "$(git rev-parse "$commit^")"
git update-ref refs/tags/v0.0.1 "$commit"
reject v0.0.1 "$commit"
git -c user.email=test@example.invalid -c user.name=test tag --no-sign -a v0.0.2 -m unsigned "$commit"
reject v0.0.2 "$commit"
ssh-keygen -q -t ed25519 -N "" -f "$repo/test-signer"
git -c user.email=test@example.invalid -c user.name=test -c gpg.format=ssh -c user.signingkey="$repo/test-signer" tag -s -m unknown v0.0.4 "$commit"
reject v0.0.4 "$commit"
git update-ref refs/tags/v0.0.3 "$(git rev-parse "$tag")"
reject v0.0.3 "$commit"
git update-ref refs/remotes/origin/main "$(git rev-parse "$commit^")"
reject "$tag" "$commit"
