#!/usr/bin/env bash
# Bind the actual checkout (including older signed tags) to the workflow run.
set -euo pipefail
tag=${1:?tag}
target=${2:?target}
out=${3:?package directory}
src=$(git rev-parse HEAD)
[[ $src == "$(git rev-parse "refs/tags/$tag^{commit}")" ]] || exit 1
archive="osv-concierge-${tag#v}-$target.tar.gz"
tar -xOzf "$out/$archive" osv-concierge > "$out/osv-concierge"
jq -n --arg tag "$tag" --arg object "$(git rev-parse "refs/tags/$tag")" \
  --arg commit "$src" --arg target "$target" --arg compiler "$(rustc --version)" \
  --arg lock "$(shasum -a 256 Cargo.lock | cut -d' ' -f1)" \
  --arg ref "$GITHUB_REF" --arg workflow "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" \
  --arg attempt "$GITHUB_RUN_ATTEMPT" \
  '{tag:$tag,tag_object:$object,commit:$commit,target:$target,rustc:$compiler,
    lock_sha256:$lock,workflow_ref:$ref,workflow_sha:$workflow,run:$run,attempt:$attempt}' > "$out/BUILD.json"
