#!/usr/bin/env bash
# Run from a trusted, full checkout; take the run SHA and ID from Actions, not the ZIP.
set -euo pipefail
export LC_ALL=C GIT_NO_REPLACE_OBJECTS=1
repo=mt4110/osv-concierge
tag=${1:?signed tag}
target=${2:?target}
dir=${3:?extracted artifact directory}
workflow_sha=${4:?workflow commit SHA}
run=${5:?workflow run ID}
ref=${6:-refs/heads/main}
case "$target" in aarch64-apple-darwin|x86_64-unknown-linux-gnu) ;; *) exit 1 ;; esac
case "$ref" in refs/heads/main|"refs/tags/$tag") ;; *) exit 1 ;; esac
[[ $tag =~ ^v[0-9][0-9.rc-]*$ && $workflow_sha =~ ^[0-9a-f]{40}$ && $run =~ ^[0-9]+$ ]] || exit 1
src=$(git rev-parse --verify "refs/tags/$tag^{commit}")
bash "$(dirname "$0")/verify-tag.sh" "$tag" "$src"
object=$(git rev-parse "refs/tags/$tag")
lock=$(git show "$src:Cargo.lock" | shasum -a 256 | cut -d' ' -f1)
if [[ $ref == refs/heads/main ]]; then
  git merge-base --is-ancestor "$src" "$workflow_sha"
  git merge-base --is-ancestor "$workflow_sha" refs/remotes/origin/main
else
  test "$workflow_sha" = "$src"
fi
cd "$dir"
archive="osv-concierge-${tag#v}-$target.tar.gz"
for file in "$archive" BUILD.json SHA256SUMS provenance.sigstore.json; do
  [[ -s $file && -f $file && ! -L $file ]] || exit 1
done
# Verify before parsing the archive. Enforce a single signed statement over all three subjects.
verified=$(gh attestation verify "$archive" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/ci.yml" --source-ref "$ref" \
  --source-digest "$workflow_sha" --deny-self-hosted-runners \
  --bundle provenance.sigstore.json --format json)
shasum -a 256 "$archive" | cmp - SHA256SUMS
digest=$(cut -d' ' -f1 SHA256SUMS)
record=$(shasum -a 256 BUILD.json | cut -d' ' -f1)
binary=$(tar -xOzf "$archive" osv-concierge | shasum -a 256 | cut -d' ' -f1)
jq -e --arg archive "$archive" --arg digest "$digest" --arg binary "$binary" --arg record "$record" \
  --arg run "https://github.com/$repo/actions/runs/$run/attempts/" '
  any(.[].verificationResult.statement;
    (.predicate.runDetails.metadata.invocationId | startswith($run)) and
    (.subject | length == 3) and
    any(.subject[]; .name == $archive and .digest.sha256 == $digest) and
    any(.subject[]; .name == "osv-concierge" and .digest.sha256 == $binary) and
    any(.subject[]; .name == "BUILD.json" and .digest.sha256 == $record))' <<< "$verified" >/dev/null
jq -e --arg tag "$tag" --arg object "$object" --arg src "$src" --arg target "$target" \
  --arg ref "$ref" --arg workflow "$workflow_sha" --arg run "$run" --arg lock "$lock" '
  .tag == $tag and .tag_object == $object and .commit == $src and .target == $target and
  .workflow_ref == $ref and .workflow_sha == $workflow and .run == $run and
  .lock_sha256 == $lock' BUILD.json >/dev/null
printf 'Verified %s (%s) at %s, binary SHA-256 %s\n' "$tag" "$target" "$src" "$binary"
