#!/bin/sh
# Run on a trusted NixOS aarch64 host. Output must be a new private directory.
set -euC
umask 077
PATH=/run/current-system/sw/bin
export PATH
[ "$#" -ge 4 ] || { echo 'usage: sh scan_nixos_anchore.sh NEW_DIR TOOLS_DIR DB_ARCHIVE DB_SHA256 [--old N] [--user-profile PATH]' >&2; exit 2; }
[ "$(uname -sm)" = 'Linux aarch64' ] || exit 2
# Revalidate the pinned releases before 2027-01-27 UTC.
[ "$(date +%s)" -lt 1801008000 ] || { echo "Scanner approval expired" >&2; exit 4; }
out=$1
tools=$(realpath -e -- "$2")
archive=$(realpath -e -- "$3")
pin=$4
shift 4
mkdir -m 700 -- "$out"
out=$(realpath -e -- "$out")
here=$(dirname "$(realpath -e -- "$0")")
root=$(readlink -e /run/current-system)
sh "$here/capture_nixos.sh" "$out/closure.json" "$@" > "$out/closure.pin"
mkdir "$out/tmp"
# Keep the SQLite copy, binaries and imported Grype database inside the mount namespace.
env -i PATH="$PATH" LC_ALL=C unshare --user --map-root-user --net --mount sh -seuC -- "$out" "$tools" "$archive" "$pin" <<'OFFLINE'
out=$1
tmp=$out/tmp
mount -t tmpfs -o size=6G,mode=700 tmpfs "$tmp"
cd "$tmp"
export HOME="$tmp" TMPDIR="$tmp" SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
export GRYPE_DB_CACHE_DIR="$tmp/db" GRYPE_DB_AUTO_UPDATE=false GRYPE_EXTERNAL_SOURCES_ENABLE=false
hash() { value=$(sha256sum < "$1") || exit 2; printf 'sha256:%s' "${value%% *}"; }
cp "$2/syft" "$2/grype" .
[ "$(hash syft)" = sha256:de4c5f625db5a4f4a0a097aab15cedcafa8924a3fdeff8594411d6f31f304161 ] || exit 2
[ "$(hash grype)" = sha256:d7777221ffccd20f880e55ff727c246dc60a9c801d9aaefd2f9de223eefe28cc ] || exit 2
cp "$3" db.tar.zst
[ "$(hash db.tar.zst)" = "$4" ] || { echo 'Grype DB digest mismatch' >&2; exit 2; }
pin=$(cat "$out/closure.pin")
[ "$(hash "$out/closure.json")" = "$pin" ] || exit 2
tree="nix-${pin#sha256:}"
mkdir -p "$tree/nix/var/nix/db"
db=/nix/var/nix/db/db.sqlite
[ ! -s "$db-wal" ] || { echo 'Nix DB WAL active, retry after a checkpoint' >&2; exit 2; }
before=$(hash "$db")
cp "$db" "$tree$db"
[ ! -s "$db-wal" ] && [ "$before" = "$(hash "$tree$db")" ] && [ "$before" = "$(hash "$db")" ] || exit 2
timeout 180 ./syft "dir:$tree" --source-name "$tree" --override-default-catalogers nix-cataloger \
    --select-catalogers=-file -o syft-json=sbom.json 2> "$out/syft.log"
timeout 300 ./grype db import "$tmp/db.tar.zst" > "$out/import.log" 2>&1
timeout 180 ./grype sbom:sbom.json -o json > matches.json 2> "$out/grype.log"
{
    printf '{"schema":2,"closure_sha256":"%s","db_sha256":"%s","syft":' "$pin" "$4"
    cat sbom.json
    printf ',"grype":'
    cat matches.json
    printf '}\n'
} > "$out/anchore.json"
OFFLINE
[ "$(readlink -e /run/current-system)" = "$root" ] || exit 2
digest=$(sha256sum < "$out/anchore.json")
printf 'sha256:%s\n' "${digest%% *}" > "$out/anchore.pin"
printf 'closure %s\nanchore %s\n' "$(cat "$out/closure.pin")" "$(cat "$out/anchore.pin")"
