#!/bin/sh
# Offline supplier. Input is a reviewed private staging tree, never a project.
set -eu
unset TAR_OPTIONS GZIP
umask 077
[ "$#" = 3 ] || { echo 'sign-linux.sh STAGING P256_PRIVATE_KEY NEW_DIRECTORY' >&2; exit 2; }
src=$1
key=$2
out=$3
template=$(dirname "$0")/linux-install.sh
test -f "$key"
test -f "$template"
case "$src:$out" in -*|*:-*) echo 'Use absolute paths' >&2; exit 2;; esac
set -- LICENSE THIRD-PARTY-NOTICES.txt osv-concierge guard-bundle/gitleaks guard-bundle/trivy \
    guard-bundle/opengrep guard-bundle/zizmor guard-bundle/record.json guard-bundle/worktree.json
test ! -L "$src/guard-bundle"
for f do
    test -f "$src/$f" && test ! -L "$src/$f" && test ! "$src/$f" -ef "$key" || exit 2
    case "$f" in *.json) ;; osv-concierge|guard-bundle/*) test -x "$src/$f";; esac
done
mkdir "$out"
# Do not embed builder account names, resource forks or private sidecars.
if tar --version | grep -q bsdtar; then
    COPYFILE_DISABLE=1 tar --format ustar --uid 0 --gid 0 --uname root --gname root -czf "$out/guard.tar.gz" -C "$src" "$@"
else
    tar --format=ustar --owner=0 --group=0 --numeric-owner -czf "$out/guard.tar.gz" -C "$src" "$@"
fi
digest() {
    line=$(openssl dgst -sha256 -r "$1") || exit 2
    printf '%s\n' "${line%% *}"
}
openssl pkey -in "$key" -pubout -out "$out/release.pub"
sign() {
    openssl dgst -sha256 -sign "$key" -out "$out/$1.sig" "$out/$1"
    openssl dgst -sha256 -verify "$out/release.pub" -signature "$out/$1.sig" "$out/$1"
}
sign guard.tar.gz
pub=$(digest "$out/release.pub")
archive=$(digest "$out/guard.tar.gz")
signature=$(digest "$out/guard.tar.gz.sig")
cli=$(digest "$src/osv-concierge")
sed -e "s/@PUBLIC_SHA@/$pub/" -e "s/@ARCHIVE_SHA@/$archive/" \
    -e "s/@SIG_SHA@/$signature/" -e "s/@CLI_SHA@/$cli/" "$template" > "$out/install.sh"
sign install.sh
printf '別経路で伝える install.sh の SHA-256  %s\n' "$(digest "$out/install.sh")"
