#!/bin/sh
# Run inside an authorized Debian guest. The destination must be new.
set -eu
umask 077
[ "$#" -eq 1 ] || { printf '%s\n' 'usage: capture_debian_guest.sh NEW_CAPTURE_DIR' >&2; exit 2; }
stage=$1
case "$stage" in -*|'') exit 2 ;; esac
mkdir "$stage"
date +%s > "$stage/captured-at"
cp /etc/machine-id "$stage/machine-id"
dpkg --print-architecture > "$stage/architecture"
cp -L /etc/os-release "$stage/os-release"
cp /etc/debian_version "$stage/debian_version"
cp /var/lib/dpkg/status "$stage/status"
cmp -s "$stage/status" /var/lib/dpkg/status
cmp -s "$stage/machine-id" /etc/machine-id
cmp -s "$stage/os-release" /etc/os-release
cmp -s "$stage/debian_version" /etc/debian_version
