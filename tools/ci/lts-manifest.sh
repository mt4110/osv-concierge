#!/usr/bin/env bash
# Generate an unsigned approval request. A stable version alone never enables updates.
set -euo pipefail
export LC_ALL=C
tag=${1:?tag}
host=${2:?host}
commit=${3:?commit}
number='(0|[1-9][0-9]{0,8})'
[[ $tag =~ ^v$number\.$number\.$number$ ]] || exit 1
[[ $commit =~ ^[0-9a-f]{40}$ ]] || exit 1
case $host in aarch64-apple-darwin|x86_64-unknown-linux-gnu) ;; *) exit 1 ;; esac
file="osv-concierge-${tag#v}-$host.tar.gz"
hash=$(shasum -a 256 "$file")
now=$(date +%s)
set -C
printf 'lts-v1 %s %s %s %s %s %s\n' "${tag#v}" "$host" "$commit" "${hash%% *}" "$now" "$((now+30*86400))" > "lts-$host.txt"
