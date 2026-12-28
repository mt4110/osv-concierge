#!/bin/sh
# Run on the trusted NixOS host. Only the selected profile is inspected.
set -eu
umask 077
set -C
export LC_ALL=C
PATH=/run/current-system/sw/bin
export PATH
unset NIX_CONFIG NIX_USER_CONF_FILES NIX_PATH NIX_STORE_DIR NIX_STATE_DIR
export NIX_REMOTE=daemon
usage() { echo 'usage: sh capture_nixos.sh NEW_JSON [--old NUMBER] [--user-profile PATH]' >&2; exit 2; }
[ "$#" -gt 0 ] || usage
output=$1
shift
old='' user=''
while [ "$#" -ge 2 ]; do
    case "$1" in
        --old) [ -z "$old" ] || usage; old=$2 ;;
        --user-profile) [ -z "$user" ] || usage; user=$2 ;;
        *) usage ;;
    esac
    [ -n "$2" ] || usage
    shift 2
done
[ "$#" -eq 0 ] || usage
case "$old" in *[!0-9]*|0*) usage ;; esac
profile=/nix/var/nix/profiles/system
resolve() {
    path=$(readlink -e -- "$1") || exit 2
    case "$path" in /nix/store/*) ;; *) exit 2 ;; esac
    case "${path#/nix/store/}" in ''|*[!a-zA-Z0-9+._?=-]*) exit 2 ;; esac
    printf '%s' "$path"
}
generation() {
    if [ -L "$profile" ] && [ "$(resolve "$profile")" = "$root" ]; then
        link=$(readlink "$profile")
        name=${link##*/}
        n=${name#system-}
        n=${n%-link}
        case "$n" in ''|*[!0-9]*|0*) exit 2 ;; esac
        [ "$name" = "system-$n-link" ] && [ "$(resolve "$profile-$n-link")" = "$root" ] || exit 2
        printf '%s' "$n"
    else
        printf null
    fi
}
at=$(date +%s)
root=$(resolve /run/current-system)
gen=$(generation)
oldroot='' userroot=''
set -- "$root"
if [ -n "$old" ]; then
    [ "$gen" != null ] && [ "$old" -lt "$gen" ] || exit 2
    oldroot=$(resolve "$profile-$old-link")
    set -- "$@" "$oldroot"
fi
if [ -n "$user" ]; then
    [ -L "$user" ] || usage
    case "$user" in */.nix-profile|*/nix/profiles/profile|/nix/var/nix/profiles/per-user/*/profile) ;; *) usage ;; esac
    userroot=$(resolve "$user")
    set -- "$@" "$userroot"
fi
# Re-hash the contents once for the union, even for paths shared by the roots.
all=$(nix-store --query --requisites "$@")
[ -n "$all" ] || exit 2
printf '%s\n' "$all" | xargs -d '\n' -n 256 nix-store --verify-path >&2
scope() {
    paths=$(nix-store --query --requisites "$2") || exit 2
    printf '"%s":{"root":"%s","generation":%s,"requisites":"' "$1" "$2" "$3"
    printf '%s' "$paths" | tr '\n' ' '
    printf '"}'
}
{
    printf '{"schema":1,"captured_at":%s,"system":' "$at"
    "$root/sw/bin/nixos-version" --json
    printf ','
    scope current "$root" "$gen"
    if [ -n "$old" ]; then printf ','; scope old "$oldroot" "$old"; fi
    if [ -n "$user" ]; then printf ','; scope user "$userroot" null; fi
    printf ',"store":'
    case "$(nix --version)" in
        *" 2.2"[0-9].*|*" 2.3"[0-2].*) format= ;;
        *) format='--json-format 1' ;;
    esac
    # shellcheck disable=SC2086
    nix --extra-experimental-features nix-command --offline path-info -r --json $format "$@"
    [ "$(resolve /run/current-system)" = "$root" ] && [ "$(generation)" = "$gen" ] || exit 2
    if [ -n "$old" ]; then [ "$(resolve "$profile-$old-link")" = "$oldroot" ] || exit 2; fi
    if [ -n "$user" ]; then [ "$(resolve "$user")" = "$userroot" ] || exit 2; fi
    printf '}\n'
} > "$output"
sum=$(sha256sum < "$output")
printf 'sha256:%s\n' "${sum%% *}"
