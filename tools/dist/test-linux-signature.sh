#!/bin/sh
# Use a trusted local release only. Never execute a modified installer.
set -eu
umask 077
export PATH=/usr/bin:/bin
[ "$#" -eq 2 ] || { echo 'test-linux-signature.sh KIT INSTALL_SHA256' >&2; exit 2; }
release=$(cd -P "$1" && pwd)
pin=$2
check_pin() { printf '%s  install.sh\n' "$pin" | sha256sum -c -; }
cd "$release"
check_pin
openssl dgst -sha256 -verify release.pub -signature install.sh.sig install.sh
openssl dgst -sha256 -verify release.pub -signature guard.tar.gz.sig guard.tar.gz
for name in guard.tar.gz guard.tar.gz.sig release.pub install.sh; do
    HOME=$(mktemp -d)
    export HOME
    cd "$HOME"
    for file in guard.tar.gz guard.tar.gz.sig release.pub install.sh install.sh.sig; do
        if [ "$file" = "$name" ]; then
            # Some OpenSSL versions verify the DER prefix and ignore this suffix.
            { cat "$release/$file"; printf x; } > "$file"
        else
            ln -s "$release/$file" "$file"
        fi
    done
    if [ "$name" = install.sh ]; then
        if check_pin; then exit 1; fi
    else
        rc=0
        sh ./install.sh --accept || rc=$?
        test "$rc" = 2
    fi
    test ! -e "$HOME/.local/bin/osv-concierge"
    test ! -e "$HOME/.config/osv-concierge/guard/managed/current.json"
    test ! -e "$HOME/.local/state/osv-concierge/guard/head.json"
    printf '改変を拒否 %s\n' "$name"
done
