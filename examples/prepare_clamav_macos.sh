#!/bin/sh
# Prepare the admitted local runtime from a vendor PKG and three official CVD files.
# Usage: sh examples/prepare_clamav_macos.sh PKG CVD_DIR NEW_BUNDLE NEW_EXPANDED_DIRECTORY
set -eu
umask 077
[ "$#" -eq 4 ] || { printf '%s\n' 'usage: prepare_clamav_macos.sh PKG CVD_DIR NEW_BUNDLE NEW_EXPANDED_DIRECTORY' >&2; exit 2; }
package=$1 definitions=$2 bundle=$3 work=$4
expected=283368d9c4c3a44308caf3ed1924cc88612d5a0513301f1b0a199379c96613e1
if [ "$(shasum -a 256 "$package" | awk '{print $1}')" != "$expected" ]; then
    printf '%s\n' 'The package SHA-256 differs from the pinned Cisco release.' >&2
    exit 2
fi
for name in main daily bytecode; do
    [ -f "$definitions/$name.cvd" ] || { printf 'Missing %s.cvd\n' "$name" >&2; exit 2; }
done
mkdir "$bundle"
/usr/sbin/pkgutil --expand-full "$package" "$work"
base=clamav-1.4.7.macos.universal
libs="$work/$base-libraries.pkg/Payload/usr/local/clamav/lib"
cp "$work/$base-programs.pkg/Payload/usr/local/clamav/bin/clamscan" "$bundle/clamscan"
for lib in libclamav.12 libclammspack.0 libclamunrar.12 libclamunrar_iface.12; do
    cp -L "$libs/$lib.dylib" "$bundle/$lib.dylib"
done
/usr/bin/install_name_tool -rpath /usr/local/clamav/lib @loader_path "$bundle/clamscan"
/usr/bin/codesign -f -s - --identifier org.clamav.clamscan "$bundle/clamscan"
for name in main daily bytecode; do cp "$definitions/$name.cvd" "$bundle/$name.cvd"; done
