#!/usr/bin/env bash
set -euo pipefail
case "$(uname -sm)" in
  'Linux x86_64') asset=linux_amd64; sha=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 ;;
  'Darwin arm64') asset=darwin_arm64; sha=b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3 ;;
  *) exit 1 ;;
esac
bin=$(mktemp -d "${RUNNER_TEMP:?}/scanner.XXXXXXXX")
cd "$bin"
curl -q --proto '=https' -fsSL --retry 3 --max-time 120 -o osv-scanner \
  "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_$asset"
printf '%s  osv-scanner\n' "$sha" | shasum -a 256 -c -
chmod 755 osv-scanner
./osv-scanner --version
printf '%s\n' "$bin" >> "${GITHUB_PATH:?}"
