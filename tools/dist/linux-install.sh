#!/bin/sh
# Run only after authenticating this script against the supplier's separate pin.
set -eu
umask 077
PATH=/usr/bin:/bin
export PATH
unset TAR_OPTIONS GZIP OPENSSL_CONF OPENSSL_MODULES
fail() { printf '%s\n' "$*" >&2; exit 2; }
[ "$#" = 1 ] && [ "$1" = --accept ] || fail '初回導入は sh ./install.sh --accept です。既存環境は更新しません。'
[ "$(uname -sm)" = 'Linux x86_64' ] || fail 'GNU/Linux x86_64 用です。'
[ "$(id -u)" != 0 ] || fail 'sudo を使わず、普段 Git を使うユーザーで実行してください。'
case "${HOME:-}" in /*) ;; *) fail 'HOME に絶対パスが必要です。';; esac
for tool in git openssl tar gzip sha256sum mktemp ln cp /usr/bin/bwrap /usr/bin/true /bin/bash; do
    command -v "$tool" >/dev/null || fail "必要なコマンドがありません。 $tool （bwrap は bubblewrap パッケージ）"
done
dest=$HOME/.local/bin/osv-concierge
for path in "$dest" "$HOME/.config/osv-concierge/guard/approved.json" \
    "$HOME/.config/osv-concierge/guard/managed/current.json" "$HOME/.local/state/osv-concierge/guard/head.json"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        fail '既存の本体または guard 設定を保護しました。現在の本体で setup --guard を確認してください。'
    fi
done
cd -P "$(dirname "$0")"
printf '%s\n' '1/3 配布元と署名を確認しています…'
check_files() {
    printf '%s  %s\n' '@PUBLIC_SHA@' release.pub | sha256sum -c - >/dev/null || fail '配布元の公開鍵が一致しません。'
    # Also reject trailing data which some OpenSSL builds ignore.
    printf '%s  %s\n' '@SIG_SHA@' guard.tar.gz.sig | sha256sum -c - >/dev/null || fail '署名ファイルが一致しません。'
}
check_files
base=$HOME/.local/share/osv-concierge
mkdir -p "$base" "$HOME/.local/bin"
kit=$(mktemp -d "$base/linux.XXXXXXXX")
# Use private copies throughout verification and extraction, even on removable media.
cp release.pub guard.tar.gz.sig guard.tar.gz "$kit/" || fail '保存できません。空き容量と読み取り権限を確認してください。'
cd "$kit"
check_files
openssl dgst -sha256 -verify release.pub -signature guard.tar.gz.sig guard.tar.gz || fail '配布物の署名が一致しません。展開しません。'
printf '%s  %s\n' '@ARCHIVE_SHA@' guard.tar.gz | sha256sum -c - >/dev/null || fail 'この導入手順とは異なる配布物です。'
printf '2/3 検査器を準備しています。保存先 %s\n' "$kit"
tar --no-same-owner -xzf guard.tar.gz
printf '%s  %s\n' '@CLI_SHA@' osv-concierge | sha256sum -c - >/dev/null || fail '本体の照合に失敗しました。'
printf '%s\n' '3/3 隔離環境で4本を試験します。初回は数分かかる場合があります。'
./osv-concierge setup --guard --accept
./osv-concierge setup --guard
ln -sT "$kit/osv-concierge" "$dest" || fail '登録先を上書きしません。表示された保存先の本体を確認してください。'
printf '%s\n' '導入完了。git add 済みのプロジェクトで次を実行してください。' "\"\$HOME/.local/bin/osv-concierge\" guard --staged"
