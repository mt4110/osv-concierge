# Linux 署名付き試験版の作成

これは提供側専用です。利用者は [初回導入](../../docs/guard.md#linux-配布版の初回導入) を参照してください。Homebrew 配布とは別の、公開しないローカル評価用です。

1. 信頼できる GNU/Linux x86_64 上で [4本の一式](../../docs/guard.md#linux-で自分用の一式を作る場合) を発行します。初回発行時の標準出力が `PIN` です。既存の承認鍵・配布鍵があれば同じ提供者のものを使います。配布鍵は承認鍵とは別の P-256 秘密鍵で、保管場所はリポジトリと配布物の外です。鍵の交換や検査器の更新をこの初回用手順で行わないでください。
2. リポジトリのルートで、空の非公開作業領域に本体と表記を用意します。Cargo の依存と Rust の標準ライブラリの表記がローカルに必要です。以下の変数には事前に確認した絶対パスを指定します。既存のビルドと混ぜないでください。

```sh
(
  set -eu
  umask 077
  : "${PIN:?}" "${STAGING:?}" "${BUNDLE:?}" "${SCANNER_NOTICES:?}" "${BUILD_DIR:?}"
  mkdir "$STAGING" "$BUILD_DIR"
  export CARGO_TARGET_DIR="$BUILD_DIR"
  export OSV_CONCIERGE_GUARD_BOOTSTRAP="$PIN"
  export CARGO_PROFILE_RELEASE_STRIP=symbols
  export RUSTFLAGS="--remap-path-prefix=$HOME=/home/build --remap-path-prefix=$PWD=/source"
  cargo build --locked --offline --release --target x86_64-unknown-linux-gnu --bin osv-concierge
  install -m 700 "$BUILD_DIR/x86_64-unknown-linux-gnu/release/osv-concierge" "$STAGING/"
  cp -R "$BUNDLE" "$STAGING/guard-bundle"
  cp LICENSE "$STAGING/"
  cat "$SCANNER_NOTICES" > "$STAGING/THIRD-PARTY-NOTICES.txt"
  cargo run --locked --offline -q -p concierge-dist --example linux_notices >> "$STAGING/THIRD-PARTY-NOTICES.txt"
)
```

3. `SCANNER_NOTICES` は各配布元の表記・入手元とライセンスを確認したファイルです。実行物の出所、記録とハッシュ、配布の許諾、ローカルパスの混入がないかも確認します。署名スクリプトは信頼したステージングから指定の9ファイルだけを梱包します。ステージングの入れ替えが可能な環境で署名しないでください。

```sh
sh tools/dist/sign-linux.sh "$STAGING" "$RELEASE_KEY" "$NEW_DIR"
```

4. 表示された `install.sh` の SHA-256 は一式と別経路で渡します。公開鍵をフォルダから取得しただけでは提供者を確認できません。スクリプトには公開鍵・圧縮ファイル・署名ファイル・本体の照合値を組み込みます。スクリプト自体の分離署名は独立監査用です。署名に成功しても実動作の確認は別途必要です。
5. ネットワークのない使い捨ての Linux 環境で、初回手順に従って非特権ユーザーで導入し、以下を実行します。後者の引数は今回の導入スクリプトの照合値です。試験には新しい一時 Git とホームを使います。

```sh
bash tools/dist/test-linux-guard.sh
sh tools/dist/test-linux-signature.sh "$NEW_DIR" "$INSTALL_SHA256"
```

期限は検査器の署名済み記録に従います。アーカイブの再署名だけでは延長されません。外部への公開・自動更新は行いません。
