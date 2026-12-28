# Homebrew 用のローカル配布物を作る

利用者の手順は [INSTALL.md](../tools/dist/INSTALL.md) を参照してください。このページは配布物の作成と検証を行う人向けです。

## 配布の仕組み

公開前にも利用者の導入手順を試せるように、Git bundle で独自の tap を渡します。tap は Homebrew がパッケージを探すための追加のリポジトリです。中身は Formula、手順、ビルド済みのアーカイブだけです。Homebrew は本体を手元に複製した tap の `file://` から読みます。Formula の依存は公式 `osv-scanner` です。未導入の端末では取得できる環境が必要です。配布者のホームディレクトリ、外部リポジトリ、起動中の配布サーバーには依存しません。

初回の登録には [Homebrew の2引数の tap コマンド](https://docs.brew.sh/Taps) を使います。Homebrew 7 では [Formula 単位の信頼設定](https://docs.brew.sh/Tap-Trust) を行うと、登録先にある `osv-concierge` を短い名前で指定できます。Homebrew の既定カタログに登録済みの同名パッケージや競合がある場合は完全名で明示してください。

## 作成

1. 配布先と同じ OS・CPU で作業します。Rust 2024 に対応する Cargo、Git、対象の Rust 標準ライブラリと配布元の表記を用意します。表記には `rustc --print sysroot` 配下の `share/doc/rustc/COPYRIGHT-library.html` と `licenses/` 内の原文を使います。必要な依存をキャッシュ済みであることを確認してください。
2. リポジトリのルートから次を実行します。出力先の親は作成済み、出力先は未作成のディレクトリにしてください。再作成には別名を指定します。

```sh
mkdir -p .local-dist
cargo run --locked --offline -p concierge-dist -- .local-dist/preview
cd .local-dist/preview
shasum -a 256 -c SHA256SUMS
```

ビルド用の依存が未取得なら事前に `cargo fetch --locked --target aarch64-apple-darwin` などで対象の依存を取得します。この操作にはネットワーク接続が必要です。

| 出力 | 用途 |
|---|---|
| `osv-concierge.bundle` | 独立した Git リポジトリ。CLI の開発履歴や利用者の設定は含まない |
| `osv-concierge-<版>-<対象>.tar.gz` | bundle に収録した実行ファイル、LICENSE、第三者表記、導入手順のアーカイブ |
| `osv-concierge.rb` | bundle 内の Formula のレビュー用コピー。宣言する OS・CPU・版・SHA-256 を確認 |
| `INSTALL.md` | 利用者の操作と終了コード |
| `SHA256SUMS` | 上記4ファイルのチェックサム |

ビルド対象は現在のホスト用の1種類です。macOS と GNU/Linux の arm64・x86_64 に生成処理があり、現時点の実機導入確認は Apple Silicon Mac のみです。OS の世代や libc の互換性はそれぞれの対象機で確認してください。ビルド時に端末固有のパスを置き換え、tar の時刻、所有者、ファイル順と bundle 内のコミット日時を固定しています。コミット日時はリリース時刻を示しません。

## 検証

- 開発環境で `cargo test --workspace --locked --offline` と `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` を実行します。配布ツールは通常の CLI ビルドに含めていません。
- 同じ入力で別の新規出力先を指定し、チェックサムを比較します。同じビルド環境内の再現性を確認する操作です。
- 使い捨ての Homebrew 環境で、`command -v docker`、`command -v cargo`、`command -v rustc` が見つからないことを確認します。配布フォルダから [導入手順](../tools/dist/INSTALL.md) を実行します。信頼設定の前に `cmp osv-concierge.rb "$(brew --repository local/concierge)/Formula/osv-concierge.rb"` で定義を比較できます。
- `brew info --json=v2 osv-concierge` で依存と取得元を確認します。追加の `brew test osv-concierge` はバージョンとヘルプの試験です。これは Homebrew の開発用コマンドで、Ruby の開発用ライブラリが取得される場合があります。
- 初期設定のない利用者で Next.js と Rust の各ルートから `osv-concierge setup` を実行します。同じ入力で `check --json` と [scan-lock](daily-use.md#既存の自動化向けに単独で検査する) の全勧告、ロック・DB のハッシュと検査器の版を照合します。旧 OSV-Scanner と比較するときは、同じ DB とロックで保存した全件の名前・版・勧告 ID を比べます。

## 公開前の境界

この操作で外部へのリリース、tap の公開、Homebrew 本体のカタログ登録は行いません。現状の bundle は単独のスナップショットで、自動更新用の継続したブランチはありません。署名付きの配布や更新経路の設計は別途必要です。チェックサムは同封したファイル間の不一致を検出できます。配布元の本人確認には独立した信頼経路が必要です。タップの信頼設定は配布者のコード実行を許すため、未確認の配布物には使わないでください。
