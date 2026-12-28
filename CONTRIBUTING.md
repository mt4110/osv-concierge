# コントリビュート

対象は、Git 差分、依存関係、コード、設定、保存済みのイメージや配布物の検査、更新候補の検証に関する不具合や使い勝手です。Issue や Pull Request は日本語・英語のどちらでも歓迎します。

## 不具合を再現する

OS と CPU、`osv-concierge --version`、`osv-scanner --version`、実行したコマンド、期待した結果、実際の終了コードを添えてください。公開できる最小の入力を使い、秘密情報や私有のソースは含めないでください。本体の脆弱性は [安全な報告手順](SECURITY.md) を参照してください。

## 変更を確認する

リポジトリのルートで次を実行します。通常のテストには PATH 上の公式 OSV-Scanner v2 が必要です。依存がキャッシュ済みなら `--offline` を付けられます。

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
```

特定の Docker イメージや実 DB が必要な試験は [開発と回帰検証](docs/advanced.md#開発と回帰検証) を参照してください。CLI の表示や判定を変えた場合は、ヘルプと対応する利用手順も確認してください。
