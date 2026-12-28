# osv-concierge

[English](README.en.md) · [MIT License](LICENSE)

npm のコミット差分を確認し、npm・Cargo の依存更新を採用できるか手元で試す無料の CLI です。既知の勧告は公式 OSV-Scanner v2 で検査します。

## 普段使いの3手順

初めて使う場合は [インストールとDBの準備](#インストール) を済ませてください。

### 1. 依存を検査する

自分のプロジェクトで `package-lock.json`、`npm-shrinkwrap.json`、`Cargo.lock` のいずれかがあるフォルダへ移動し、登録済みの DB でオフライン検査します。

```sh
cd /path/to/your-project
osv-concierge check
```

| 終了コード | 意味 |
|---|---|
| 0 | 検査した範囲で勧告・停止条件なし |
| 2 | 検査エラー。表示された理由を確認 |
| 3 | 勧告または Git の停止条件あり。未検査の範囲も確認 |
| 4 | 対象外、未検査、DB の鮮度不明などにより判定保留 |

全件を見るには `osv-concierge check --json`。サブフォルダのロックは `osv-concierge check DIR` で場所を指定します。対応形式と検査範囲は [利用ガイド](docs/daily-use.md#結果の読み方) を参照してください。

### 2. コミット前の Git 差分を確認する

コミットする変更を `git add` したあと、Git リポジトリのルートで実行します。

```sh
osv-concierge pre-commit
```

ステージ済みの npm ロックで、取得元・`integrity`・インストールスクリプトの変更を確認します。警告が出たら内容を読み、停止条件が出たら該当する変更を見直します。詳細な差分を JSON で見るには次を実行します。

```sh
osv-concierge git-diff
```

既知の勧告の検査には手順1の `check` を使います。OSV は作業ファイルを、Git 差分はステージ済みのファイルを読みます。

### 3. 更新候補を試す

勧告が出たら、ローカル Docker、対応するテストイメージ、依存キャッシュを用意し、ロックとマニフェストのあるフォルダで実行します。

```sh
osv-concierge review
```

対象が決まっている場合は、検出された依存名を指定します。次は Cargo の例です。

```sh
osv-concierge review --package serde_json
```

「採用を推薦」と出たら、解消した勧告・残っている勧告・試験範囲を確認してから、自分で更新を適用します。「保留」なら固定版、キャッシュ不足、試験失敗などの理由が表示されます。候補の適用は行いません。[試験の準備と判定の読み方](docs/daily-use.md#勧告から更新を1件試す)

## インストール

### macOS・GNU/Linux

ビルドには Rust 2024 対応のツールチェーンとシステムリンカーが必要です。

```sh
git clone https://github.com/mt4110/osv-concierge.git
cd osv-concierge
cargo install --path . --locked
osv-concierge --version
```

初回ビルドでは依存を取得する場合があります。キャッシュが揃っている環境では `--offline` を追加できます。コマンドが見つからない場合は、Cargo のインストール先（既定は `~/.cargo/bin`）を PATH に含めてください。勧告の検査には [公式 OSV-Scanner v2](https://google.github.io/osv-scanner/installation/) を PATH に置きます。Docker が必要なのは、`review` で隔離試験に進む場合です。

Apple Silicon Mac 向けに [手元で作る配布物と導入手順](docs/homebrew.md) も用意しています。Homebrew の公開カタログからの導入は保留中です。Windows は要望に応じて動作確認します。

### 初回のDB準備

公開 DB を取得できる環境では、対象のロックがあるフォルダで実行します。

```sh
osv-concierge setup
```

この操作は必要な公開 ZIP を HTTPS で取得して検査します。配布元には接続元 IP と DB の種類が伝わります。依存一覧、ソース、検査結果、利用統計は送信しません。オフラインで始める場合は [手元の ZIP の登録手順](docs/daily-use.md#手元のファイルを使う場合) を使ってください。

## pre-commitで自動検査する

毎回コミット前に自動で確認したい場合は、手順2を試してから Git リポジトリで実行します。

```sh
osv-concierge hook install
```

既存フックや `core.hooksPath` は上書きしません。既存フックから呼ぶ場合は `osv-concierge pre-commit || exit $?` と記述します。[停止と警告の条件](docs/design.md#pre-commit-の判定)

## 対応範囲

- 勧告の検査は npm のロック v2/v3 と Cargo.lock v3/v4 が対象です。Go、Yarn、pnpm、Bun、非公開の取得元などは対象外です。
- Docker は更新前後の隔離試験に使います。コンテナイメージや VM の OS パッケージ、NixOS のパッケージは Concierge の検査範囲外です。対応するコンテナイメージの OS パッケージは、[公式 OSV-Scanner のイメージ検査](https://google.github.io/osv-scanner/usage/scan-image)を別途使えます。
- `review` はキャッシュから検証できる更新候補を1件試します。固定版や複数依存の同時更新など、候補を生成できない場合があります。
- 判定の根拠はロック、DB、実施した試験です。パッケージの真正性や本番での安全性は、判定の範囲に含まれません。

## 詳細と開発

- [利用ガイド](docs/daily-use.md) · [設計](docs/design.md) · [アーキテクチャ](docs/architecture.md)
- [署名・保存済み配備情報・継続監視の実験的な手順](docs/advanced.md)
- [コントリビュート](CONTRIBUTING.md) · [脆弱性の報告](SECURITY.md)

MIT ライセンスです。利用・改変・再配布の条件は [ライセンス本文](LICENSE) を参照してください。
