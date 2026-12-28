# osv-concierge

[English](README.en.md) · [MIT License](LICENSE)

開発者がセキュリティの専門家でなくても、日々の開発に水際対策を取り入れられる、無料・ローカル完結型のセキュリティツール。

コミット前の異変検知から、依存関係、コード、設定、コンテナ、配布物の検査、修正候補の検証までを支援する。検査器自身の信頼性も管理し、確認できなかったリスクを明示する。

**Linux x86_64 用の署名済みフォルダを受け取った方**は、[初回導入とコミット前の確認](docs/guard.md#linux-配布版の初回導入) から始めてください。Git と Bubblewrap などの基本環境があれば、検査器4本を個別に準備する必要はありません。試験版は一般配布前です。

通常版は [インストール](#インストール) 後に次の3手順を試してください。**コミット前の npm 差分だけなら DB・OSV-Scanner・Docker は不要**です。秘密情報やコードも調べたい場合は [試験版の guard](#試験版の-guard) を参照してください。

## 普段使いの3手順

依存の検査と更新候補の確認には [DB の準備](#初回のdb準備) が必要です。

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

警告だけの場合や対象がない場合は終了0です。停止条件に該当すれば3、検査異常は2です。秘密情報や Dockerfile は確認しません。既知の勧告の検査には手順1の `check` を使います。OSV は作業ファイルを、Git 差分はステージ済みのファイルを読みます。

### 3. 更新候補を試す

勧告が出たら、ローカル Docker、対応するテストイメージ、依存キャッシュを用意し、ロックとマニフェストのあるフォルダで実行します。

```sh
osv-concierge review
```

対象が決まっている場合は、検出された依存名を指定します。次は Cargo の例です。

```sh
osv-concierge review --package serde_json
```

npm と Cargo の両方がある場合は `--kind next`（npm）か `--kind rust`（Cargo）で絞ります。`review` の終了0には「検出なし」と「採用を推薦」があります。検出なしでは隔離試験を省略します。推薦後も他の勧告が残ることがあります。

「採用を推薦」と出たら、解消した勧告・残っている勧告・試験範囲を確認してから、自分で更新を適用します。「保留」なら固定版、キャッシュ不足、試験失敗などの理由が表示されます。候補の適用は行いません。[試験の準備と判定の読み方](docs/daily-use.md#勧告から更新を1件試す)

## インストール

### macOS・GNU/Linux

本体の [LTS 自動更新](docs/ci-lts.md) は専用の導入を選んだ場合に限ります。正式 LTS はまだ配信していません。以下のソース版に定期通信はありません。

ビルドには Rust 2024 対応のツールチェーンとシステムリンカーが必要です。

```sh
git clone https://github.com/mt4110/osv-concierge.git
cd osv-concierge
cargo install --path . --locked
osv-concierge --version
```

初回ビルドでは依存を取得する場合があります。キャッシュが揃っている環境では `--offline` を追加できます。コマンドが見つからない場合は、Cargo のインストール先（既定は `~/.cargo/bin`）を PATH に含めてください。勧告の検査には [公式 OSV-Scanner v2](https://google.github.io/osv-scanner/installation/) を検査フォルダの外に置き、そのディレクトリを PATH に含めます。Docker が必要なのは、`review` で隔離試験に進む場合です。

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

## 試験版の guard

Apple Silicon 搭載 Mac と GNU/Linux x86_64（Debian 系）で、作業中のファイルやコミット予定分をまとめて調べます。**署名付きの検査器一式は一般配布前です。** 通常の `setup` は OSV DB 用です。`setup --guard` はローカルの検査器の準備状況を表示します。Linux では Bubblewrap と非特権ユーザー名前空間が必要です。初回の受入方法は [署名付き一式の準備](docs/guard.md#初回の準備) を確認してください。

```sh
osv-concierge setup --guard   # 準備状況を確認。変更なし
osv-concierge guard           # 現在のフォルダ以下の作業ファイル
osv-concierge guard --staged  # Git ルートで git add 後の変更
```

- `guard` は対象に応じて秘密情報、Dockerfile、Rust・JS/TS、GitHub Actions、直下の依存を検査します。依存には[所定の場所に置いた OSV-Scanner v2](docs/guard.md#今のフォルダをまとめて見る) と登録済み DB が必要です。直下の npm・Cargo のマニフェストに対応するロックがない場合、依存は未確認です。
- `guard --staged` は npm 差分・秘密情報・Dockerfile を確認します。OSV-Scanner、DB、Docker は不要です。`hook install` が登録するのは従来の `pre-commit` です。
- いずれも終了0は対象内の通過、2は実行異常、3は停止・要確認、4は保留です。3でも未確認の項目が残る場合があります。[検査ごとの範囲と限界](docs/guard.md)

## 対応範囲

- `check` の依存検査は npm のロック v2/v3 と Cargo.lock v3/v4 が対象です。Go、Yarn、pnpm、Bun、非公開の取得元などは対象外です。
- Docker は更新前後の隔離試験に使います。`guard` の試験版では、保存済みイメージのOS依存・npm依存・実行設定・秘密情報もオフラインで確認できます。秘密は最終状態に残るものと過去の層だけに残るものを区別します。[オフラインのイメージ検査](docs/guard.md#保存済みイメージの中身を見る)。
- `guard --guest-inventory` は、署名済みのDebian VM台帳をオフライン検査します。別ゲストと採取期限切れを区別し、Debian配布版の勧告を照合します。[VM台帳の検査](docs/guard.md#保存したvmゲスト台帳を見る)。
- `guard --nix-closure` は、保存した NixOS の稼働世代と Syft・Grype の検査結果を照合します。旧世代や指定ユーザーの出力を分け、勧告候補・版の不一致・根拠を確認した修正済みや誤検知を表示します。登録版の勧告DBも使えます。[NixOS の検査](docs/guard.md#保存したnixosの参照閉包を見る)。
- 配布前は `guard --artifact` で、手元の成果物をClamAV LTSでオフライン検査できます。定義切れ、暗号化、読み飛ばしは未確認です。通過には生成元で確認した SHA-256 も必要です。[成果物を調べる](docs/guard.md#配布前の成果物を調べる)。
- `review` はキャッシュから検証できる更新候補を1件試します。固定版や複数依存の同時更新など、候補を生成できない場合があります。
- 判定の根拠はロック、DB、実施した試験です。パッケージの真正性や本番での安全性は、判定の範囲に含まれません。

## 詳細と開発

- [利用ガイド](docs/daily-use.md) · [設計](docs/design.md) · [アーキテクチャ](docs/architecture.md)
- [署名・保存済み配備情報・継続監視の実験的な手順](docs/advanced.md)
- [コントリビュート](CONTRIBUTING.md) · [脆弱性の報告](SECURITY.md)

MIT ライセンスです。利用・改変・再配布の条件は [ライセンス本文](LICENSE) を参照してください。
