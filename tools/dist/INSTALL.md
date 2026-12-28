# osv-concierge を Homebrew で使う

Homebrew 7 向けのローカル配布物です。実機での導入確認は Apple Silicon Mac が対象です。既知の勧告の検査に使う公式 OSV-Scanner は Formula の依存として導入します。初回検査に Docker・Rust・Cargo・Node.js は不要です。公開 DB の取得に curl 7.83 以降を使います。

## 初回だけ

信頼できる提供者から受け取った配布物を保管するフォルダで操作します。配布物の SHA-256 は別経路で確認してください。同梱の一覧ではファイル間の整合性を確認できます。

```sh
shasum -a 256 -c SHA256SUMS
```

すべて OK であることと `osv-concierge.rb` の内容を確認してから進みます。ローカルの配布元を登録し、対象の Formula だけを信頼します。すでに同じ名前の配布元がある場合は接続先を先に確認してください。各行でエラーになった場合はそこで止めます。

```sh
brew tap local/concierge "$PWD/osv-concierge.bundle"
brew trust --formula local/concierge/osv-concierge
brew install osv-concierge
osv-concierge --version
osv-scanner --version
```

同名パッケージと競合する場合は `brew install local/concierge/osv-concierge` と指定します。PATH に別の版がある場合は `"$(brew --prefix local/concierge/osv-concierge)/bin/osv-concierge" --version` で確認できます。配布元の参照を保つため、登録した bundle はその場所に残します。Homebrew の自動更新設定によってはインストール時に外部通信が発生します。

## 依存が導入済みのオフライン環境

Homebrew は導入済みの OSV-Scanner がカタログより古い場合にも更新を要求することがあります。外部から取得できない環境では、公式 OSV-Scanner v2 が PATH にあることを確認し、チェックサム照合済みの本体アーカイブから展開できます。配布物名のバージョンと CPU を手元のものに合わせてください。

```sh
osv-scanner --version
mkdir -m 700 "$HOME/osv-concierge-local"
tar -xzf osv-concierge-0.20.0-rc.1-aarch64-apple-darwin.tar.gz -C "$HOME/osv-concierge-local"
export PATH="$HOME/osv-concierge-local:$PATH"
osv-concierge --version
```

## 調べたいプロジェクトで

`package-lock.json`、`npm-shrinkwrap.json` または `Cargo.lock` があるフォルダに移動します。

- 登録済みの DB で検査するには `osv-concierge` を実行します。外部取得はありません。
- 外部から取得せずに初めて使う場合は `osv-concierge setup --npm ./npm-all.zip` または `osv-concierge setup --cargo ./crates-all.zip` で手元の ZIP を登録した後、`osv-concierge` を実行します。ZIP はその場所に残します。手動登録分は鮮度不明です。
- 公開 DB を取得して検査する場合は `osv-concierge setup` を実行します。必要な種類の DB を取得し、配布元の更新から24時間以上たった自動管理分を更新します。配布元には接続元 IP と DB の種類が伝わります。

| `check`・通常の `setup` の終了コード | 意味 |
|---|---|
| 0 | 対応範囲で該当する勧告や停止条件なし |
| 2 | エラー。表示された接続先や入力などを確認 |
| 3 | 要確認。勧告またはコミットを止める条件あり |
| 4 | 判定保留、未検査あり、または対象なし |

検査結果やプロジェクトの内容は送信しません。Git フックの登録や修正の適用も行いません。詳しくは `osv-concierge help setup` と `osv-concierge help check` を参照してください。

更新候補を試す場合だけ `osv-concierge help review` で検査範囲と必要な準備を確認します。隔離試験にはローカル Docker、Linux 用イメージ、依存キャッシュが必要です。自動取得はしません。`review` の終了0は推薦または検出なし、4は保留、2はエラーです。
