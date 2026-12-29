# npm更新候補の検証

`osv-concierge validate-update DIR IMAGE_ID [UNIX_SOCKET]` は、供給されたnpm lockfileから修正候補を選び、現在版からの更新を比較します。適格な候補をJSONに出します。入力ファイル、Git、運用中のサービスには適用しません。

## 試す

信頼するローカルLinux Dockerデーモンを使います。同じデーモンで下記のイメージを事前に準備してください。ビルドには公開ベースイメージの取得が必要な場合があります。

```sh
docker build -t osv-concierge-runner - < runner/npm-osv.Dockerfile
image_id=$(docker image inspect --format '{{.Id}}' osv-concierge-runner)
cargo run --locked -- validate-update tests/fixtures/update "$image_id"
```

第3引数を省略した場合は `/var/run/docker.sock` を使います。Colimaなど別のUnixソケットを使う場合は、ビルド、イメージIDの照会、CLIに渡すソケットを同じデーモンで揃えます。ローカルで照会した `sha256:…` のIDを指定します。

付属のテストデータのパッケージと勧告は架空です。1.0.1は勧告を解消しますが試験が失敗し、1.0.2は両方通ります。1.1.0には勧告が残り、1.2.0は評価上限で対象から外れます。推薦は `b-good.json` です。

## 自分の入力を用意する

検証用の別ディレクトリに、必要なファイルだけを入れます。信頼できる生成元から取得したOSVデータとパッケージのtarballを使ってください。

| パス | 内容 |
|---|---|
| `plan.json` | `{"schema":1,"package":"example","advisory":"GHSA-…","candidates":["candidate-a.json","candidate-b.json"]}` |
| `source/` | 同一プロジェクトの試験用ソース。 `package.json`、基準版 `package-lock.json`、`npm test` に必要なファイル |
| `source/vendor/npm/*.tgz` | 事前取得した依存のtarball。各試験で一時npmキャッシュに登録され、npmはlockfileのintegrityを使ってオフライン導入する |
| `npm-osv.zip` | OSV-Scanner v2と互換性のあるnpm用の `all.zip`。[OSV-Scannerのオフライン仕様](https://google.github.io/osv-scanner/usage/offline-mode/) |
| `candidate-a.json` など | 同じ `package.json` と試験を使える更新候補のnpm lockfile。1〜12件 |

対象は単一のnpmプロジェクトのlockfile v2/v3です。対象パッケージは `node_modules/<package>` に置かれる安定版を指定し、依存は公開npmレジストリのtarballとintegrityを必要とします。ワークスペース、エイリアス、ローカル・Git・独自レジストリの依存、package.jsonの変更を伴う更新、候補lockfileの生成は初期対象外です。

入力は通常ファイルに限定し、リンク、特殊ファイル、Gitメタデータ、npmの設定ファイル、インストール済み依存、shrinkwrap、一般的な.envファイルを拒否します。試験に不要な認証情報や設定は入力に含めないでください。上限はソース64 MiB、DB 384 MiB、候補1件16 MiB、候補合計48 MiBです。

## 判定と証拠

1. 基準版より新しい安定版を抽出し、同一内容の候補をまとめます。パッチ、マイナー、メジャーの順で並べ、同じ区分は配置パスの変更数、版、ファイル名の順で最大3件を選びます。
2. 基準版で対象のOSV IDまたは別名が見つかることを確かめ、基準版の試験を実行します。
3. 候補を同じDBとイメージ、空のOSV設定で再検査します。出力した部品の集合とlockfileの集合が一致し、OSVの終了状態と出力が整合することを要求します。対象の勧告が残る候補、検出座標が増えた候補、検査が完了しない候補は試験を省略します。
4. 基準版が試験に通っていれば、残りの候補に `npm ci --offline --ignore-scripts` を実行します。実際に入った対象パッケージの名前と版を確認してから `npm test --ignore-scripts` を実行します。明示したtestスクリプトは動きます。インストールフック、pretest、posttestは対象外です。[npm ciの仕様](https://docs.npmjs.com/cli/v10/commands/npm-ci/)
5. 選定順で最初に適格となった候補を `recommended` に出します。失敗理由は候補ごとに記録します。推薦ありは終了0、適格なしは4、入力や基準検査のエラーは2です。

JSONにはイメージID、OSV・Node・npmの版、DBとlockfileのSHA-256、試験入力、標準出力、標準エラーのSHA-256を記録します。生ログはJSONに含めません。検証からイメージ作成、保存済みECS応答との照合まで進める場合は [ビルド証拠の手順](build-proof.md) を使います。[ビルド証拠の署名と検証](signed-build.md)も利用できます。

## 隔離とコードの境界

- 検査用と試験用に別々のコンテナを作ります。検査にはlockfileとDBだけを、試験には共通ソースと候補lockfileをtarとして標準入力に渡します。ホストのホーム、フォルダ、ソケット、認証環境はコンテナに渡しません。
- コンテナは非root、権限昇格なし、追加capabilityなし、外部ネットワークなし、読み取り専用ルートです。書き込みは上限付きtmpfsを使います。CPU、PID、メモリ、実行時間と出力サイズを制限します。イメージとDockerデーモンは利用者の信頼境界に入ります。[Docker runの仕様](https://docs.docker.com/reference/cli/docker/container/run/) · [Dockerのnoneネットワーク](https://docs.docker.com/engine/network/drivers/none/)
- [判定と実行順](../crates/core/src/update.rs)は入力と `Runner` を受け取ります。[ローカル実装](../crates/local/src/update.rs)がスナップショット、アーカイブ、Dockerプロセスを管理します。[責務と依存方向](architecture.md#実行順と権限の分離)も参照してください。
- テストの `stdout_sha256` は個々の実行ログのハッシュです。同じ入力の再実行でも変わることがあります。回帰確認では入力ハッシュ、検査範囲、試験結果、除外理由、推薦を比較してください。

## 実環境テストを再実行する

更新検証・npm の隔離試験3件、組み込みビルダー2件、署名・Dockerfile関連3件を実行します。npm の隔離試験にはホストの PATH 上に公式 OSV-Scanner v2 が必要です。Dockerのcontainerd image storeとBuildxで動作を確認しています。試験後もローカルにタグなしイメージが残ります。

```sh
export CONCIERGE_TEST_IMAGE="$image_id"
export CONCIERGE_TEST_SOCKET=/var/run/docker.sock
cargo test --release --locked --test update -- --ignored --test-threads=1
```
