# OSV DBの更新と再検査履歴の署名

[定期実行](watch.md)を導入する場合、以下の手動操作は初期設定まで。`watch-init` 後の更新と追記は、別保管した最新ハッシュも同時に進める `watch-update` と `watch` を使う。

Next.jsとRustの[署名済み修正ペア](remediation.md)を使い、更新したDBで再検査する。1区間は1種類のDBと1〜64件の観測。次の区間で同じDBを使い続けても、新しいDBを取り込んでも、解消・再発の状態を引き継げる。アプリの再ビルドや配備操作は不要。

## 何を信頼するか

- 配布担当者は、対象エコシステム、取得元、内容、更新時刻を別途確認したローカルのOSV ZIPを承認する。信頼する経路で得たZIPのSHA-256を指定し、配布専用のEd25519鍵で署名する。ツールが確かめるのはこの承認とZIPの一致まで。OSV公式の配布署名や、収録された勧告の完全性を保証するものではない。ネットワーク経由の取得はしない。
- ビルド、配布、履歴の鍵を分け、公開鍵とビルド証拠のハッシュを信頼する経路で固定する。配布用の秘密鍵は再検査側に渡さない。履歴の署名は検査担当者の記録を認証する。ECSの応答そのものをAWSが発行したことや、本番での関数実行までは証明しない。
- **DBと履歴、それぞれの最新ハッシュを保管先の外に保存する。** 信頼する別媒体や変更を管理できる台帳を使う。保存先と最新ハッシュを同時に過去の整合した状態に戻された場合や、信頼する鍵・時計まで置き換えられた場合は検出できない。初回の空ディレクトリだけに `init` を指定する。
- 時刻の単位はUnix秒。`NOW` は信頼する呼び出し側が与える。実運用では現在時刻を取得して履歴の `as_of` にも同じ値を使う。以下の例は架空の観測時刻での再現試験。

## コマンド

```text
sign-database KIND ZIP ZIP_SHA256 SERIAL PUBLISHED EXPIRES PREVIOUS OUT KEY
update-database KIND BUNDLE RELEASE_SHA256 STORE HEAD DB_PUB NOW
rescan-signed PROOF PIN BUILD_PUB HISTORY JOURNAL HEAD STORE DB_HEAD DB_PUB LOG_KEY NOW [SOCKET] [--plan INPUT]
verify-history JOURNAL HEAD LOG_PUB STORE DB_HEAD DB_PUB
```

1. `sign-database` は新規ディレクトリに `database.zip`、`release.json`、`release.sig` を作る。KINDは `next`（npm）か `rust`（crates.io）。初回のSERIALは1、PREVIOUSは `init`。次からは直前の `release_sha256` と次の連番を渡す。ZIP上限384 MiB。先頭マーカーと承認ハッシュを確認する。ZIP内容を使った検査は再検査時に行う。
2. `update-database` は承認した `RELEASE_SHA256` と配布公開鍵を使い、既存の履歴と受け取ったDBを検証する。STOREにはエコシステム別の専用ディレクトリを用意する。更新時刻が進まない版、過去のZIPの再利用、連番や前回ハッシュの不一致、対象違い、未来・期限切れを拒否する。利用可能な期間は `PUBLISHED <= NOW < EXPIRES`。既存のZIPは上書きしない。成功したら `database_head` を別保管する。
3. `rescan-signed` のHISTORYは[再検査入力](rescan.md#履歴を更新する)と同形式。各行で `database` は `database.zip` とし、`database_at` と `database_sha256` は最新版の `published` と `sha256` を指定する。ZIPはSTOREからのみ読む。実行時にも期限と `max_database_age` を確認する。JOURNALはビルド証拠の組ごとに分け、時刻を進める。途中で `max_age` と `max_database_age` は変更できない。以前の未署名レポートを取り込む機能はない。
4. 再検査の終了0・3・4はいずれも署名済みの区間が追加される。新しい `journal_head` を別保管する。判定は順にclear、affected、unknown。終了2はエラー。過去の判定のほか、試験時の実行記録、基準版と採用版の稼働台数、最新の修正候補は `report` 以下で確認できる。`--plan` の候補には履歴の一部として署名が及ぶが、候補をビルド・試験して承認した証拠にはならない。自動適用は行わない。
5. `verify-history` は公開鍵と保管済みの両ハッシュを使用する。Dockerやソースは不要。署名、連番、過去の全ZIP、レポート、状態、候補ファイル、OSV生出力を確認する。履歴の各DBの期限はその評価時点で確認する。終了0は履歴の整合性を表す。新しいDBを取り込んだ後は `last_scanned_release` と `database_head` を比較して再検査が必要か確認する。

## 欠落と障害の扱い

各区間の `segment.json` に直前のハッシュ、連番、累積観測数、証拠とDBの識別子、各ファイルのハッシュを入れて署名する。ビルド、DB、履歴で署名対象の先頭に付ける識別子を分ける。署名済みの `history.json` には保存済みECS応答のハッシュを入れる。生の応答は複製しないため、観測から再実行する場合は元の入力も保存する。

| 状況 | 結果 |
|---|---|
| 区間の途中の欠落、重複、ファイル改変、署名対象外の候補追加 | 検証失敗 |
| 末尾の切り詰め、異なる履歴への差し替え | 保管した最新ハッシュとの不一致で検証失敗 |
| 隣接する観測間隔が `max_age` を超えた | `report.journal.observation_gaps` に両端の時刻、監査時に `observation_gap_count` を表示 |
| 記録前に観測が抜け、間隔は期限内 | 検出できない。取得元の連番や別の収集記録が必要 |

追記時は過去の署名と区間の全ファイルを読み直す。DBは全メタデータと使用する最新版ZIPを確認し、全ZIPは監査時に確認する。古い区間を再スキャンする必要はない。履歴の検証コストは保管量に応じて増える。全区間を保持する。書き込みは専用ディレクトリに1プロセスずつ行う。連番のディレクトリは排他的に作成する。途中停止で不完全な区間が残った場合は追記が止まる。原本を保全し、別の場所に最後に確定した区間まで復元して両ハッシュで照合する。鍵のローテーションや外部台帳の自動更新は未対応。

## 再検証

[実行時検査のCargo例](runtime.md#試す)で既に作った `out`、`input`、`socket` を使う。初回の64観測で解消する。テスト用の架空のDBとECS応答を使う例であり、ハッシュや時刻をテストデータから取得する手順は本番に転用しない。

```sh
cargo build --release --offline --locked --bin osv-concierge --example signed_batches
bin="$PWD/target/release/osv-concierge"
q=$(mktemp -d)
mkdir "$q/db" "$q/log"
"$bin" keygen "$q/publisher"
"$bin" keygen "$q/recorder"
target/release/examples/signed_batches "$out/summary.json" "$q/demo"
h="$q/demo/batch-1"
now=$(jq -er .as_of "$h/history.json")
published=$(jq -er '.rounds[0].database_at' "$h/history.json")
hash=$(jq -er '.rounds[0].database_sha256' "$h/history.json")
pin=$(jq -er .proof_sha256 "$out/summary.json")
"$bin" sign-database rust "$q/demo/fixtures/new.zip" "$hash" 1 "$published" \
  "$((published+90))" init "$q/bundle-1" "$q/publisher/signing.key" > "$q/signed.json"
release=$(jq -er .release_sha256 "$q/signed.json")
"$bin" update-database rust "$q/bundle-1" "$release" "$q/db" init \
  "$q/publisher/verify.pub" "$now" > "$q/receipt.json"
db=$(jq -er .database_head "$q/receipt.json")
"$bin" rescan-signed "$out/proof" "$pin" "$out/keys/verify.pub" "$h" "$q/log" init \
  "$q/db" "$db" "$q/publisher/verify.pub" "$q/recorder/signing.key" "$now" "$socket" > "$q/first.json"
head=$(jq -er .journal_head "$q/first.json")
h="$q/demo/batch-2"
now=$(jq -er .as_of "$h/history.json")
code=0
"$bin" rescan-signed "$out/proof" "$pin" "$out/keys/verify.pub" "$h" "$q/log" "$head" \
  "$q/db" "$db" "$q/publisher/verify.pub" "$q/recorder/signing.key" "$now" "$socket" \
  --plan "$input" > "$q/second.json" || code=$?
test "$code" = 3
head=$(jq -er .journal_head "$q/second.json")
"$bin" verify-history "$q/log" "$head" "$q/recorder/verify.pub" "$q/db" "$db" "$q/publisher/verify.pub"
```

65回目の再発、66回目の継続に続き、67回目のDB更新と新規検出まで確認するには[再検査と同じ環境変数](rescan.md#再検証)で以下を実行する。Next.jsとRustの両方で改変や欠落の拒否も試す。

```sh
cargo test --release --offline --locked -p osv-concierge --test ledger -- --include-ignored --test-threads=1
```
