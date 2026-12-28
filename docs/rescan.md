# 署名したNext.jsとRustの成果物を再検査する

このページは単発の `rescan-remediation` 用。署名済みの更新DBを使う場合と、64回を超えて履歴をつなぐ場合は[DB更新と履歴の署名](signed-history.md)を参照する。

昨日まで検出されなかった依存に勧告が出たとき、どの配備が影響を受けるかを調べる。[build-remediation](remediation.md) の証拠schema 3〜6に含まれる基準版と採用版を1組として扱う。各版の署名に結び付いたlockfileを再検査する。イメージ内のOSパッケージやlockfileにない依存の網羅検査は対象外。`build-release` 単体の証拠には必要な検査記録がない。

## 実行

```text
osv-concierge rescan-remediation PROOF PROOF_SHA256 PUBLIC_KEY HISTORY OUT [UNIX_SOCKET] [--plan INPUT]
```

- PROOFは両版のOCIアーカイブ、lockfile、検査結果、署名を含む元のディレクトリ。信頼する公開鍵と証拠のSHA-256は別経路で固定する。署名用秘密鍵は不要。
- 署名時のランナーを同じイメージIDでローカルDockerに残す。バージョン照合後、ネットワークを無効にしてOSVを実行する。ソケットの既定値は `/var/run/docker.sock`。アプリの起動、再ビルド、再計測はしない。
- HISTORYは保存したDBとECS応答を置くディレクトリ。OUTは入力の外に毎回新設する。標準出力と `OUT/report.json` で結果を確認できる。OSVの生出力もDBのハッシュと版をファイル名にして保存する。
- 終了コードは最終回の判定で決まる。0は全体がclear、3はaffected、4はunknown。2は証拠や入力の不一致、スキャン失敗などで、有効な判定として扱わない。

## 履歴を更新する

HISTORY直下の `history.json` に1観測につき1行分のデータを `rounds` に追加し、`as_of` を現在の評価時刻に更新して再実行する。以下は構造例。時刻はUnix秒、ハッシュの例は実ファイルのSHA-256小文字64桁で置き換える。

```json
{
  "schema": 1,
  "as_of": 1800000030,
  "max_age": 300,
  "max_database_age": 86400,
  "rounds": [
    {
      "at": 1800000020,
      "database_at": 1800000000,
      "database": "npm-1.zip",
      "database_sha256": "sha256:<database hash>",
      "capture": "ecs-1.json",
      "capture_sha256": "sha256:<capture hash>"
    }
  ]
}
```

1. 署名時と同じ形式のnpmまたはcrates.io用OSV ZIPと、[保存済みECS応答](../examples/ecs/capture.json)の `snapshots` を1件だけ含むJSONを用意する。ファイル名はディレクトリを含めない。ZIPは384 MiB、個々のJSONは16 MiBまで。
2. `database_at` はDBの更新時刻。同じDBを繰り返す場合はファイル名、ハッシュ、時刻を固定する。別のDBは時刻も進める。履歴内の巻き戻しを拒否する。DBの時刻と観測時刻は各回の `at` 以下とする。各観測は採用版ビルド以降とし、観測時刻と `at` はそれぞれ昇順で重複させない。
3. `at` から観測までの秒数とDBまでの秒数をそれぞれの期限と比べる。最終回だけ `as_of` を使う。過去のJSON判定を信頼せず、1〜64回分を再生する。1回の起動内で同じDBのスキャン結果を再利用する。生出力合計64 MiB、レポート16 MiBが上限。
4. 履歴を切り替えると過去の解消・再発状態は引き継がれない。元の履歴を保管する。DBの取得、AWS照会、スケジュール登録は行わない。DBの配布元・対象範囲・更新時刻、ECS応答の真正性、時計、履歴そのものの保全は呼び出し側で担保する。ファイルと履歴のハッシュ照合だけでは、両方の差し替えや履歴の切り詰めを検知できない。元の署名は今回のDB・観測・レポートには及ばない。

## 結果を読む

`checks[].baseline` と `candidate` はイメージ単位。最初は署名時の検査、以降は直前の検査と、エコシステム・名前・版・OSV IDで比較する。`findings[].change` はnewまたはcontinuing。消えた検出は `no_longer_reported` に残る。`runtime` はschema 6の同じ版・同じイメージの[試験時記録](runtime.md)のみで、未計測はnull。未観測でも検出に含める。本番での実行や個別関数への到達は断定できない。

`checks[].issues` はサービス上の状態。版をまたいでエコシステム・名前・OSVの主IDを追う。別名の統合は行わない。ビルド時に検出済みでも、配備中の初確認はnewになる。

| 状態 | 条件 |
|---|---|
| new / continuing | 新鮮な観測で対象digestが稼働中。初回と継続を区別する。部分取得でも確認した台数は有効 |
| resolved | 稼働中に確認した勧告が元の版で引き続き検出され、配備は対象外の版に全台切り替わった |
| reopened | 解消後に対象digestの稼働を再確認。次回からは再びcontinuing |
| unknown | DBや観測の期限超過、部分取得で対象未確認、未知のdigest、0台、DBからの勧告消失など。直前までの状態は忘れない |
| clear | 全台を照合でき、対象の版が配備されておらず、今回の解消イベントもない |

`coverage.issues` で取得漏れや世代交代を、`unmatched` で証拠にないタスク数を確認する。総合判定はaffectedを優先し、次にunknownを優先する。

## 次の修正候補

`--plan INPUT` を指定すると、最終回で対象と確認した版ごとに [graph探索](graph.md) を行う。INPUTの `source/` は元のいずれかの署名済みスナップショットと一致する必要がある。配備版のlockfileをメモリ上で組み合わせ、ソース全体のハッシュを再照合する。Next.jsではINPUTのnpmキャッシュ、Rustではローカルのcrates.ioキャッシュと一時領域での `cargo update --offline` を使う。検査用DBは履歴の最終回を使う。

各版で最大12通りの解決と全差分・OSV再検査を行い、最大3案のlockfileをOUTへ出す。`plans` の `scan_only` は試験、ビルド、署名を経ていない案。候補がない場合は件数と `generation.graph.trials` または `blocked` の理由を見る。以前の勧告が同じ版の検査から消えた場合も候補生成を止める。入力省略時は `source_required`、期限切れは `stale`。入力ソースの不一致は終了2。自動適用は行わない。

## 再検証

[実行時検査のCargo例](runtime.md#試す)で作成済みの証拠と同じ変数を使う。CLIと履歴生成例だけを用意する。付属のDBとECSは合成データで、実在する脆弱性や配備事実を示さない。

```sh
cargo build --release --locked --offline --bin osv-concierge --example rescan_history
pin=$(jq -er .proof_sha256 "$out/summary.json")
target/release/examples/rescan_history "$out/summary.json" "$out/checks" --rollback
code=0
"$bin" rescan-remediation "$out/proof" "$pin" "$out/keys/verify.pub" \
  "$out/checks" "$out/reports-1" "$socket" --plan "$input" || code=$?
test "$code" = 3
jq '[.checks[].issues[] | select(.advisory=="DEMO-rescan") | .state], .plans' "$out/reports-1/report.json"
```

期待値は `new → continuing → unknown → resolved → reopened`。`--rollback` を外し、新しい履歴・出力先で試すと、採用版に新しい勧告が出た7回目も確認できる。Next.jsの例は同じサービス名を使い試験用のconcierge-fixtureを含む署名済みペアを指定する。

結合試験では `CONCIERGE_TEST_RESCAN_DIR/{next,rust}/` の下にそれぞれ `proof/`、`verify.pub`、`summary.json` を用意し、`CONCIERGE_TEST_RESCAN_INPUT/{next,rust}/` に対応する入力を置く。両方とも実行を観測したruntime例を使う。ローカルソケットは `CONCIERGE_TEST_SOCKET` で指定する。

```sh
cargo test --release --locked --offline -p osv-concierge --test rescan -- --ignored --test-threads=1
```
