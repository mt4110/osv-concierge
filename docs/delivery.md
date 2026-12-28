# 収集予定の照合、再送とハートビート

Next.jsとRustで同じ手順を使う。保存済みECS応答の収集側が「次は2番までの観測を送る」と署名しておけば、3番が永遠に来なくても2番の遅れを判定できる。

| 表示 | どこまで進んだか | 確認に使う記録 |
|---|---|---|
| `planned` | 収集側が送信を予定した末尾 | 収集側が署名した予定番号 |
| `stored` | 収集側に原本を保存した末尾 | outboxの連番と原本のハッシュ |
| `received` | 受信側が受け付けた末尾 | ANCHOR内のinboxの署名と原本 |
| `confirmed` | 再検査を終えて確定した末尾 | 公開済み監視記録の `queue.through` |

この順に番号が同じか小さくなる。たとえば `2 / 2 / 1 / 1` なら、2番の原本は収集側にあり、未受信。収集側と受信側の同じ番号はハッシュと観測時刻も照合する。

## 準備

[単体監視の設定例](watch.md#初期設定)から `capture` を省き、`schema` を `3` にし、次の `delivery` を追加する。例では `interval` は300秒。DB、履歴、ANCHOR、outboxはプロジェクトごとに専用の正規化した絶対パスを使う。ANCHORとoutboxは新規作成するので親だけ用意する。収集用の鍵は、ビルド・DB・監視用の各鍵と別に `keygen` で作る。

```json
{
  "schema": 3,
  "delivery": {
    "outbox": "/srv/collector/web",
    "collector_key": "/keys/web-source/signing.key",
    "collector_public": "/keys/web-source/verify.pub",
    "collector_timeout": 180,
    "monitor_timeout": 600,
    "delivery_timeout": 480
  }
}
```

時間は秒単位。収集の周期より長い `collector_timeout`、監視間隔・検査時間・起動の遅れを含めた `monitor_timeout`（`interval` より大きい値）、予定から確定までに許容する `delivery_timeout` を選ぶ。各期限に達した後の最初の照合で警告する。

```sh
bin="$PWD/target/release/osv-concierge"
cfg=/config/web.json
anchor=/Volumes/Independent/web
"$bin" keygen /keys/web-source
"$bin" watch-init "$cfg" "$anchor" "$db_head" init
"$bin" collector-init "$cfg" "$anchor"
```

`db_head` は別経路で固定した取り込み済みDBのハッシュ。例の `init` は空の履歴用。schema 1・2の既存設定は従来どおり利用できる。変更すると設定ハッシュが変わるため、既存の保管先を書き換えない。処理済みのschema 2のキューをschema 3に自動移行する機能はない。切り替える場合は旧系列の未処理分を確定し、記録と各末尾を保全して新しい系列を開始する。

## 収集処理から呼ぶ

```sh
"$bin" collector-beat "$cfg" 1
"$bin" collector-put "$cfg" 1 /input/web/0001.json
"$bin" collector-beat "$cfg" 2
"$bin" collector-put "$cfg" 2 /input/web/0002.json
```

- `collector-beat CONFIG PLANNED [NOW]` は収集側の生存と、その時点で送るべき最後の連番を記録する。最初は0、以後は単調非減少。収集処理が動いている間、変化がなくても現在の予定番号で定期的に呼ぶ。空振りと取得失敗を区別し、取得する予定が決まった時点で先に番号を記録する。収集の成否を見ずに別のタイマーで生存だけを報告すると停止を見落とす。
- `collector-put CONFIG SEQUENCE CAPTURE [NOW]` は1から連続する番号と、単一スナップショットの原本を同期して保存する。観測時刻はUnix秒で厳密に増加させる。新規保存は生存報告も兼ね、未宣言の番号はここで予定に含める。同じ番号・同じバイト列の再送は `duplicate`。生存時刻や予定の期限を更新しない。同じ番号で異なる内容、飛び番、将来の観測は拒否する。1件の原本は最大16 MiB。
- 両操作とも初期化後は受信側のANCHORと監視の秘密鍵を必要としない。設定、各公開鍵、収集秘密鍵とoutboxは収集側から利用できる場所に置く。保存した原本は非公開とし、自動削除しない。schema 3では受信側の `watch-put` に直接投入できない。

## 再送、監視、停止検知

[収集履歴の世代化・退避と空き容量の監視](collector-storage.md)も利用できる。見守りの記録には保存先ごとの `capacity` が加わる。空き容量の状態変化は `capacity[].changed` を参照する。

[一括監視の一覧](queue.md#一括設定と実行)にschema 3のプロジェクトを登録する。次の3つをそれぞれ別のターミナルで実行する。回数を末尾に付けるとその回数で終了する。

```sh
osv-concierge fleet-forward /config/fleet.json
osv-concierge fleet-watch /config/fleet.json
osv-concierge fleet-guard /config/fleet.json
```

- `fleet-forward` は保存済みの未受信分を各回最大64件ずつ送る。エラー時は次回に再試行する。受信済み・未確定の分は監視が引き継ぐ。受信側の記録にまだ固定されていない末尾が消えたときは、収集原本から同一内容を再送できる。既に固定された記録の欠落、署名や原本の不一致はエラーとして保全・調査する。
- `fleet-watch` は再検査と差分通知を行う。監視の生存は確定した `last_tick` で判定する。起動直後は収集初期化時刻を猶予の起点とする。受け付けただけの記録、未確定の `pending`、期限前の確認、DB更新、停止確認だけでは生存時刻は進まない。DB期限切れで監視処理自体は完了する場合があるため `monitor_health` も確認する。
- `fleet-guard` は監視の排他ロックを待たずに収集と監視の署名付き記録を確認する。警告の発生は `raised`、解消は `recovered`。同じ警告が継続中は再起動後も繰り返し通知しない。各確認を `ANCHOR/guards/<12桁>/record.json` と署名に残す。通知の正本はこの記録。標準出力への配送は保証しない。
- 1回だけ実行するには順に `fleet-send`、`fleet-once`、`fleet-guard-once` に一覧ファイルを指定する。単体なら `collector-send`、`watch-once`、`watch-guard` に `CONFIG ANCHOR` を渡す。単発操作の末尾の任意引数 `NOW` はオフライン再現用のUnix秒。終了0は操作成功で、警告は `delivery.alerts` に出る。エラーは終了2。一括では個別障害があっても他の結果を保持する。

| 警告 | 判定と対応 |
|---|---|
| `collector_stopped` | 最終生存報告の期限超過。収集処理と送信予定を確認する |
| `monitor_stopped` | 最終監視処理の期限超過。実行状況、ロック、エラー、検査の長期化を確認する |
| `source_missing` | 予定に対応する原本が収集側にない。次の未保存番号から原本を回収する |
| `undelivered` | 保存済みの原本が受信側に届いていない。転送処理と受信先を確認する |
| `unconfirmed` | 受信済みで再検査の確定待ち。監視とDBの状態を確認する |

下3つの期限は、各段階で最初に不足する番号が当初予定された時刻から測る。ハートビートや遅れて届いたデータで猶予を延ばさない。このため遅配直後に `undelivered` から `unconfirmed` に変わることがある。複数の警告は同時に成立する。

## 保全と限界

単発の `watch-guard` が返した最新の `guard_head` を独立保管する。確認を重ねると正常時も末尾が変わる。連続実行の標準出力は変化時だけなので、保全する時点で単発の結果を取得する。

```sh
"$bin" verify-delivery "$cfg" "$anchor" "$guard_head"
"$bin" watch-status "$cfg" "$anchor"
```

前者は公開鍵だけで停止確認記録と指定末尾を照合し、直近の署名済み判定 `last_signed` と現在の再評価 `delivery` を返す。後者でDB、再検査履歴、受信原本を検証する。受け付けた時刻や番号をローカルで署名するため、クラウドの応答元は認証していない。

観測の予定自体を一度も記録しなかった場合は、欠けた件数を復元できない。停止警告が示すのは生存報告の期限超過。時計のずれ、長い処理やスリープでも起きる。保管先が読めない場合は検証エラーを返す。見守りも同時に停止した場合は稼働中の外部監視がなければその場で通知できない。全保管先の同時巻き戻しには独立保管した最新の末尾が必要。圧縮データを含む全履歴を読み取るため、保管期間に応じて処理量が増える。クラウド接続、外部通知、OSへの常駐登録、更新適用は行わない。

## 再検証

[再検査の試験環境](rescan.md#再検証)で両プロジェクトの署名済み成果物を用意する。

```sh
cargo test --release --offline --locked -p osv-concierge --test watch -- delivery:: --ignored --test-threads=1
```

[結合試験](../tests/watch/delivery.rs)では時刻を指定した期限境界、未確定の復旧、65件目の遅配、実時計での受信ロックと独立した停止検出を確認する。
