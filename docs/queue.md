# 観測の連番キューと複数プロジェクトの監視

保存済みECS応答を収集した順に再検査する。たとえば1番の旧版を観測後、次の確認までに2番で旧版継続、3番で更新完了、4番で旧版再登場があれば、3番で解消、4番で再発した履歴と通知を残す。Next.jsとRustを同じ一覧で扱える。クラウド取得、外部通知、更新の適用、OSへの登録は行わない。

以下は受信側のキューを使うschema 2の手順。後続の観測なしで末尾欠落を知りたい場合や、監視停止の検出と未受信分の自動再送を行う場合は、[収集側にも控えを持つschema 3](delivery.md)で開始する。

## 1プロジェクトの準備

[監視の初期設定](watch.md#初期設定)で署名済みの証拠とDBを用意する。各プロジェクトに専用のDB、履歴、独立保管先（ANCHOR）を割り当てる。設定例の `schema` を `2` にして `capture` を省く。残りのキーは同じ。新しいANCHORで一度だけ初期化する。

```sh
bin="$PWD/target/release/osv-concierge"
cfg=/config/web.json
anchor=/Volumes/Independent/web
"$bin" watch-init "$cfg" "$anchor" "$db_head" init
"$bin" watch-put "$cfg" "$anchor" 1 /input/web/0001.json
"$bin" watch-put "$cfg" "$anchor" 3 /input/web/0003.json
"$bin" watch-once "$cfg" "$anchor"
"$bin" watch-put "$cfg" "$anchor" 2 /input/web/0002.json
"$bin" watch-status "$cfg" "$anchor"
```

1番まで確定し2番を待つ。2番が届くと次の期限以降に2、3番を処理する。単独で続ける場合は `watch CONFIG ANCHOR` を使う。

従来のschema 1から移る場合は旧監視を止め、未確定の処理を完了して旧設定・ANCHORと最新ハッシュを保全する。同じ証拠・検査方針で新しい設定と新しいANCHORを用意し、上の `init` の位置に検証済みの履歴ハッシュを渡す。最後の観測より後を1番から投入する。移行後に旧監視を併用しない。キューの履歴には元のANCHORと受付記録が必要で、再初期化による再開は拒否する。

## 収集側の契約

- `watch-put CONFIG ANCHOR SEQUENCE CAPTURE [NOW]` は保存済みの1スナップショットを受け取る。連番は収集時にプロジェクトごとに1から割り当てる。上限は999999999999。時刻はUnix秒で連番順に厳密に増加させる。間を埋める秒数がない観測、将来の時刻、サービス不一致を拒否する。部分取得はそのまま残す。NOWは試験用。
- 成功時の `queued` は受付済み。同じ番号・同じバイト列なら `duplicate` で成功し、追加しない。同じ番号で改行だけが変わっても拒否する。応答不明やロック競合では原本を保持し、同じ番号・同じ内容で再試行する。受付順の `arrival` と `entry_sha256` を収集側でも保管できる。
- 観測の原本と署名は `ANCHOR/inbox/<12桁の受付順>/` に置く。到着順と処理順は独立している。元データにサービス名などが含まれるため、専用の非公開領域を使う。原本は自動削除しない。[世代ごとの圧縮](archive.md)は明示実行する。署名はローカル受付時の記録であり、ECSの応答元を認証するものではない。
- `queue.received` は受け付けた件数、`queue.through` は署名付き履歴に確定済みの最終連番、差が未処理の件数。`queue.missing` は判明した最初の欠番。`queue.tail` は受付順の最新ハッシュ。`watch-status` は現在読める受付記録を検証する。監視状態の `health` は前回確定時点の値。
- 欠番の先は保留して `queue_gap` を通知する。欠番がない場合でも1回につき最大64件、原本合計64 MiBまで。残れば `backlog` として次回へ送る。評価時刻と署名済みDBは同じ区間内で共通。観測時刻は各応答の値を維持する。古い観測や部分取得で解消を断定しない。DBが期限切れのときは進めず、[watch-update](watch.md#操作)で更新する。候補生成は区間末尾の状態を対象とする。
- 監視間隔内の各変化は `notification.json` の `events[].sequence` で識別できる。変化なしの観測も署名済み `report.json` の `checks[]` に残る。処理の確定と通知ファイルの公開を一緒に行う。[中断と復旧](watch.md#中断と復旧)に従って再開する。計算の再実行や標準出力の欠落はあり得る。

## 一括設定と実行

```json
{
  "schema": 1,
  "poll_seconds": 5,
  "timeout_seconds": 120,
  "projects": [
    {"id":"web","config":"/config/web.json","anchor":"/Volumes/Independent/web"},
    {"id":"api","config":"/config/api.json","anchor":"/Volumes/Independent/api"}
  ]
}
```

```sh
"$bin" fleet-status /config/fleet.json
"$bin" fleet-once /config/fleet.json
"$bin" fleet-watch /config/fleet.json
```

- 1〜16件。IDは英数字と `._-` の1〜64文字で一意にする。設定とANCHORは絶対パス。単体のschema 1と2を混在できる。共通設定の破損、ID欠落・重複、JSONキーの重複は一覧全体を拒否する。IDがある個別行のパス誤り、単体設定の欠落、署名不一致、ロック競合、タイムアウトは該当プロジェクトだけのエラー。書き込み先が重なる場合は競合するプロジェクトを止める。
- `fleet-status` は読取専用で秘密鍵やDockerは不要。`fleet-once MANIFEST [NOW]` は各プロジェクトを1回確認する。いずれも `projects.<id>.ok` と `result` または `error` を返し、失敗があれば終了2でも成功分が残る。終了0は操作成功。検出内容は `last_scan_status`、欠番や期限切れは `health` と `queue` を確認する。
- `fleet-watch MANIFEST [TICKS]` はフォアグラウンドで実行。指定回数は各プロジェクトごと。各回の終了から `poll_seconds`（1〜86400秒）待ち、プロジェクトの `interval` 到達時に処理する。各子プロセスの期限は `timeout_seconds`（1〜3600秒）。ある処理の完了を他の周期の開始条件にしない。初回、障害の変化、復旧、差分通知をプロジェクトID付きJSONで順次表示し、有限回実行の終了値は各プロジェクトの最終結果を集計する。一覧の変更は再起動で反映する。
- 期限超過時は該当プロセスグループを終了し、次回に再照合する。検査中に親だけが停止した場合は残った処理が終わるまでロック競合になり得る。共有するDockerデーモン、ストレージ、出力先、ホストの故障や資源枯渇は分離できない。設定ファイルと保管先は信頼できるローカルディスク上に置く。

## 限界と再確認

後続が届かない末尾の未送信は、連番だけから判別できない。収集側でも送信予定番号と原本を保持し、`through` と照合する。受付後、監視記録に末尾が固定される前に末尾だけを消された場合や、全保管先の同時巻き戻しにも独立した控えが必要。既に固定した受付の欠落・差し替えは自動的に飛ばさない。監視の `fleet-status` はキューと履歴を照合する。`verify-history` 単体ではキュー原本の検証は行わない。検証コストは過去の記録と原本サイズに応じて増える。

## 再検証

[再検査の試験環境](rescan.md#再検証)でNext.jsとRustの両方を用意する。

```sh
cargo test --release --locked --offline -p osv-concierge --test watch -- queued:: --ignored --test-threads=1
```

[結合試験](../tests/watch/queued.rs)で欠番・遅配、同じ番号の再送と競合、署名で固定した末尾の欠落、原本の変更、一方の障害と復旧、64件確定後の65件目、応答しないローカルソケット、保管先の重複を確認する。中断は一時領域の確定前後の状態を再構成する。電源断試験や本番クラウドでの確認は含まない。
