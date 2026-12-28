# 高度な検証と運用

[日常の検査に戻る](../README.md) · [検査環境・更新候補の試験](daily-use.md) · [設計](design.md)

**必要なところだけ使います。** 配備先の情報、鍵、履歴ストアは、通常の `check` には不要です。`osv-concierge help all` で目的別の構文、`osv-concierge help コマンド名` で個別の構文を確認できます。例の相対パスはリポジトリのルート基準です。

## 更新を試す・証拠を残す

日常の更新1件を判断するには、先に [`osv-concierge review`](daily-use.md#勧告から更新を1件試す) を試します。候補ファイルや署名鍵は不要です。複数の更新を組み合わせたり証拠を保存したりするときに以下の手順を使います。

[実行時の依存検査](runtime.md)を `plan.json` の `{"schema":4,"mode":"runtime"}` で選べます。Next.jsとRustの完成イメージで、OSV対象の収録状況とローカル試験中の実行を別々に記録します。未観測の依存も修正対象に残します。

[推移依存を含むグラフ比較](graph.md)では、子の修正に必要な親の更新も探索します。新たなOSV検出やインストールスクリプトの追加などを除外し、変更の小さい合格案から署名付きビルドと保存済みECSの照合まで進められます。`plan.json` に `{"schema":3,"mode":"graph"}` を指定します。

[npm・Cargoの修正候補を自動生成](automatic.md)できます。`plan-remediation` はOSVの検出結果とローカルキャッシュから複数依存をまとめて更新する案を作り、未署名のlockfileを別のディレクトリに書き出します。自動モードの `build-remediation` は候補生成から試験・実ビルド・署名までを実行します。

[OSV検出から署名付き修正と配備判定まで](remediation.md)を試せます。`build-remediation` が基準版と修正候補を検査・実ビルドし、完成イメージを試験します。`verify-remediation` は署名と両版の証拠を照合し、`trace-remediation` は保存済みECS応答から解消や再発を判定します。入力変更、クラウド接続、配備操作は行いません。

[Next.jsとRustの生成物だけを配備する手順](release.md)を追加しました。`build-release` で実ビルドと起動試験を行い、`verify-release` で署名・生成物・指定したソースを照合します。`trace-release` は保存したECS観測から同じ成果物の配備を確認します。

### OSVが検出した依存の更新候補を比較する

`validate-update DIR IMAGE_ID [UNIX_SOCKET]` は、同じnpmプロジェクトの候補lockfileを最大3件に絞り、基準版と同じOSVデータで再検査します。対象の勧告を解消した候補を隔離コンテナで試験し、基準版と候補の試験が通った場合に推薦します。入力のプロジェクトファイルは読み取り専用です。[準備、実行例、判定条件](update-validation.md)

### 推薦した更新をビルドし、配備イメージまで追跡する

`build-proof` は更新検証をやり直し、基準版と推薦版のOCIイメージをローカルで作成します。両方をマニフェストdigestで起動して再試験し、証拠のSHA-256を出力します。`trace-ecs` は別に保管したSHA-256とイメージの中身を照合し、保存したECS応答を再生します。再生時にDockerやAWS接続は不要です。

[署名とプロジェクトのDockerfile](signed-build.md)に対応しました。`keygen` で作った鍵を `build-proof --sign-key` に渡し、`verify-proof` または `trace-ecs --verify-key` で署名・期待ハッシュ・イメージの実体を照合します。対応するnpmアプリでは `--dockerfile FILE --base IMAGE_ID` でビルド手順を指定できます。

[実行例、証拠の保管方法と保証範囲](build-proof.md)を参照してください。検証用イメージにはアプリのソース、試験コード、開発依存、ランナーが含まれます。自動配備や公開は行いません。

## 保存済みの観測を再生する

Rust 2024対応のCargoが必要です。初回のビルドは依存取得を伴う場合があります。Git差分の取得にはローカルのGitを使います。

```sh
cargo build --locked
cargo run --locked -- diff examples/1.0.0.json examples/1.0.1.json
cargo run --locked -- replay examples/rollback.json
```

一つ目は更新で消えた勧告を表示し、終了コードは0です。二つ目は架空の本番環境を再生します。**最後は旧版が1台に戻るので、終了コード3が正しい結果です。**

| 観測秒 | 2台の状況 | 判定 |
|---|---|---|
| 100 | 旧版と修正版が1台ずつ | pending |
| 110 | 両方が試験済みの修正版 | fixed |
| 120 | 1台しか観測できない | unknown |
| 130 | 旧版が1台再登場 | reopened |

[実例のJSON](../examples/rollback.json)から、推奨候補と除外理由、各時点の台数、最後の判定を出力します。入力ファイルの代わりに `-` で標準入力も使えます。

### 保存したファイルから再生する

検査、試験、稼働観測を別々に保存している場合は、[サンプルのmanifest](../examples/rollback-evidence/manifest.json)のように参照をまとめます。macOSやLinuxなどUnix系で `assemble` が使えます。

```sh
cargo run --locked -- assemble examples/rollback-evidence > case.json
cargo run --locked -- replay case.json
```

`assemble` はファイルのSHA-256、対象のdigest、検査範囲と時刻を確認してから再生用JSONを出力します。入力に不整合があれば標準出力を空にして終了2を返します。この例の `replay` は上と同じ履歴を再現し、終了3を返します。判定には、信頼する発行元から受け取ったmanifestとファイルを使ってください。

### 保存したECS応答から配備を確認する

```sh
cargo run --locked -- replay examples/ecs/case.json --ecs examples/ecs/capture.json
```

AWSへの接続や認証情報は不要です。合成例では全台反映後に配備世代が変わり、次の観測でページが欠けます。最後に旧版を1台確認し、`reopened` で終了3になります。`ecs[].issues` で取得が不完全な理由を確認できます。[入力の作り方と判定条件](ecs-replay.md)

- `diff` はOSV-Scanner v2の `--all-packages --format json` 出力2件を比較します。終了0は新しく現れた検出座標がゼロの意味です。既存の脆弱性は残り得ます。
- `replay` は1サービス・1勧告に対する更新候補と観測履歴を照合します。試験結果や収集の完全性は入力者の申告です。出力は仮定に基づく再生結果で、本番の証明には使えません。
- `diff` と `replay` の入力は1ファイル16 MiBまで。エラーは2、検出増加・未反映・再発は3、観測不足などは4です。詳細は[設計書](design.md)にあります。

## 監視を継続する・障害から復旧する

[署名済み成果物の継続再検査](rescan.md)には `rescan-remediation` を使います。新しいローカルOSV DBで両版のlockfileを再検査し、署名済みの実行記録と保存したECS応答から新規検出・継続・解消・再発を追えます。アプリの再ビルドは不要です。`--plan` を付けると、配備中の版から次の修正候補を別ディレクトリに生成します。

[DB更新と再検査履歴の署名](signed-history.md)では、信頼する配布鍵で署名したOSV ZIPを取り込みます。`rescan-signed` で64観測ずつ履歴をつなぎ、`verify-history` で途中の欠落、末尾の巻き戻し、検査結果や修正候補の差し替えを確認できます。末尾の照合には別保管した最新ハッシュを使います。

[ローカル定期実行と差分通知](watch.md)も利用できます。保存したECS応答を `watch` で定期的に確認し、新しい観測を署名付きで再検査します。変化した内容だけをローカルに通知し、DBと再検査履歴の最新ハッシュを別のディレクトリに保管します。中断後は同じ設定で再起動できます。

[観測キューと一括監視](queue.md)では、Next.jsとRustの観測を `watch-put` で連番付きで受け付け、`fleet-watch` で並行して処理します。欠番は後続を保留し、同じ観測の再送を吸収します。あるプロジェクトの検査が失敗しても他は進みます。

[末尾欠落の検知・再送とハートビート](delivery.md)では、収集側の予定番号と再検査の確定番号を照合します。最後の観測が欠けたときも、収集・転送・監視のどこで止まったかを確認できます。`fleet-forward` が保存済みの未受信分を再送し、独立した `fleet-guard` が停止と復旧を記録します。

[署名付きチェックポイントと履歴の復元](archive.md)で、前回から増えた記録を世代ごとに圧縮できます。監視は検証済みの署名を再利用し、保存データの内容は再照合します。監視を続けながら照合済みの古い観測・DB・再検査履歴を退避し、新しい場所で世代を検証・復元できます。

[容量に応じた世代作成と別媒体の運用](archive-policy.md)では、空き容量・記録数・経過時間で世代を作成し、登録した媒体への複製を再開できます。

[収集原本の退避と空き容量の監視](collector-storage.md)では、収集側だけで署名付き世代を作れます。大量観測にはグループ単位で同期し、中断後に再開できる `collector-ingest` が使えます。別の保管先に検証済みのコピーを作り、明示操作で重複する原本を整理できます。退避済みの観測も圧縮データから再送できます。

[実時計での障害試験と再現手順](archive-soak.md)

## 開発と回帰検証

`cargo test --locked --offline --test review` は専用 HOME と空の PATH で、DB 未登録、期限切れ、候補なし、混合プロジェクト、ソース保護、引数エラーを確認します。生成した版の再検査と選択は `cargo test --locked --offline -p concierge-local --lib update::build::release::review` で確認します。

実データで候補だけを比較する明示試験では、`CONCIERGE_TEST_NEXT_PROJECT`（baseline-browser-mapping のあるプロジェクト）、`CONCIERGE_TEST_NPM_CACHE`、`CONCIERGE_TEST_CARGO_LOCK`、`CONCIERGE_TEST_CANDIDATE`（独立に作成した比較用 Cargo.lock）、`CONCIERGE_TEST_CRATE`（対象名）を指定し、上記の local 試験に `-- --include-ignored` を追加します。Docker を使った全体試験では同じプロジェクトで `osv-concierge review --json` を実行し、`check --json` と全検出・ロック・DB ハッシュが一致すること、両試験の入力と選んだ版が一致することを確認します。試験結果の保存先は対象プロジェクトの外にします。

日常の検査は `cargo test --locked --test daily --test git_diff` で確認します。Docker なしで初回登録・DB の取り違え・複数ロック検査を確認するには、`CONCIERGE_TEST_NPM_DB` と `CONCIERGE_TEST_CARGO_DB` に対応する保存済み ZIP の絶対パスを設定し、`cargo test --locked --offline --test daily -- --ignored` を実行します。公開 DB の取得・期限超過・復旧を試す場合は `CONCIERGE_TEST_FETCH=1 cargo test --locked --offline --test setup -- --ignored` を実行します。ここでの `--offline` は Cargo の設定です。試験自体は curl で公式 DB を取得し、設定は一時ホームにだけ保存します。

[アーキテクチャと変更の置き場所](architecture.md)から各コマンドの実装とテストを辿れます。判定を担う `concierge-core`、GitやDockerを扱う `concierge-local`、ルートのCLIで1つのCargo workspaceを構成します。

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --locked -p concierge-core
cargo test --workspace --locked
cargo test --workspace --locked --release
cargo build --locked --release -p osv-concierge
```

依存を取得済みならビルド、Clippy、テストに `--offline` を追加できます。core単独の試験にはGitやDockerの起動が不要です。全メンバーの試験には `--workspace` を指定します。[収集・退避・容量予測5件](collector-storage.md#再検証)、[世代・大規模観測・容量不足4件](archive.md#再検証)、[末尾欠落・停止・再送4件](delivery.md#再検証)、[キューと障害分離3件](queue.md#再検証)、[定期実行と復旧3件](watch.md#再検証)、[署名付き再検査2件](signed-history.md#再検証)、[保存済み証拠の再検査3件](rescan.md#再検証)、[実行時検査の実Docker試験3件](runtime.md#再検証)、[グラフ比較の実Docker試験4件](graph.md#再検証)、[自動生成の実Docker試験3件](automatic.md#再検証)、[手動候補の実Docker試験2件](remediation.md#結合試験)、生成物の[実Docker試験3件](release.md#結合試験)と、更新案の実Docker試験7件は[隔離試験の手順](update-validation.md#実環境テストを再実行する)で明示的に実行してください。

- [競合調査と独自性の仮説](competition.md)
- [設計と入出力の契約](design.md)
- [コントリビュート](../CONTRIBUTING.md)
