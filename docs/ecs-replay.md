# 保存したECS応答で配備を照合する

対象は1クラスタ・1サービス・1コンテナ・1勧告。ローカルのファイルまたは標準入力だけを読み、認証やAWS API呼び出しは行わない。以下のサンプルは合成データで、実配備の記録を含まない。

```sh
cargo run --locked -- replay examples/ecs/case.json --ecs examples/ecs/capture.json
```

| 観測秒 | 保存された証拠 | history の判定 |
|---|---|---|
| 100 | 旧版と修正版が各1台 | pending |
| 110 | 完全な2ページ、2台とも適格 | fixed |
| 115 | 2台とも適格だが、収集前後で配備世代が異なる | unknown |
| 120 | 次ページが未取得で、修正版1台だけ確認 | unknown |
| 130 | 次ページが未取得で、旧版1台を確認 | reopened |

最終結果は再発のため終了3。収集で見えた旧版の存在は記録し、原因がロールバックかどうかは判定しない。

実際にビルドした検証用イメージの記録がある場合は、同じ観測形式を [`trace-ecs`](build-proof.md) に渡せる。ビルド証拠から対象とマニフェストを取得し、手書きの `case.json` を介さずに照合する。

## 入力契約

- [CASE](../examples/ecs/case.json) は [schema 1](design.md#replay-の入力) の `observations` を空配列にしたもの。既存の履歴は混ぜない。`service` は **クラスタ名を含むサービスARN + # + コンテナ名** で固定する。例は `arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api`。基準版と候補のdigestには、対象コンテナと照合できるイメージマニフェストの値を使う。タグ、lockfile、マルチアーキテクチャのindexを自動変換しない。
- [CAPTURE](../examples/ecs/capture.json) は保存した応答を時系列に束ねる専用JSON。`schema` は1、`clusterArn`、`serviceName`、`containerName` で対象を明示する。アカウント、リージョン、クラスタ、サービス、コンテナの組み合わせをCASEと照合する。
- 両ファイルとも16 MiBまで。片方のみ `-` で標準入力を利用できる。重複JSONキーと独自形式の未知フィールドは拒否する。AWS応答本体の追加メタデータは無視する。入力不正、対象の取り違え、同じタスクの重複記録、同名コンテナの重複では終了2で標準出力を空にする。

`snapshots` の各要素には以下を格納する。サービスの取得前後でタスク一覧と詳細を挟む。空の履歴は `unknown` になる。

| 項目 | 意味 |
|---|---|
| `at` | 観測の基準秒。厳密に昇順で、CASEの `as_of` 以下 |
| `before`, `after` | 対象1サービスの [DescribeServices](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeServices.html) 応答。取得不能時はnull |
| `pages` | サービスを指定した [ListTasks](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ListTasks.html) のページ配列。各要素にリクエスト時の `requestToken`（先頭は明示的にnull）と生の応答 `response` を保存。未取得は空配列 |
| `details` | 一覧のタスクを取得した [DescribeTasks](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeTasks.html) の応答配列。バッチ分割可。未取得は空配列 |

応答はAPIのフィールド名を使う。自動ページ統合後のCLI出力ではページの連続性が分からない。Describe系には空のときも `failures: []` が必要。失敗情報が欠けた記録は保留する。原本の認証情報や環境変数を保存せず、必要な項目だけを残す。出力にはCASEのサービスARNとコンテナ名が含まれる。タスクARN、ページトークン、失敗詳細は出力しない。

## 完全性と再生の境界

`--ecs` のときだけ通常の再生結果に `ecs` 配列を追加する。各要素は観測秒 `at`、期待数 `expected`、一覧の固有数 `listed`、詳細の固有数 `described`、有効な稼働digestを確認した数 `observed`、不完全な理由 `issues` を持つ。期待数は収集前を優先し、欠けたら収集後、それも欠けたら0を表示する。

| 判断 | 不完全となる主な理由 |
|---|---|
| サービス | `service_incomplete` は前後の応答不足や個別失敗。`zero_desired` は期待数ゼロ。`unstable_service` はACTIVEのREPLICA、正の期待数と稼働数の一致、待機ゼロ、単一のPRIMARYで [rolloutState](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Deployment.html) がCOMPLETEDという条件などを満たさない場合 |
| 世代 | `generation_changed` は配備ID・タスク定義の変化。`capacity_changed` は期待数変化。`task_generation_mismatch` は各 [Task.startedBy](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Task.html) とタスク定義で開始時点の世代を確認できない場合 |
| 一覧 | `incomplete_pages` は次トークンの不一致、循環、未取得など。`duplicate_listing` は一覧内の重複。`task_set_mismatch` は一覧と詳細のARN集合の差。`task_failures` は詳細の失敗・情報不足。`count_mismatch` は期待数と一覧数または観測数の差 |
| 稼働 | `task_not_running`、`container_not_running`、`missing_container`、`missing_digest` は対象の稼働と [imageDigest](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Container.html) を確認できない場合。`task_draining` は希望状態がRUNNINGと確認できない場合。現にタスクと対象コンテナがRUNNINGなら旧版検出を残す |

不完全な観測からは `fixed` を作らない。未知のdigestは収集が完全でも未検証の個体として扱う。状態遷移と鮮度は[通常の再生規則](design.md#観測ごとの規則)をそのまま使う。終了は解消0、未反映・再発3、未知4。

この試作は長形式のタスクARNと、単一の安定した配備を確認できる入力に限定している。通常の `replay --ecs` では、別々のAPI応答が同時点を表す保証、取得時刻や応答の真正性、対象の検査証拠と実イメージの対応は入力側の責任。実収集や自動通知は含まない。
