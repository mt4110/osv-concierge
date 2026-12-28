# 完成イメージで依存の収録と実行を調べる

OSVが検出した依存について、基準版と修正版で次の二つを分けて確認する。

- `inclusion` は、配備用の生成物に対象のファイルや実行コードが含まれると確認できたかを示す。
- `execution` は、そのイメージをローカルで起動した試験中に、対象に対応する実行記録が得られたかを示す。

対象は基準版で検出した全パッケージ。修正版も同じ名前を追跡する。パッケージ内の特定の脆弱な関数が呼ばれたか、実際の配備先で呼ばれたか、攻撃が成立するかは判定しない。未観測でも勧告を抑制せず、[グラフ比較](graph.md)の推薦条件と[配備判定](remediation.md#判定)を維持する。

## 結果の読み方

| 収録 | 実行 | 意味 |
|---|---|---|
| `present` | `observed` | Next.jsの実ファイルに対応するV8の関数記録、またはRustの対象crateの実行領域に正のカウンタがある |
| `present` | `not_observed` | JavaScriptを最終イメージに確認したが試験では実行を観測できなかった |
| `present` | `unknown` | JSONのみなど、ファイルは確認できてもV8のJavaScript計測では利用の有無を判定できない |
| `coverage_map_only` | `not_observed` | ELFに対応するLLVMのソース領域があり、実行を観測できなかった。最適化後に各関数の機械語が残ったかまでは断定しない |
| `unknown` | `unknown` | LLVM計測自体は成功したが、対象の名前と版に帰属できる領域がない |

`hit` は正のカウンタがある関数記録数または領域数、`measured` は対応する集計対象数。呼び出し回数や危険度を表す数値ではない。リビジョンや最適化で分母も変わる。例のNext.jsで `hit=1` なら、モジュール初期化だけの可能性もある。

## 試す

[前提とキャッシュ](graph.md#手元で試す)を用意し、入力DIRの `plan.json` で明示的に選択する。

```json
{"schema":4,"mode":"runtime"}
```

RustではLinux muslターゲットのprofilerランタイム、rustcと互換性のある `llvm-profdata` と `llvm-cov` がPATH上に必要。検証環境はmacOS arm64、Rust 1.100.0、LLVM 23.1.6。通常のgraphモードでは追加のLLVMツールを使わない。ランナーには既存のNode、bash、catに加えて `/bin/sleep` と匿名tmpfsボリュームを扱えるローカルDockerが必要。

付属のCargo例には架空のOSV勧告を使う。実在のパッケージに関する脆弱性情報として使わないこと。

```sh
cargo build --offline --locked --release --bins --example simulate_ecs
bin="$PWD/target/release/osv-concierge"
input=tests/fixtures/runtime/cargo
out=$(mktemp -d)
image="$CONCIERGE_TEST_IMAGE"
socket="$CONCIERGE_TEST_SOCKET"
service='arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api'

"$bin" plan-remediation rust "$input" "$image" "$out/plans" "$socket"
"$bin" keygen "$out/keys"
"$bin" build-remediation rust "$input" "$image" "$service" "$out/proof" \
  "$out/keys/signing.key" qa-cli "$socket" > "$out/summary.json"
jq '.generation.findings, .runtime' "$out/summary.json"
```

Next.jsは[実アプリと保存済みnpmアーカイブ](graph.md#対応範囲と確認できること)を用意する。次の例では `next_input` を実アプリを含む入力DIRとする。

```sh
"$bin" build-remediation next "$next_input" "$image" "$service" "$out/next-proof" \
  "$out/keys/signing.key" "$socket" > "$out/next-summary.json"
```

`plan-remediation` は候補の再検査まで。計測は `build-remediation` で行う。出力には新しいディレクトリを使う。入力への更新適用や配備は行わない。

### 検証と配備再生

```sh
pin=$(jq -er .proof_sha256 "$out/summary.json")
at=$(jq -er .built_at "$out/summary.json")
"$bin" verify-remediation "$out/proof" "$pin" "$out/keys/verify.pub"
target/release/examples/simulate_ecs "$out/summary.json" > "$out/synthetic.json"
"$bin" trace-remediation "$out/proof" "$pin" "$out/keys/verify.pub" \
  "$out/synthetic.json" "$((at+35))" 30 > "$out/trace.json"
```

例の最後は旧版再登場で終了3。実利用では公開鍵と証拠のハッシュを独立に保管する。検証と再生はDocker、Node、LLVM、ネットワークを使わない。

- `runtime.baseline` と `runtime.candidate` はそれぞれ固有のmanifestと計測結果を示す。
- `deployment.runtime_matches` は観測時刻ごとに、両manifestのタスク数、どちらとも一致しないタスク数 `unknown` と取得の完全性 `complete` を示す。取得できなかったタスクは数に含めない。観測の鮮度と最終判定には `deployment.observation_fresh` と `deployment.status` を使う。
- ECS応答は後から渡す。イメージ一致で確認できるのは、そのタスクがローカル試験と同じmanifestを報告したことまで。観測の出所と本番の実行履歴は別途確認が必要。

## 計測と信頼境界

**Next.js** は最終OCIの読み取り専用ファイルシステムでNodeを起動し、隔離ネットワークで `GET /` の200とHTMLを確認して終了する。起動・リクエスト・終了を含むメインプロセスのV8計測が対象。実ファイルと一致する `file:///app/` 以下だけを集計し、別の配置や入れ子の子を親に帰属させない。モジュールの結合、ソースマップ、ワーカー、別ルート、クライアントのブラウザ実行は追跡しない。変更依存の実体がstandaloneに残らない場合は既存の検証条件で停止する。

**Rust** は `-C instrument-coverage` を使った実バイナリを最終OCIに収め、同じmanifestで `--version` を試す。ローカルのツールでプロファイルと当該ELFを対応付け、正規化したcrates.ioのパス、名前、版でソース領域を集計する。Linux向け通常依存ツリーの確認も維持する。計測によりバイナリのサイズ・動作負荷やプロファイル出力が変わり得る。通常ビルドの別digestに結果を転用できない。

**署名** は証拠schema 6。生の計測結果は一時領域で処理し、そのハッシュと対象に絞ったファイル別の集計を `baseline.runtime.json` と `candidate.runtime.json` に保存する。両ファイルのハッシュ、判定、manifestを証拠に含める。読み直し時には署名、両OCI、OSV結果、lockfile、パッケージ集合と版、試験結果、計測ファイルを照合し、集計から判定を再計算する。Next.jsでは対象ファイルの内容、RustではELFの計測セクションも確認する。

計測データが欠けた場合や、プロファイルを解析できない場合は署名しない。生データからの再集計には再実行が必要。計測対象のプロセスが計測領域に書き込めるため、悪意のあるアプリから独立した実行証明にはならない。信頼できるビルダー・入力・ランナーで使う。

## 再検証

`CONCIERGE_TEST_RUNTIME_NEXT` は[graphのNext.js試験用入力](graph.md#再検証)のコピーにruntime指定を適用し、DBに `tests/fixtures/automatic/npm/npm-osv.zip` を使う。試験用アプリは `GET /` で `concierge-fixture` のJavaScriptを呼び、JSONのみの `concierge-addon` も収録する。Rustだけなら末尾に `--skip runtime_next_pair` を付ける。

```sh
cargo test --workspace --locked --offline
cargo test --release --locked --offline -p osv-concierge --test remediation -- runtime_ --ignored --test-threads=1
```
