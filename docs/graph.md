# 推移依存を含む修正候補を比較する

たとえばアプリ → indexmap → hashbrown の経路で、子の修正版が親の許容範囲を外れる場合がある。graphモードは親の更新も試し、解決後の全パッケージと依存関係の差、OSVで増えた検出、導入時に実行されるコードの変化を調べる。変更量の少ない合格案を優先する。入力のソース、manifest、lockfileには書き戻さない。

入力DIRの `plan.json` に次の1行を指定する。入力schema 1は手動、schema 2は対象外の変更を許さない[自動モード](automatic.md)として維持する。

```json
{"schema":3,"mode":"graph"}
```

## 手元で試す

[ビルド環境と信頼境界](remediation.md#オフラインで試す)と[ローカルキャッシュ](automatic.md)を準備する。OSVの例は合成した勧告で、各パッケージの実際の脆弱性を表さない。npmの小型例は候補比較専用。Cargoの例は署名・配備再生まで動く。crates.ioのローカル索引と、少なくともindexmap 2.12.1、2.14.0、2.14.2、hashbrown 0.16.1、0.17.2、equivalent 1.0.3のキャッシュを使う。キャッシュの版によって探索結果は変わる。

```sh
cargo build --offline --locked --release --bins --example simulate_ecs
bin="$PWD/target/release/osv-concierge"
out=$(mktemp -d)
image="$CONCIERGE_TEST_IMAGE"
socket="$CONCIERGE_TEST_SOCKET"
cargo_input=tests/fixtures/graph/cargo
"$bin" plan-remediation next tests/fixtures/graph/npm "$image" "$out/npm" "$socket"
"$bin" plan-remediation rust "$cargo_input" "$image" "$out/rust" "$socket"
jq '.generation.graph.trials[] | {requested, candidate, rejection, remaining, introduced, code_blockers, assessment}' "$out/rust/generation.json"
```

プレビューは未署名。候補ありで終了0、試行して候補なしで3、入力不足・検査不完全などのエラーで2。候補ファイルと記録は入力外の新規ディレクトリに出力する。署名時は入力から再生成するので、プレビュー後にキャッシュが変われば推薦も変わり得る。

```sh
service='arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api'
"$bin" keygen "$out/keys"
"$bin" build-remediation rust "$cargo_input" "$image" "$service" "$out/proof" \
  "$out/keys/signing.key" qa-cli "$socket" > "$out/summary.json"
pin=$(jq -er .proof_sha256 "$out/summary.json")
at=$(jq -er .built_at "$out/summary.json")
"$bin" verify-remediation "$out/proof" "$pin" "$out/keys/verify.pub"
target/release/examples/simulate_ecs "$out/summary.json" > "$out/synthetic.json"
"$bin" trace-remediation "$out/proof" "$pin" "$out/keys/verify.pub" \
  "$out/synthetic.json" "$((at+35))" 30
```

最後は旧版再登場で終了3。実運用では公開鍵と証拠ハッシュを別経路で管理する。観測の出所は署名対象外。新規配備やクラウドへの問い合わせは行わない。

## 推薦の読み方

- `generation.findings` は基準版で対処すべき全件。OSVのインベントリを毎回lockfile全体と照合する。最大8パッケージ・64検出、グラフは最大10,000ノード。対象の削除、到達不能、据え置き、検出の一部残存では合格しない。
- `generation.graph.trials` は検出パッケージ自身と上流の最大16箇所から選んだ更新要求とその結果。近い親と近い安定版を優先し、余裕があれば親子の同時指定も試す。最大12試行。同一lockfileは重複検査しない。全解の探索は保証しない。
- `assessment` は変更パッケージ、版、追加・削除された依存関係、警告と停止理由、対象ごとの更新前後の最短経路を記録する。変更可能な範囲は、実際に版を上げた対象・祖先とその新旧の子孫。無関係な変更、ルートの変化、配置移動、同一版の改変、降格、32件超の変更を拒否する。
- Git検査と同じ規則で取得元、integrity、インストールスクリプトの差を分類する。Cargoはsourceとchecksumを同じ分類に渡す。通常の昇版に伴うハッシュ変更は警告。同一版の差し替えは停止する。Gitフックの対象・既定動作は変更しない。
- `remaining` は元のパッケージ名と勧告IDが残ったもの、`introduced` は新たな組で、いずれも候補から除外する。先に解決や方針で拒否した案はOSV未検査の場合がある。空配列だけで合格と判断せず `rejection` と `candidate` を確認する。
- `code_blockers` はアーカイブや実行コードの事前検査の停止理由。検証を通過した案の `rank` は順にmajor更新数、追加数、変更総数、minor更新数、警告数。左から少ない案を優先し、同点は試行順。リスクの発生確率や互換性の保証を表す数値ではない。
- 最大3案を再検査・隔離試験し、最初の合格案を実ビルドする。`validation.recommended` がその候補名、`recommended_versions` が親や追加依存も含む採用版一覧。削除は `changes[].after` がnullの項目で確認する。完成品の試験・再検査が失敗した場合は署名しない。

## 対応範囲と確認できること

**npm** はlockfile v3。実行時の通常依存の正確な安定版、`^`、`~`、`*` に対応。保存した `npm/<name>/registry.json` の各版にdependenciesとdistを含め、変更対象の新旧tgzも用意する。既存の子が範囲外なら対応するキャッシュの最小版から選び、不要になった子を除く。npm公開URL、SHA-512、tgz内の名前・版・依存を照合する。変更対象のinstall系スクリプト、bin、binding.gyp、peer・optional依存などは許可しない。同名の複数配置は変更対象から除く。workspaceや複雑なoverridesは対象外。独立した固定版overrideは保持する。

Next.js実ビルドには[自動モード](automatic.md)と同じく実アプリと既存のnode_modulesが必要。比較対象の変更箇所は毎回tgzから作り直し、他のファイルのダイジェストが一定であることを確認する。変更パッケージのmanifestと実体をstandalone出力にも要求する。バンドルに吸収されたものは扱えない。

**Cargo** はlockfile v3/v4のcrates.io依存。隔離コピーで `cargo update --offline -p name@old --precise new` を使う。候補側の変更crateのアーカイブとchecksumを照合し、暗黙のbuild.rs、明示的なbuild、proc-macroの新規有効化を拒否する。既存フックの実装内容の安全性までは判定しない。対象バイナリのLinux向け通常依存ツリーに各変更crateが存在することを要求する。コンパイル後の個々の関数の残存までは証明しない。

**証拠schema 5** は比較記録、基準版と採用版のlockfile・OSV検査結果・生成物・OCIの対応を署名する。再読込時に両版のバイト列からグラフ差と採用順位の整合を再確認する。不採用案やアーカイブ検査は署名者の実行記録に依存する。供給元、ローカルキャッシュ、ビルダー、OSVデータの鮮度は別途管理する。[保存済みECSの判定](remediation.md#判定)では同一のイメージ対について対象全件を追跡する。

## 再検証

`CONCIERGE_TEST_GRAPH_NEXT` に試験用Next.js入力DIRを指定する。付属npm例と同じ親子関係を維持し、`concierge-fixture`、`concierge-addon`、追加案の `concierge-extra` をstandaloneのファイル追跡に含める。Next.js入力が無い場合は `graph_cargo_pair`、`graph_npm_preview`、`graph_substitution` を個別実行できる。

```sh
cargo test --locked --offline -p concierge-core update::graph
cargo test --release --locked --offline -p osv-concierge --test remediation -- graph_ --ignored --test-threads=1
```
