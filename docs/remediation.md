# OSV検出から生成物の配備判定まで

このページでは既存の候補を指定するplan schema 1と証拠schema 3を説明する。複数依存と候補生成は[自動モード](automatic.md)を参照。

手動候補の `build-remediation` は1件の勧告について、基準版での検出から候補選定、両版の実ビルド、完成品の試験、再検査、署名までを行う。後から `trace-remediation` に保存済みのECS観測を渡す。観測が追加されたときは履歴全体を再入力する。CLIは前回の状態を記憶しない。

## オフラインで試す

[検査用イメージ](update-validation.md#実環境テストを再実行する)と[生成物ビルド環境](release.md#準備)を事前に用意する。ローカルDockerのUnixソケットと固定済みイメージIDを使う。実行前に入力、ツールチェーン、Dockerデーモン、ビルダーとOSVデータの供給元を信頼できることを確認する。

付属例は実在のcrateに**架空の勧告**を割り当てた試験専用のDBを使う。実際のitoaの脆弱性を示すものではない。Cargoキャッシュにitoa 1.0.17と1.0.19、ホストと同じCPUのLinux muslターゲットとrust-lldが必要。PATHはrustupプロキシを介さず選んだツールチェーンを先頭にする。下の例では `CONCIERGE_TEST_IMAGE` と `CONCIERGE_TEST_SOCKET` を設定済みとする。

```sh
cargo build --offline --locked --release --bins --example simulate_ecs
bin="$PWD/target/release/osv-concierge"
demo=$(mktemp -d)
service='arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api'
"$bin" keygen "$demo/keys"
"$bin" build-remediation rust tests/fixtures/remediation "$CONCIERGE_TEST_IMAGE" \
  "$service" "$demo/proof" "$demo/keys/signing.key" qa-cli "$CONCIERGE_TEST_SOCKET" \
  > "$demo/summary.json"
pin=$(jq -er .proof_sha256 "$demo/summary.json")
at=$(jq -er .built_at "$demo/summary.json")
"$bin" verify-remediation "$demo/proof" "$pin" "$demo/keys/verify.pub"
target/release/examples/simulate_ecs "$demo/summary.json" > "$demo/synthetic.json"
"$bin" trace-remediation "$demo/proof" "$pin" "$demo/keys/verify.pub" \
  "$demo/synthetic.json" "$((at+35))" 30
```

最後は `deployment.status=reopened`、終了3が期待値。jqは例で値を取り出すためだけに使用する。運用時は公開鍵と発行時の `proof_sha256` を証拠とは独立した信頼できる場所に保管する。受け取った証拠一式に同梱された鍵や再計算したハッシュは信頼の起点にしない。

## 入力

```text
DIR/
  plan.json
  source/                    共通ソースと基準版lockfile
  candidate.lock             Rustの候補。Next.jsなら candidate.json
  crates.io-osv.zip          Rust用。Next.jsなら npm-osv.zip
  npm/1.0.0.tgz              Next.jsのみ。対象の基準版
  npm/1.0.2.tgz              Next.jsのみ。対象の候補版
```

- [plan.jsonの例](../tests/fixtures/remediation/plan.json)で対象package、勧告IDまたは別名、候補ファイル名を指定する。候補の作成・取得は事前に行う。入力は最大12件、同一内容を除き安定版の上位3件まで。patch、minor、majorの順で、同じ区分では小さい版を優先する。検査用DBはエコシステム別のオフライン用all.zip。検査対象は各lockfileのパッケージ集合で、OSやランタイム全体の検査は含まない。
- Rustは `source/Cargo.toml` と `source/Cargo.lock` v3またはv4。登録先はcrates.io、対象crateは単一バージョンで、候補はその版とchecksumだけの変更を許可する。ローカルのworkspaceメンバーは対象にできない。metadataで指定バイナリの所属を確認し、Linuxターゲットの通常依存ツリーに対象版が必要。テストはホストで実行し、Linux musl版をビルドする。コンテナで `--version` が標準出力を伴って成功するCLIが対象。
- Next.jsは `source/package.json`、`source/package-lock.json`、TypeScriptプロジェクトとローカルの `source/node_modules`。npmのトップレベルの通常依存で、対象は1か所、依存やインストールスクリプトを持たず、指定は安定版の完全な版番号、^、~。両版が宣言範囲に収まる必要がある。lockfileの対象の版・取得元・integrity以外の変更は許可しない。対象はSHA-512を検証した各版のtgzから隔離先だけに展開する。その他のモジュールは内容を固定し、導入済みパッケージの名前と版を照合する。未導入のoptional依存は許容する。対象外の全ファイルの取得元を独自に認証する機能はない。
- Next.jsは `serverExternalPackages` などで対象のpackage.jsonと実ファイルがstandaloneに残る構成を使用する。対象のファイル内容をtgzと比較する。バンドルに吸収され単体で確認できない場合は停止する。LinuxのNode実行環境は検査用イメージから取り出す。[ビルド条件と制限](release.md)も参照。

```sh
"$bin" build-remediation next "$input" "$CONCIERGE_TEST_IMAGE" "$service" \
  "$demo/next-proof" "$demo/keys/signing.key" "$CONCIERGE_TEST_SOCKET"
```

## 何を証拠として残すか

1. 固定したスキャナーとDBで基準版に対象勧告があること、lockfileとOSVの在庫が一致することを確認する。候補で対象勧告が残る、検出座標が増える、試験が失敗する場合は推薦しない。候補の評価は `validation.candidates`、評価前の除外理由は `validation.skipped` に残す。共通の `package_lock_sha256` はRustではCargo.lockを指す。
2. ソースを一度読み、lockfileだけを候補に置き換える。選定時の検証と同じソース・依存・ツールのハッシュを要求する。両版それぞれで隔離した新しい作業場所から再試験と実ビルドを行う。Next.jsは型検査とstandaloneビルド、Rustはworkspaceテストと凍結ビルドを使用する。
3. 生成物だけを収めたOCIをマニフェスト指定で実行する。Next.jsはGET /のHTTP 200とHTMLを確認する。両版のlockfileを同じDBで再検査し、各々の初回OSV標準出力とバイト単位で照合する。出力の並びが変わった場合も停止する。
4. `baseline` と `candidate` の各 `.lock`、`.osv.json`、`.tar` の6ファイルを再読込する。適格性とOCI再構成を確認してからschema 3の `proof.json` とEd25519の `proof.sig` を発行する。検査・試験・生成物・マニフェスト・配備対象を署名に含める。生成物が同一の場合、推薦版の実ビルドや起動に失敗した場合は発行せず停止する。別候補への自動切替は行わない。中間ファイルが残る場合は別の新しい出力先で再試行する。
5. 検証と配備照合はDockerとソースを必要としない。署名、pin、両版の証拠、OSV検出と推薦条件を再確認する。署名は信頼するビルダーの実行記録に対するもの。再現ビルドや供給元の真正性、実際の配備を単独で証明するものではない。OSVのDB鮮度や更新後の新規勧告は別途確認する。

## 判定

[保存済みECS応答](ecs-replay.md)の時刻は両版の完成後、AS_OF以下とする。時刻はUnix秒、MAX_AGEは秒。署名後の観測は署名対象外で、応答と時刻の出所は利用者が確認する。照合は対象サービスとコンテナ、およびマニフェストの完全一致による。既に稼働中の別ビルドは、同じ依存版でも未知として扱う。

| 終了 | 結果 | 条件 |
|---|---|---|
| 0 | fixed | 新鮮かつ完全な観測で、正の期待数の全台が推薦版 |
| 3 | pending / reopened | 基準版を確認。履歴中に一度でもfixedがあれば再発 |
| 4 | unknown | 期限切れ、または基準版を確認できず取得不足、世代交代、未知のイメージなどがある |
| 2 | エラー | 署名、証拠、対象、時刻などの不正。解消判定を出さない |

## 結合試験

`CONCIERGE_TEST_NEXT_REMEDIATION` に上記の信頼できるNext.js入力一式を指定する。Rustの例だけを試す場合はテスト名に `real_rust` を指定する。

```sh
cargo test --offline --locked --release -p osv-concierge --test remediation -- real_ --ignored --test-threads=1
```
