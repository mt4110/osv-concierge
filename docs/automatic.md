# npm・Cargoの複数依存をまとめて更新する

推移依存の変更を伴う場合は[graphモード](graph.md)を使う。

ローカルOSVデータベースで基準版を検査し、検出した全パッケージの更新を同時に探索する。自動生成の指定は入力直下の `plan.json` に次の1行だけを書く。パッケージ名、勧告ID、修正バージョン、候補lockfileを指定する必要はない。

```json
{"schema":2,"mode":"auto"}
```

## まず試す

[準備と信頼境界](remediation.md#オフラインで試す)は手動候補と共通。DockerのローカルイメージとUnixソケットを事前に用意する。例のOSV情報は架空で、実在するcrateの脆弱性を示していない。

```sh
cargo build --release --locked --offline --bins --example simulate_ecs
bin="$PWD/target/release/osv-concierge"
demo=$(mktemp -d)
image="$CONCIERGE_TEST_IMAGE"
socket="$CONCIERGE_TEST_SOCKET"
input=tests/fixtures/automatic/cargo

"$bin" plan-remediation rust "$input" "$image" "$demo/rust-plans" "$socket"
"$bin" plan-remediation next tests/fixtures/automatic/npm "$image" "$demo/npm-plans" "$socket"
```

出力には `generation.json` と `auto-01.lock` や `auto-01.json` などが入る。`stage=scan_only` はOSV再検査まで。未署名で、アプリの動作は未確認。候補が出た場合は終了0、探索したが候補がなければ終了3。入力不足、対象なし、利用可能な更新版なし、スキャン不備はエラー終了2。出力には入力ツリー外の未作成パスが必要。

### 署名と配備照合

```sh
service='arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api'
"$bin" keygen "$demo/keys"
"$bin" build-remediation rust "$input" "$image" "$service" "$demo/proof" \
  "$demo/keys/signing.key" qa-cli "$socket" > "$demo/summary.json"

pin=$(jq -er .proof_sha256 "$demo/summary.json")
at=$(jq -er .built_at "$demo/summary.json")
"$bin" verify-remediation "$demo/proof" "$pin" "$demo/keys/verify.pub"
target/release/examples/simulate_ecs "$demo/summary.json" > "$demo/synthetic.json"
"$bin" trace-remediation "$demo/proof" "$pin" "$demo/keys/verify.pub" \
  "$demo/synthetic.json" "$((at+35))" 30
```

最後の模擬履歴は旧版再登場で終了3。実際には信頼する公開鍵と発行時のpinを証拠から独立して管理し、[保存済み応答](ecs-replay.md)を指定する。観測元や観測時刻は署名の対象外。ネットワークへの取得、入力への適用、配備操作は行わない。

`build-remediation` は元の入力を使って探索をやり直す。プレビュー後にキャッシュやDBが変わると結果が変わり得る。発行された `proof/candidate.lock` とプレビューを比較できる。実ビルド、完成コンテナの試験、再検査のどれかで失敗したら署名を発行しない。

## 入力の作り方

### Cargo

[検証用入力](../tests/fixtures/automatic/cargo)の形で `source/` にプロジェクトとCargo.lock、直下にplan.jsonと `crates.io-osv.zip` を置く。標準の `~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f` とローカルindexを使用する。検証例ではitoa 1.0.17・1.0.18・1.0.19、ryu 1.0.20・1.0.23を用意する。

隔離コピーで対象ごとに `cargo update --offline -p NAME@OLD --precise NEW` を実行する。全対象の版とchecksumのみ変更可能。単一バージョンのcrates.ioパッケージで、指定バイナリの所属パッケージのLinux通常依存ツリーにすべて存在することが必要。新しい推移依存の追加・削除、対象外の更新、複数バージョンへの分岐は除外する。

### npm / Next.js

[検証用入力](../tests/fixtures/automatic/npm)は候補生成用の小さな例。実ビルドには `source/` に[対応するNext.jsアプリ](release.md)と導入済みのnode_modulesを用意する。保存済みnpmレジストリ応答とtgzはプロジェクトの外に置く。

```text
DIR/
  plan.json
  npm-osv.zip
  source/
    package.json
    package-lock.json
    node_modules/
    ...
  npm/
    package-a/
      registry.json
      1.0.0.tgz
      1.0.1.tgz
    @scope/package-b/
      registry.json
      2.0.0.tgz
      2.0.2.tgz
```

`registry.json` は信頼する保存済みパッケージ情報。[例](../tests/fixtures/automatic/npm/npm/concierge-addon/registry.json)のようにnameとversionsを含める。候補ごとにname、version、dist.tarball、dist.integrityが必要。標準のnpm公開レジストリURLに限定し、tgzのSHA-512を独立したメタデータと照合する。基準版は元のlockfileと照合する。レジストリ情報とtgzの両方を置き換えられる環境では真正性を保証できない。

対象はトップレベルの通常依存で、それぞれの版が宣言範囲に収まり、子依存とインストールスクリプトを持たないことが条件。既存の単一依存モードと同じく、全対象のpackage.jsonと実ファイルがstandaloneに残ることを確認する。Next.js側の `serverExternalPackages` や `outputFileTracingIncludes` を確認する。ファイルの追跡に失敗した場合、バンドルに含まれると推定して合格にはしない。

```sh
"$bin" build-remediation next "$next_input" "$image" "$service" "$demo/next-proof" \
  "$demo/keys/signing.key" "$socket"
```

## 探索と判定

1. スキャンの完全性とlockfileの全パッケージを照合する。基準版で検出された全件を同時に対象とする。最大8パッケージ、64検出座標。部分的な解消では署名できない。
2. 安定版の上位バージョンを昇順に並べる。組み合わせの順位は最大更新幅、更新幅の合計、各候補の順位の合計、パッケージ名順の順位列の順。更新幅はpatch 0、minor 1、major 2。解決失敗時は1パッケージずつ次の版に進み、検出が残る場合は該当パッケージをまとめて進める。最大12試行の範囲で探索するため、全組み合わせでの最適性は保証しない。
3. OSV検出がゼロの上位3案までを再検査・隔離試験する。初めに合格した案と基準版を実ビルドし、起動試験と再スキャンを実施する。DBの範囲と鮮度、ビルダーとローカルキャッシュは利用者が管理する。
4. 証拠schema 4の `generation.findings`、`baseline`、`attempts` に全対象の検出、版、試行結果と残存勧告を記録する。出力の `recommended_versions` が推薦した全バージョン。`validation.package`、`advisory`、各 `version` は既存比較処理の代表座標なので、全件を扱う際はgenerationを使用する。
5. 署名確認後、両lockfileと検査結果、両OCIを再照合し、対象全件が同じイメージ対で推薦可能なことを再判定する。`deployment.advisories` の全勧告で `deployment.status` を共有する。片方しか更新されていない別ビルドは未知のdigestとなる。判定と終了コードは[既存の履歴仕様](remediation.md#判定)に従う。

## 再検証

`CONCIERGE_TEST_AUTO_NEXT` は検証用npm入力の2依存を実際に使用するNext.jsアプリを含むDIR。手元にない場合はテスト名に `automatic_cargo` または `automatic_npm` を指定できる。

```sh
cargo test --offline --locked --release -p osv-concierge --test remediation -- automatic_ --ignored --test-threads=1
```
