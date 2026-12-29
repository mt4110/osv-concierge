# 自分のプロジェクトで使う

このページは `check`、npm 差分、依存更新の手順です。秘密情報・コード・保存済みのイメージなどは [guard の操作ガイド](guard.md) を参照してください。

## OSV の初回設定

[インストール](../README.md#インストール)したら、ロックファイルのあるディレクトリで実行します。既知の勧告の検査には PATH 上の公式 OSV-Scanner v2 が必要です。Homebrew 版では依存として導入されます。依存の検査に Docker・Rust・Cargo は不要です。

| 状況 | コマンド | DB の扱い |
|---|---|---|
| 登録済みの DB で調べる | `osv-concierge` | 外部取得なし。`check .` と同じ。未登録の対象は未検査 |
| 公開 DB の取得を許可して準備と検査を行う | `osv-concierge setup` | 必要な種類だけ取得。自動管理の DB は配布元の更新から24時間以上経過していれば再取得 |
| 外部から取得せず初回検査を行う | [手元の ZIP を登録](#手元のファイルを使う場合)した後に `osv-concierge` | 手動登録。公開日時は不明 |
| 外部から取得せず登録済みか確認して検査する | `osv-concierge setup --offline` | 必要な DB が未登録なら終了2 |

**終了3は勧告やコミットの停止条件が見つかったという結果です。** 未検査の箇所も同時に残る場合があります。[結果の読み方](#結果の読み方)を確認してください。元のプロジェクトに修正は適用しません。

公開 DB の取得には curl 7.83 以降を使います。取得先は [npm](https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip) と [crates.io](https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip) の固定 URL です。配布元には接続元 IP と取得する DB の種類が伝わります。依存一覧、ソース、検査結果、利用統計は送信しません。

`setup --refresh` は鮮度にかかわらず対象の公式 DB を再取得します。手動登録した対象も公式版に切り替わります。

`setup [DIR] [--refresh | --offline] --json` は検査結果を標準出力に返します。準備自体が失敗すると標準エラーに理由を表示し、終了2になります。

### 手元のファイルを使う場合

```sh
osv-concierge setup --npm ./npm-all.zip --cargo ./crates-all.zip
osv-concierge
```

片方だけでも登録できます。この形式の `setup` は登録だけで終了するため、続けて検査します。ZIP はコピーしないので元の場所に残してください。手動登録した DB は公開日時が不明のため、勧告がなくても判定保留です。通常の `setup` は手動登録を維持します。

### 設定と復旧

設定は `$HOME/.config/osv-concierge/scan.json`（schema 4、`"scanner":"osv-scanner"`）に保存します。旧 schema 1〜3 の DB 登録は読み取り時に引き継ぎます。設定を保存する `setup` が成功した時だけ新形式に移ります。旧版の CLI に戻す場合は保存前の設定が必要です。`setup` の Docker 用オプションは廃止しました。

`setup` と `check` は DB の取り違えを防ぐため、npm の `GHSA-35jh-r3h4-6jhm`、Cargo の `RUSTSEC-2020-0071` をそれぞれ確認します。登録済み ZIP は SHA-256 も照合します。配布元の署名や収録範囲の網羅性までは検証しません。欠落や不一致があれば取得元を確認し、公式版は `setup --refresh`、手動版は上記の登録をやり直してください。

自動管理の ZIP は設定と同じディレクトリに置き、2つの保存先を交互に使います。新しい DB の検査に失敗した場合は前の設定が残ります。取得は固定の HTTPS URL だけを使い、リダイレクトや利用者の curl 設定・プロキシ環境変数を使いません。圧縮時の上限は1種類につき384 MiB です。

## 結果の読み方

`osv-concierge check [DIR] [--json]` は作業中の npm ロック（`package-lock.json` または `npm-shrinkwrap.json` v2/v3）と `Cargo.lock` v3/v4 を調べます。両方あれば両方を検査します。npm のロックが2種類ある場合は選択を保留します。Go・pnpm・Yarn・Bun は対象外です。対応ロックと同居する場合も `gaps` に入ります。npm workspace のリンク、別名、非公開取得元、Cargo の公開 crates.io 以外の取得元は今回の対応範囲外です。Cargo のローカルクレートは公開依存の件数や勧告から除きます。モノレポではロックごとにディレクトリを指定してください。

| 終了コード | 意味 |
|---|---|
| 0 | 検査した依存に勧告なし、Git の停止条件なし。Git の警告は残り得る |
| 2 | 入力や検査にエラーあり |
| 3 | 勧告またはコミットの停止条件あり |
| 4 | 未検査、DB の鮮度不足・不明、対象なしなどで保留 |

件数はパッケージ名・版・勧告 ID の組み合わせで、保守終了の通知も含みます。表示する経路は直接依存から辿る一例です。ロックの記載を検査するため、パッケージ本体の改ざんや実行時の影響までは判定しません。

JSON は schema 2 です。`decision` に加えて `locks[].osv.status`、`gaps`、`errors` を確認してください。照合済みの `locks[].osv` には `scanner`（`osv-scanner/<version>`）、DB の SHA-256、鮮度、全件の `findings` と経路 `origins` が入ります。

### ステージ済みの変更だけを調べる

Git ルートでの `check` はステージ済み npm 差分と関連設定も確認します。部分ステージでは OSV 検査対象の作業ファイルと異なる場合があります。`osv-concierge pre-commit` は DB 未登録でも取得元・integrity・インストールスクリプトの変更などを確認できます。`osv-concierge git-diff [DIR]` は差分を JSON で返します。[フックの登録と既存フックへの追加](../README.md#pre-commitで自動検査する)

## 既存の自動化向けに単独で検査する

`scan-lock next|rust LOCK DATABASE` は設定を使わず、手元のロックと ZIP を直接照合します。確認用勧告を含まない小さな DB も使えるため、収録範囲は自分で確認してください。

```sh
osv-concierge scan-lock next ./package-lock.json ./npm-all.zip > next-scan.json
osv-concierge scan-lock rust ./Cargo.lock ./crates-all.zip > rust-scan.json
```

終了0は検出なし、3は検出あり、2は不正な入力や対象の版・範囲を判定できない場合です。JSON は schema 2 で、`scanner`（`osv-scanner/<version>`）、`lock_sha256`、`database_sha256`、`packages`、`findings`、`osv` を返します。ランナーのイメージ ID や生出力のハッシュは含みません。`osv` は公開依存に絞って正規化した報告です。

## 勧告から更新を1件試す

`setup` で初回検査を済ませたら、`package.json` と `package-lock.json`、または `Cargo.toml` と `Cargo.lock` があるルートで実行します。

```sh
osv-concierge review
```

検出から推薦まで一度で進みます。プロジェクト内に候補のロックや `plan.json` を書き出す必要はありません。件数が多い依存から順に、手元にある互換版を小さい順に検討します。件数は深刻度を表しません。例えば Next.js 本体を優先する場合は `osv-concierge review --package next` を使います。

複数の対応ロック、非対応のロック、またはロックが欠けたマニフェストがあると、理由を表示して終了2になります。対象を絞る場合は `--kind next` で npm、`--kind rust` で Cargo のロックを選べます。選んだ種類にロックの競合や破損があれば終了2です。`npm-shrinkwrap.json` は検査できます。npm の更新候補の生成には `package-lock.json` が必要です。

| 結果 | 意味 |
|---|---|
| 採用を推薦・0 | 選んだ依存の勧告がすべて消え、新しい勧告がなく、両版の試験に成功。残る件数も確認する |
| 検出なし・0 | 登録済み DB で当該ロックに該当なし。候補生成と Docker 実行を省略 |
| 保留・4 | DB の鮮度不足、条件に合う候補なし、材料不足、試験失敗など。表示された理由を確認して再試行 |
| エラー・2 | DB 未登録、ハッシュ不一致、不正な入力、実行環境のエラーなど。結果を採用しない |

**初回の試験準備**　ローカル Docker を起動してください。使う環境が1つなら接続先も自動で選びます。必要なイメージがない場合は、その環境向けに表示される `docker ... pull` を、取得を許可した環境で一度実行します。既定は固定した Linux 版 Node 22 bookworm-slim と Rust 1.98 です。タグだけでは選びません。`review` はレジストリにアクセスしません。

- npm は `npm_config_cache`、`NPM_CONFIG_CACHE`、`~/.npm` の順にキャッシュの場所を決めます。`--npm-cache DIR` で変更できます。公開レジストリの版情報、候補版と基準版のアーカイブ、Linux 用の依存が必要です。`npm ci` に失敗した場合、手元で確認できた必須アーカイブの不足・破損を最大10件表示します。任意依存の SWC もビルドには必要な場合があります。
- Cargo は `$CARGO_HOME/registry`（既定 `~/.cargo/registry`）の crates.io sparse 索引とアーカイブを読みます。Linux 向けの依存も必要です。別の保存場所を使う場合は絶対パスを指定してください。
- キャッシュは信頼できる開発環境のものを使います。候補のメタデータと本体の整合性を検査しますが、ローカルの索引自体の発行元は認証しません。新たな版が手元にない場合は、通常の依存準備を行える環境でキャッシュを揃えてから再実行してください。

**検証する範囲**　最大8対象、1対象あたり最大3案、合計12案までを同一 DB で比較します。単一の依存を同じメジャーの安定版に更新でき、他の依存や関係が変わらない場合に絞ります。npm は一般的な `^`・`~`・`*` の範囲指定を扱い、固定版、複数解決、workspace、導入スクリプト追加などは避けます。Cargo は索引の依存宣言も比較し、新たな build script・手続き型マクロを避けます。最初に条件を満たす1件だけを試験します。試験失敗後に別の候補や軽い試験へ切り替えません。先に検討した依存を見送った場合は勧告数と理由を表示します。

基準版と候補を別々の作業領域に展開し、外部通信を切ってローカル TCP が使えることを確認します。ホストの依存ディレクトリはマウントしません。`.env` や `.npmrc`、鍵、シンボリックリンク等を含むソースは拒否するので、必要なら機密ファイルのない作業コピーを使います。プロジェクトのコードがコンテナ内で実行されるため、試験対象の内容は事前に確認してください。

- npm は `npm ci --offline --ignore-scripts` 後に対象の導入版を照合します。`test` → `verify` → `typecheck` → `build` のうち最初にある1本を実行します。`--test SCRIPT` で変更できます。型検査やビルドだけの場合、実行時の挙動は未確認です。
- Cargo は `cargo test --workspace --frozen --jobs 1 --no-fail-fast --all-targets` です。除外された試験は成功件数に含めません。

`osv-concierge review --json` の最終判断は最上位の `decision`（`recommend`・`hold`・`clear`）。`kind` と `lock_file` は検査範囲、`findings` はその範囲の基準版の全件です。`skipped` は候補を作れなかった理由、`attempts` は再検査した候補、`selected` は試験対象、`evaluation` は試験と比較の詳細です。テスト中にソースや DB の登録・鮮度が変われば推薦しません。推薦は表示のみで、実際に適用した版は改めて検査します。

## 手元にある更新候補を隔離テストする

`review-update` はホスト上の公式 OSV-Scanner で基準版と候補を同じ DB に照合します。Docker を使う試験では各版を別のコンテナで実行し、外部通信の遮断とローカル TCP の往復を確認します。依存キャッシュと信頼できる Linux テストイメージを事前に用意し、例のタグとソケットを手元の環境に合わせてください。

Docker での `review` と `review-update` は、空の作業ボリュームの権限設定だけをコンテナ内の UID 0 で行います。この段階ではプロジェクトを渡しません。依存の導入と試験は別のコンテナで UID・GID 10001 を使います。いずれも外部通信を遮断し、Linux capability をすべて外します。試験には Docker 側のディスクにも空きが必要です。

`--test-image` は `sha256:` から始まる完全なローカル ID です。稼働中の Docker が1つなら `--socket UNIX_SOCKET` を省略できます。停止中なら代わりに `--start desktop` または `--start colima:NAME` を使えます。旧式の位置引数 `IMAGE_ID [UNIX_SOCKET]` は `review-update` のみ互換です。`--test-image` 省略でホストの隔離テストを使えるのは旧 Rust 構文のみです。

ローカルの Unix ソケットだけを使います。複数の Docker がある場合は `--socket` で選んでください。`--start` は既存の環境を起動してそのまま残します。自動起動設定のある別のコンテナも動くことがあるので、テスト専用環境を推奨します。環境を用意できない場合はエラーで止まり、ホスト上での実行に自動切り替えしません。

`decision` は対象勧告が解消し、新規検出がなく、両版のテストに合格した候補があれば `recommend`（終了0）、なければ `hold`（終了4）です。`test_scope` と `validation.candidates[].blockers` で試験範囲と保留理由を確認できます。入力や照合のエラーは終了2です。

## Next.js/npmの依存更新をレビューする

`./next-review/` に基準版の `source/`、候補のロック `candidate.json`、`npm-osv.zip`、次の `plan.json` を置きます。同じ `package.json` で解決できる単一依存の更新が対象です。

```json
{"schema":1,"package":"baseline-browser-mapping","advisory":"GHSA-w5vr-8v7q-w6rv","candidates":["candidate.json"]}
```

```sh
socket=/var/run/docker.sock
node_image=$(docker --host "unix://$socket" image inspect --format '{{.Id}}' node:22)
osv-concierge review-update next ./next-review --test-image "$node_image" \
  --socket "$socket" --npm-cache "$HOME/.npm" --test verify > next-review.json
```

`--npm-cache DIR` は必須です。対象のアーカイブを使って `npm ci --offline --ignore-scripts` を行い、導入した対象の名前・版を照合して npm スクリプトを実行します。`--test` の既定は `test` です。`next build` を含む場合はコンテナの OS・CPU に合う SWC もキャッシュしてください。

## Cargoの依存更新をレビューする

`./rust-review/` に基準版の `source/`、候補のロック `candidate.lock`、`crates.io-osv.zip`、次の `plan.json` を置きます。単一の crate の版とチェックサムの更新が対象です。

```json
{"schema":1,"package":"serde_json","advisory":"RUSTSEC-2026-0650","candidates":["candidate.lock"]}
```

```sh
socket=/var/run/docker.sock
rust_image=$(docker --host "unix://$socket" image inspect --format '{{.Id}}' rust:1.98)
osv-concierge review-update rust ./rust-review --test-image "$rust_image" \
  --socket "$socket" > rust-review.json
```

Cargo のキャッシュからロックに必要な索引とチェックサム確認済みのアーカイブを転送し、`cargo test --workspace --frozen --jobs 1 --no-fail-fast --all-targets` を実行します。手動の `review-update` で特定の統合テストに絞る場合は `--test NAME` を指定します。

### 検査器とイメージの識別

`validation.tool_versions` はホスト上の公式 OSV-Scanner の版です。Docker でテストした場合の `test_environment.image` と `validation.image` はテスト用のイメージ ID です。テストイメージに OSV-Scanner を追加する必要はありません。基準版と候補を別々の作業用ボリュームに展開し、外部ネットワークなしで実行します。イメージの自動取得は行いません。

## 署名付きのビルド証拠が必要な場合

証拠発行は別の手順です。[build-remediation](remediation.md) または [build-release](release.md) の環境と入力を用意してください。各版の `scan-lock` の `lock_sha256` と検証した証拠のロックのハッシュを照合します。配備確認には公開鍵、発行時の `proof_sha256`、[対応する保存済み ECS 応答](ecs-replay.md#入力契約) が必要です。
