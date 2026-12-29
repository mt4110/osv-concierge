# 作業ファイル・コミット予定分・保存した対象の検査（試験版）

`guard` の各モードは独立した判定です。単独の結果から配布全体の可否は判断できません。`setup --guard` は検査器の準備状況を確認します。OSV DB、Trivy DB、ClamAV の定義は別途用意してください。

## 今のフォルダをまとめて見る

準備が済んだらプロジェクトで `osv-concierge guard` を実行します。Git の外でも動き、未追跡・未ステージのファイルも確認します。詳細は `guard --explain`、自動処理には `guard --json` を使います。

| 対象 | 調べること |
|---|---|
| 直下の npm・Cargo ロック | 公式 OSV-Scanner v2 と登録済みのオフライン DB で公開依存の勧告を照合 |
| 通常のテキスト | Gitleaks で秘密情報の候補を検出。秘密鍵形式は停止 |
| Dockerfile | Trivy の内蔵規則で実行ユーザーなどの設定を確認 |
| Rust・JS/TS | [Opengrep 2.2.0](https://github.com/opengrep/opengrep/releases/tag/v2.2.0) の単体版とローカル規則で、Rust の明示的なシェル起動・TLS 証明書検証無効化と JS/TS の `eval` を要確認と表示 |
| GitHub Actions | [zizmor 1.33.1](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1) で権限などをオフライン監査。中以上の重大度が対象。ワークフローは実行しない |

依存検査には公式 OSV-Scanner v2（Apple Silicon Mac は Homebrew の `/opt/homebrew/bin/osv-scanner`、GNU/Linux x86_64 は root 所有・他者書き込み不可の通常ファイル `/usr/local/bin/osv-scanner`）と [DB の準備](../README.md#初回のdb準備) が必要です。`guard` はダウンロードしません。未登録・期限切れ・鮮度不明や未対応のロックは未確認です。古い DB でも照合できた勧告は表示します。直下の `package.json` に `package-lock.json` と `npm-shrinkwrap.json` のどちらもない場合、または `Cargo.toml` に `Cargo.lock` がない場合は、該当する依存を未確認にします。ネストしたロックは直下の代わりになりません。

手元のキャッシュから依存1件の候補を作り、同じ DB で再検査できたときだけ、次に試す `review` を案内します。表示された種類とパッケージ名を確認して別途実行してください。たとえば Cargo の場合は次の形です。

```sh
osv-concierge review --kind rust --package serde_json
```

隔離試験に使える Docker がなければ採用は保留です。依存の更新でコードや CI の指摘は消えません。変更を自分で反映した後にもう一度 `guard` を実行してください。非公開資料を含むツリーでは更新試験を止めます。資料を含まない点検済みの別コピーを使ってください。

### 検査の範囲

- 作業ファイルの名前が複数の検査条件に一致すると、該当する検査をすべて実行します。たとえば `dockerfile.rs` は Rust と Dockerfile の両方が対象です。Rust の検査が通っても、Trivy が Dockerfile として解析できなければ、その分は未確認です。
- コード中に `nosem`、`nosemgrep`、`noopengrep` が単独の語としてあると、抑制指示の可能性があるため未確認にします。試験用の文字列も含みます。指示を取り除いて通過させる前に、該当箇所と規則を確認してください。

- `#1` などは採取した相対パスをバイト順に並べた一時番号です。元のパス、ソースの断片、秘密の値は表示しません。行番号や規則名と併せて手元で確認してください。JSON の `scope` は `worktree` です。
- `.git`、`private_docs`、`.private_docs`、生成物ディレクトリの `target`、`node_modules`、`.next`、`.local-dist` を除外します。`.gitignore` は検査の除外設定に使いません。リンク、バイナリ、LFS ポインタ、解析の欠落、上限超過は通過にしません。上限は1ファイル8 MiB、合計64 MiB、深さ32、列挙12,000件です。
- コード規則は `.rs`、`.js`、`.jsx`、`.ts`、`.tsx`、`.mjs`、`.cjs` が対象です。単一ファイル内の特定の書き方を調べます。Actions は `.github/workflows` 直下の YAML と `action.yml`・`action.yaml` が対象です。`uses` など参照の可能性がある場合は参照先の確認不足を残します。コメントの文字列でも未確認になることがあります。
- 検査器が未準備でも残りの検査を続けます。終了 0 は今回の対象と規則の範囲での通過です。この作業ツリー検査では完成イメージやマルウェアは対象外です。

## 保存済みイメージの中身を見る

試験版で、Docker の保存形式から単一の Linux arm64 または amd64 のイメージを検査できます。Docker デーモン、ネットワーク接続、イメージの起動は不要です。署名付きの一式で有効にした Gitleaks で秘密情報を検査できます。

```sh
osv-concierge guard --image-archive ./image.tar
```

- **実行設定** は既定のユーザーとヘルスチェックを確認します。既定のrootは要確認です。名前だけで指定されたユーザーのUIDは未確認になります。
- **構成・ビルド履歴の秘密** は環境変数、起動コマンド、ヘルスチェック、ラベルの値、保存されたビルド命令などを検査します。値や元のパスは表示せず、所見は規則IDと位置番号で示します。
- **ファイルの秘密** はテキストを検査し、最終状態と過去の層にだけ残るものを別々に示します。削除済みの秘密も、配布アーカイブに残っていれば検出の対象です。読み取れないファイルや検査上限で省いたファイルがある範囲は未確認です。

OSとアプリの勧告も調べる場合は、承認済みのTrivy 0.77.0とDBを使います。Trivy DB v2 の OCI レイヤー `db.tar.gz` とその SHA-256 を用意します。照合値は DB ファイルと別に、公式レジストリのマニフェストなどで確認してください。[Trivy DB の公式案内](https://github.com/aquasecurity/trivy-db)

```sh
osv-concierge guard --image-archive ./image.tar \
  --trivy-db ./db.tar.gz \
  --trivy-db-sha256 "$TRIVY_DB_LAYER_DIGEST"
```

`TRIVY_DB_LAYER_DIGEST` は `sha256:…` の形です。イメージと圧縮DBは各512 MiBまで、展開したDBは3 GiBまでです。

- **OS** は最終状態の Debian・Alpine の台帳を検査します。
- **アプリ** は最終状態の `node_modules` にある npm パッケージのメタデータを検査します。ロックファイルだけ、依存を単一バイナリに含めた構成、対応する台帳を読めない構成では未確認になります。

更新前後を比較するときは、`--image-archive` のファイルだけを入れ替え、同じDBと照合値で実行します。OS とアプリの勧告・未確認は別々に表示されます。全件の詳細は `--explain`、自動処理は `--json` を追加します。JSON の `scope` は `image` です。`inventory` がOS、`application` がアプリで、未確認の理由は個別に `items` に入ります。実行異常は終了 2、勧告ありは終了 3、勧告がなく未確認が残る場合は終了 4 です。

DB の期限は生成から24時間と次回更新時刻の早い方です。DBなしではOS・アプリを未確認とし、期限切れのDBでは取得した所見と未確認の理由を表示します。検査器の承認期限や個別利用停止は、その検査器の範囲にだけ影響します。

層は非圧縮またはgzip形式に対応し、展開は合計1 GiBまでです。ファイル側の秘密検査は、1 MiB以下のUTF-8テキストを合計16 MiB・4,096ファイルまで扱います。バイナリ、埋め込みアーカイブ、符号化された秘密、配布されない中間ステージ、実行時の上書き・到達可能性は確認範囲外です。JSONでは `configuration`、`metadata_secrets`、`final_secrets`、`historical_secrets` に各結果が入ります。

## 配布前の成果物を調べる

試験版は、承認済みのClamAV 1.4.7 LTSと公式のCVD定義を使います。信頼できる生成記録から成果物の SHA-256 と、別経路で確認した承認の SHA-256 を用意します。どちらも `sha256:…` の形です。

```sh
osv-concierge guard --artifact ./release.tar.gz \
  --artifact-sha256 "$ARTIFACT_SHA256" \
  --clamav-bundle ./clamav-bundle --clamav-trust "$CLAMAV_APPROVAL_SHA256"
```

テキストや対応する実行ファイルを調べ、ZIP・TAR・gzip圧縮TAR は展開したファイルごとに結果を照合します。暗号化されたZIPの項目、上限に達した項目、展開できない形式は理由付きの未確認です。非公開パスの内容は検査器に渡さず停止します。ファイル名や内容は結果に表示せず、`--explain` で項目番号と親番号、`--json` で各項目の照合値と判定を確認できます。アーカイブは64 MiB、展開の合計は64 MiB、検査する1ファイルは16 MiBまでです。全体で最大256項目、アーカイブは3段まで扱います。TARの拡張ヘッダーやリンク、未対応の圧縮形式は未確認です。

定義は daily の発行時刻と組を確認した時刻の早い方から24時間です。期限切れでも署名に一致した所見を表示し、一致がなくても通過は保留します。生成記録の SHA-256 を省いた場合も通過は保留で、不一致なら別の成果物として検査を止めます。検出時は終了3、未確認だけなら終了4、実行異常は終了2です。検査はローカルで完結し、成果物の操作や配布は利用者が行います。

### 一式を準備する

検査対象のない準備側で [Ciscoの1.4.7 LTS 配布物](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.4.7) と、公式の `main.cvd`、`daily.cvd`、`bytecode.cvd` を照合して保管します。CVD形式で揃える場合は、準備専用ディレクトリを指定した公式の FreshClam で `ScriptedUpdates no` を設定し、`sigtool --info` で各CVDを確認します。CLDや独自定義には対応していません。[ClamAVの定義更新手順](https://docs.clamav.net/manual/Usage/SignatureManagement.html)

Mac での準備例です。ローカルのPKGを展開し、同梱の実行物を移設して、新規の一式に定義をコピーします。macOSへのインストールは不要です。

```sh
sh examples/prepare_clamav_macos.sh \
  ./clamav-1.4.7.macos.universal.pkg ./official-cvds ./clamav-bundle ./clamav-expanded
osv-concierge keygen ./clamav-issuer
cargo run --offline --locked --example clamav_approve -- \
  ./clamav-bundle ./clamav-issuer/signing.key
```

Linux では検査用の配布物を用意する側が、照合済みの `clamav-1.4.7.linux.x86_64.deb` を使います。空の作業場所で、公式の定義を `official-cvds` に置いてください。次の例は Debian パッケージを展開するだけで、インストールは行いません。

```sh
(
  set -eu
  umask 077
  mkdir clamav-expanded clamav-bundle
  dpkg-deb -x ./clamav-1.4.7.linux.x86_64.deb clamav-expanded
  prefix=clamav-expanded/usr/local
  cp "$prefix/bin/clamscan" clamav-bundle/
  for lib in libclamav.so.12 libclammspack.so.0 libclamunrar.so.12 libclamunrar_iface.so.12
  do
    cp -L "$prefix/lib/$lib" "clamav-bundle/$lib"
  done
  cp official-cvds/main.cvd official-cvds/daily.cvd official-cvds/bytecode.cvd clamav-bundle/
  osv-concierge keygen ./clamav-issuer
  cargo run --offline --locked --example clamav_approve -- \
    ./clamav-bundle ./clamav-issuer/signing.key
)
```

最後のコマンドが出す承認の照合値を、検査側の `CLAMAV_APPROVAL_SHA256` として別経路で渡します。検査端末が使うのは一式と承認の照合値です。定義を更新する場合は新しいディレクトリに用意し、内容を確認して明示的に選びます。

## 保存したVMゲスト台帳を見る

試験版で、Debian 12・13 の署名済み台帳をTrivyで照合できます。検査時に要るのは、台帳ファイル、事前に照合したゲストID・採取者の公開鍵のSHA-256、承認済みTrivyと確認済みDBレイヤーです。SSH接続やVMの起動は台帳採取時に使います。検査ではゲストに接続しません。

```sh
osv-concierge guard --guest-inventory ./guest.json \
  --guest-id "$EXPECTED_GUEST_ID" --guest-signer "$EXPECTED_COLLECTOR_SHA256" \
  --trivy-db ./db.tar.gz --trivy-db-sha256 "$TRIVY_DB_LAYER_DIGEST"
```

別ゲストの台帳は勧告照合の前に保留します。採取から24時間以上経過した台帳は、採取時点の勧告を表示しつつ鮮度を未確認とします。Trivy DB の期限は台帳の期限とは別々に確認します。パッケージの名前・CPU・バイナリ版・ソース版を照合し、Debianのエポックとリビジョンを保持して勧告を調べます。`--json` で全件、`--explain` で詳細を確認できます。対象は採取時点の台帳で、稼働中のカーネル・プロセスや採取後の変更は未確認です。

### 台帳を採取する

1. 承認されたチャネルでゲストに入り、同梱の `examples/capture_debian_guest.sh` を `sh capture_debian_guest.sh ./guest-raw` と実行します。台帳を採取中、ゲストのパッケージ更新を止めてください。
2. `guest-raw` を保護された場所へ移し、信頼するハイパーバイザーが管理する**インスタンス固有ID**のSHA-256を、`sha256:…` の1行で `guest-raw/instance-id` に保存します。例えばローカルのLima VZなら、選択したインスタンスの `vz-identifier` のSHA-256を使えます。ゲスト内のマシンIDと組み合わせるので、ディスクを複製したゲストもインスタンスが異なれば別IDになります。
3. 信頼できる採取側で既存の `keygen` で作成した鍵を使って封印します。初回に確認したゲストIDと署名者の照合値は、以後の保存台帳とは別に保管してください。

```sh
cargo run --locked --offline --example seal_guest_inventory -- \
  ./guest-raw ./collector/signing.key ./guest.json
```

封印時に `guest_id` と `signer_sha256` を表示します。検査コマンドには初回に別経路で確認した値を渡します。生のマシンIDは封印したファイルや検査結果には収録しません。

## 保存したNixOSの参照閉包を見る

**稼働していたシステムに何が含まれるか**を確認します。検査端末は保存した台帳と検査結果、任意の確認記録を読み、Nix式の評価やVMへの接続は行いません。通常の `guard` にNixは不要です。複数パッケージを調べる場合は次の方法を、確認した版の一覧を使う場合は下の「登録版の勧告DBで照合する」を選んでください。

### Syft・Grypeで複数パッケージを調べる

信頼する aarch64 Linux の NixOS で、[採取用シェル](../examples/scan_nixos_anchore.sh) と [閉包保存用シェル](../examples/capture_nixos.sh) を同じディレクトリに置きます。次を事前に用意します。

- [Syft 1.58.0](https://github.com/anchore/syft/releases/tag/v1.58.0) と [Grype 0.124.0](https://github.com/anchore/grype/releases/tag/v0.124.0) の公式 linux_arm64 配布物を検証して展開し、実行ファイルを `tools/syft` と `tools/grype` に配置します。採取時にも固定した実行ファイルの SHA-256 を照合します。
- [Grype DB の配布情報](https://grype.anchore.io/databases/v6/latest.json) で確認した v6.1.11 のアーカイブを `db.tar.zst` として持ち込み、信頼した配布情報の `sha256:…` を `GRYPE_DB_PIN` に設定します。検査中の取得・自動更新はありません。
- Nix DB の読み取り、ユーザー・ネットワーク・マウント名前空間と一時メモリ領域（tmpfs 上限 6 GiB）が必要です。更新や GC を避け、非公開の作業場所で実行します。ストア全体のパスやホスト名が含まれ得るため、ログと JSON は公開しないでください。

```sh
sh ./scan_nixos_anchore.sh ./snapshot ./tools ./db.tar.zst \
  "${GRYPE_DB_PIN:?公式DBの照合値を指定}"
```

必要なら末尾に `--old 1` や `--user-profile "$HOME/.local/state/nix/profiles/profile"` を付けます。成功時に表示される **closure と anchore の照合値をデータとは別に保管**し、検査端末で次の変数に設定します。失敗時は原因を確認し、新しい出力先で採取し直します。各入力ファイルの上限は 16 MiB です。

```sh
osv-concierge guard --nix-closure ./snapshot/closure.json \
  --nix-closure-sha256 "${CLOSURE_PIN:?採取時のclosureの照合値を指定}" \
  --nix-db ./snapshot/anchore.json --nix-db-sha256 "${SCAN_PIN:?採取時のanchoreの照合値を指定}" \
  --explain
```

判定は `/run/current-system` から辿れる出力に限ります。Syft の Nix カタログと Grype の CPE 一致には、未識別の出力や製品違いがあり得ます。ファイル単位の検査はしません。ツールが関係情報の欠落を警告する場合も、閉包の根拠には Nix の参照グラフと `nix-store -qR` を使います。実行中のプロセスや全パッケージの安全性は判断できません。

| `--json` の明細 | 扱い |
|---|---|
| `candidate` | 勧告候補。上流に修正版があっても手元への適用は未確認 |
| `version_unverified` | Syft の名前・版・出力区分から復元した名前がストア名と不一致。除外不可 |
| `fixed` | 稼働出力への修正適用を確認した記録あり |
| `false_positive` | 対象 OS または製品が異なることを確認した記録あり |

確認記録を使う場合だけ、上のコマンドに `--nix-review ./review.json --nix-review-sha256 "${REVIEW_PIN:?承認済みの照合値を指定}"` を追加します。JSON の形は次のとおりです。値は実際の資料から埋め、別途確認して照合値を固定します。

```json
{
  "scan_sha256": "sha256:<anchore.jsonのSHA-256>",
  "decisions": [{
    "id": "<CVE番号>",
    "store_path": "/nix/store/<完全な出力名>",
    "nar_hash": "sha256-<出力のNARハッシュをBase64で表記>",
    "nixpkgs_revision": "<40桁の改訂>",
    "reason": "patched",
    "evidence_sha256": "sha256:<根拠資料のSHA-256>"
  }]
}
```

`reason` は `patched`、`platform_mismatch`、`product_mismatch` のいずれかです。出力の署名、該当改訂のパッチ、上流の対象条件などを人が確認します。CLI は根拠資料の内容や承認者の署名を検証しません。別の検査結果への流用や同じ出力・勧告への重複登録は異常です。

採取から24時間、DB生成から5日、検査器の見直し期限（2027-01-27 00:00 UTC）のいずれかに達した保存結果では確認記録による除外を止めます。検査器の期限後は新規採取も停止します。稼働側に候補・版の保留があれば終了3、残らなくても部分検査のため4、入力異常は2です。

### 登録版の勧告DBで照合する

#### 1. 信頼するNixOS上で保存する

[採取スクリプト](../examples/capture_nixos.sh) をNixOS上で実行します。出力にはホスト名を含み得るパスがあるので、保護された場所に新規保存してください。端末に出る `sha256:…` は、信頼できる経路で台帳と別に保管します。採取中は更新やGCを行わず、失敗した出力は使用しません。

```sh
sh ./capture_nixos.sh ./closure.json
```

旧世代やユーザーの環境も比較するときは、次のように採取します。番号とプロファイルは実環境に合わせ、不要なオプションは省略できます。

```sh
nix-env --list-generations -p /nix/var/nix/profiles/system
sh ./capture_nixos.sh ./comparison.json --old 1 \
  --user-profile "$HOME/.local/state/nix/profiles/profile"
```

稼働の起点は `/run/current-system` です。システムプロファイルの選択先が違う場合、世代番号は不明になり、旧世代の比較はできません。指定したユーザーのプロファイルだけを調べます。旧世代のコードを実行したり、システムを切り替えたりしません。

#### 2. 確認済みの勧告を用意する

リポジトリのルートで、別途保存した [curl 公式の勧告一覧](https://curl.se/docs/vuln.json) から明示された該当版を取り込む例です。`CHECKED_AT` は情報源を実際に確認した時刻（Unix秒）です。変換し直しても確認時刻は更新しません。生成時に表示されたDBの照合値も別に保管します。

```sh
cargo run --locked --offline --example nix_curl_db -- \
  ./vuln.json "${CHECKED_AT:?確認時刻を指定}" ./nix-db.json
```

修正済みの判定には、確認者が別途承認した修正記録のJSON配列を末尾の引数として渡します。各要素には勧告ID `id`、完全な `store_path`、SRI形式の `nar_hash`、40桁の `nixpkgs_revision`、根拠資料の `evidence_sha256` が必要です。上流の修正情報、該当のビルドやパッチ、ストアの内容と署名を確認した出力だけを登録してください。照合値は信頼した記録との一致を確認するものです。CLIが修正資料を読み直したり署名者を認証したりする機能はありません。

#### 3. オフラインで照合する

```sh
osv-concierge guard --nix-closure ./closure.json \
  --nix-closure-sha256 "${CLOSURE_PIN:?採取時の照合値を指定}" \
  --nix-db ./nix-db.json --nix-db-sha256 "${DB_PIN:?承認したDBの照合値を指定}" \
  --explain
```

- `--json` の `inventories` に `current`、指定時は `old` と `user` が入ります。判定に使うのは稼働世代だけです。共有パスは関係する各閉包に残ります。
- `candidate` は出力名と登録版の一致です。同じ勧告の本体と `-bin`・`-lib` は出力ごとに照合し、画面の件数は勧告IDでまとめます。`fixed` は稼働側のパス・内容・改訂が修正記録と一致した出力です。
- 採取後24時間、DB確認後7日で期限切れです。既知の候補は残し、修正済み判定を保留します。未収録のパッケージや独自パッチ、プロセスの実行状況は未確認です。
- 稼働側に候補があると終了3、候補なしやDB未指定は保留の4です。照合値の相違や閉包の欠落は異常の2です。網羅性が保証できないため通過の0は返しません。

## コミット予定分だけを見る

`git add` した内容を Git の index から読みます。**OSV-Scanner、OSV DB、Docker デーモンは不要**です。検査中にルールを取得したり、設定やソースを変更したりしません。

```sh
osv-concierge guard --staged
osv-concierge guard --staged --explain  # ファイル番号の調べ方と各検査の状態
osv-concierge guard --staged --json     # 自動処理用
```

3行は表示方法の選択肢です。普段は1行目だけで判断できます。まだコミット予定の変更がないときは保留です。依存の勧告を調べるときは [check](daily-use.md) を使います。

## Linux 配布版の初回導入

`install.sh`、`guard.tar.gz`、`release.pub`、署名ファイル2つを含む専用フォルダを受け取った場合の手順です。一般配布前です。通常版の `setup` や Homebrew からは取得できません。

前提は [GNU/Linux x86_64 の実行条件](#初回の準備) に加えて OpenSSL、GNU coreutils、tar、gzip と、ホームと一時領域の空き容量です。導入先には約875 MiB、別途検査用の一時容量が必要です。Git と Bubblewrap が利用できる一般ユーザーで行います。Rust、Docker、OSV-Scanner、OSV DB はこの手順には不要です。

1. 受け取ったフォルダで、提供者から**別経路で確認した** `install.sh` の SHA-256 を使ってください。同じフォルダから自分で計算した値を信頼の起点にしないでください。次の `...` を64桁の値に置き換えます。

   ```sh
   printf '%s  install.sh\n' '...' | sha256sum -c - && sh ./install.sh --accept
   ```

   「導入完了」が出たら準備完了です。導入スクリプトは公開鍵と署名、配布物の照合値、本体を確認し、4本の検査器を隔離試験します。確認用にスクリプト自体の署名も付属します。既存の登録や設定は上書きしません。署名不一致なら続けず、提供元に確認してください。

2. 普段のプロジェクトで `git add` を済ませ、次を実行します。別ターミナルでも同じです。

   ```sh
   "$HOME/.local/bin/osv-concierge" guard --staged
   ```

   Git 差分・秘密情報・Dockerfile が対象です。コードと Actions は `guard` で調べます。終了0は検査対象の範囲で通過、3は指摘あり、4は未確認、2は検査エラーです。[コミットを止める場合](#コミットを止める場合) は既存フックとの連携を明示的に行います。導入だけで Git 設定は変わりません。

保存先は `~/.local/share/osv-concierge/linux.*` と [検査器の管理領域](#更新と復旧) です。配布元フォルダを取り外した後も使えます。導入が中断したら、表示された保存先の `./osv-concierge setup --guard` で状態を確認し、確定済みの場合はその本体を使用してください。別の一式へ自動で切り替わることはありません。

## 初回の準備

検査端末には Git と、OS・CPU に対応した署名付き一式が必要です。異なる環境の一式は使い回せません。

- Apple Silicon Mac はシステムの `sandbox-exec` を使います。
- GNU/Linux x86_64 は Debian 系のライブラリ配置、`/bin/bash`、`/usr/bin/true`、`/usr/bin/bwrap`、非特権ユーザー名前空間、seccomp が必要です。検証環境は x86_64 仮想マシン、glibc 2.36、Bubblewrap 0.11.0 です。一般ユーザーで実行します。コンテナや組織ポリシーで隔離を作れない場合、対象の検査は保留になります。管理者権限での実行や制限解除は不要です。
- Linux の `guard --staged` も OSV-Scanner、DB、Docker は不要です。`check` と `review` は PATH 上の OSV-Scanner v2 を使えます。通常の `guard` の依存検査には上記の固定パスを使います。

信頼できる提供元から **初回の照合値を組み込んだ CLI と、その隣の `guard-bundle` フォルダ** をまとめて受け取った場合は、次の手順で始められます。この試験用一式は一般配布していません。Gitleaks、Trivy を個別にインストールしたり PATH に追加したりする必要はありません。

```sh
# 一式を置いたフォルダから実行
GUARD="$PWD/osv-concierge"
"$GUARD" setup --guard --accept
```

`--accept` を外すと、導入案・必要容量・残り時間を確認できます。この確認では設定を変更せず、検査器も動かしません。未導入の状態での `setup --guard` は終了4です。`--from` と `--trust` で一式を明示して内容を確認できた場合は終了0でも「導入案」です。`--accept` の後、引数を付けずに `osv-concierge setup --guard` を再実行し、必要な検査器が利用可能か確認してください。Gitleaks 8.30.1 と Trivy 0.77.0、追加の署名付き記録がある場合は Opengrep と zizmor の実行物・規則を照合し、隔離試験後に有効にします。通常の `setup` とは別の操作で、外部通信はありません。

既存の2ツール版も利用できます。コードと Actions も検査するには追加の2ツールを含む一式を受け入れてください。検証版の期限は提供側が再確認する期限です。公式 LTS の保証や、オフライン中の保守終了・失効の自動検知はありません。

```sh
# 同じターミナルで、git add を済ませたプロジェクトへ
cd /path/to/your-project
"$GUARD" guard --staged
```

同じユーザーなら他のプロジェクトでも準備済みです。別のターミナルでは `GUARD` に本体の絶対パスを設定し直してください。隔離や環境を確認できない場合は、該当の外部検査が未確認になります。

### 更新と復旧

```sh
"$GUARD" setup --guard                         # 現在の世代と検査ごとの残り時間
"$GUARD" setup --guard --from /path/to/update  # 新しい一式を確認するだけ
"$GUARD" setup --guard --from /path/to/update --accept
"$GUARD" guard --staged
```

- 受入後は最後に受け入れた場所を覚えます。同じ場所に次の一式を置いた場合は `"$GUARD" setup --guard --accept` で更新できます。通常の検査では新しい一式に切り替わりません。導入元を取り外しても検査できます。
- 確認期限は提供側の確認から最長30日です。実行ファイルと規則の早い方を使います。正確な期限は `setup --guard --json` の `tools[].expires_at`（Unix 秒）で確認できます。再投入で期限は延びません。期限切れの場合は、署名付きの新しい一式を受け入れてください。片方だけの更新では他方の期限は変わりません。
- 署名は提供者がこの組み合わせを承認したことを示します。上流の最新状態は自動取得しません。現在の版が受け入れるのは上記2製品の確認済みビルドと内蔵規則です。別バージョンには対応を確認した新しい CLI が必要です。
- 中断や容量不足の場合は `setup --guard` で確定済みの世代を確認し、原因を解消して同じ更新を再実行します。切替前の失敗なら、有効な旧世代を使えます。期限切れや失効した検査器には戻りません。署名・履歴の不一致は提供元に確認してください。鍵の失効後は別途信頼基準の再確認が必要です。
- 保存先は `~/.config/osv-concierge/guard/managed` と `~/.local/state/osv-concierge/guard` です。後者には確定世代と最後に確認した時計を記録します。巻き戻しの確認に使うため、復旧時に消したり日時を編集したりしないでください。

### ソースからビルドした場合

初回の照合値を組み込んでいない CLI では、提供者から**一式と別の信頼できる経路で**受け取った `sha256:…` を初回のみ `--trust` に指定します。フォルダの中身から自分で計算した値では提供元を確認できません。

```sh
osv-concierge setup --guard --from /path/to/guard-bundle --trust 'sha256:…' --accept
```

以前の手動設定 `approved.json` は、署名付き一式の初回受入まで使用できます。受入後は従来の設定に自動で戻りません。新方式ではビルド時の作業範囲を推測せず、秘密情報と Dockerfile の指摘をそれぞれ表示します。

#### Linux で自分用の一式を作る場合

一式を受け取った利用者はこの作業を省けます。一般配布前に自分で提供側を担当する場合の手順です。検査対象から独立した信頼できる環境で、次の公式配布物の出所と SHA-256 を確認し、実行ファイルだけを新しい専用ディレクトリに置きます。展開した各実行ファイルは本体でも照合します。Mac 用の承認は流用できません。

| 公式配布物 | 配置する名前 |
|---|---|
| [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1) の `gitleaks_8.30.1_linux_x64.tar.gz` | `gitleaks` |
| [Trivy 0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) の `trivy_0.77.0_Linux-64bit.tar.gz` | `trivy` |
| [Opengrep 2.2.0](https://github.com/opengrep/opengrep/releases/tag/v2.2.0) の `opengrep_linux_x86` | `opengrep` |
| [zizmor 1.33.1](https://github.com/zizmorcore/zizmor/releases/tag/v1.33.1) の `zizmor-x86_64-unknown-linux-gnu.tar.gz` | `zizmor` |

以下は本体ソースのルートで実行します。`$HOME/guard-tools` は自分が所有する準備済みディレクトリです。鍵と一式の出力先は新規にします。秘密鍵をリポジトリや配布フォルダに入れないでください。

```sh
(
  set -eu
  umask 077
  tools="$HOME/guard-tools"
  for name in gitleaks trivy opengrep zizmor
  do
    test -x "$tools/$name"
  done
  osv-concierge keygen "$HOME/guard-issuer"
  cargo run --offline --locked --release --example guard_issue -- \
    "$HOME/guard-issuer/signing.key" "$tools" - all "$HOME/guard-bundle"
)
```

配布するのは `guard-bundle` のみです。発行時の照合値は別に保管して初回の `--trust` に使います。取得した実行ファイルに実行権限がない場合、提供側で確認済みのファイルだけを `install -m 700` で新しい準備先に置き直してください。

## 結果の読み方

| 終了 | 表示 | 次の行動 |
|---|---|---|
| 0 | 通過 | 今回のモードで必須の検査が完了。対象外の範囲と注意も読む |
| 3 | 停止・要確認 | 該当箇所と未確認の項目を確認。直した箇所を再ステージして再検査 |
| 4 | 保留 | 対象なし、未準備、承認切れ、隔離不可、解析不足などを解消して再検査 |
| 2 | 実行異常 | 出力の不整合、実行途中の停止、検査中の index 変更などを確認。ほかの検査で判明した停止理由も読む |

### `--staged` の番号と対象

`#1` などは検査時点の Git 差分の順番です。`--explain` が表示するコマンドでローカルのファイル名と照合してください。移動は削除と追加の2件として数えます。`#0` は index 全体の非公開パスの検査です。表示・JSON には秘密の値、元のパス、取得先 URL を含めません。ファイル名の一覧自体は共有しないでください。

- **Git** は [既存の npm 停止条件](design.md#pre-commit-の判定) を使います。同じ版の取得元変更などは停止です。`private_docs` または `.private_docs` の追跡も停止し、追跡から外す削除は許します。
- **秘密情報** は追加・変更された通常ファイルの変更後全文を確認します。空ファイルは内容なしと判定します。秘密鍵形式は停止、ほかの検出は要確認です。検出が今回混入したとは限りません。元のファイル名に依存するルールやアーカイブの中身は保証しません。
- **Dockerfile** は `Dockerfile`、`Dockerfile.*`（ignore ファイルを除く）、`*.dockerfile` の変更に対し、Trivy 内蔵の設定規則を照合します。違反は要確認です。条件が明確な場合だけルートの Dockerfile の単純な `COPY` と秘密の検出を関連付けます。完成イメージへの混入や OS パッケージの脆弱性は判定しません。
- 削除は変更後の内容検査の対象外です。リンクやサブモジュール、Git LFS ポインタ、NUL を含む内容、上限超過は読み飛ばして通過させません。1ファイル16 MiB、ロック前後の合計64 MiB、その他の合計64 MiB、通常の変更4,096件が上限です。異常終了時には権限を限定した一時領域が残ることがあります。

## コミットを止める場合

手動実行は次のコミットを制御しません。`hook install` は従来の npm 検査のままです。既存のフック構成を確認し、適用したい場合だけ、管理している pre-commit フックの終了前に次の1行を追加します。絶対パスは手元の信頼済み実行ファイルに合わせてください。

```sh
"/absolute/path/to/osv-concierge" guard --staged || exit $?
```

終了が 0 以外ならそのコミットは進みません。Git が返す終了値は検査器の終了値と異なる場合があります。ローカルフックは利用者が迂回できるため、サーバー側での強制や公開の安全性は保証しません。
