# Dockerfileでビルドし、署名を確認する

[更新検証用の入力とランナー](update-validation.md)を準備する。既存の[組み込みビルダー](build-proof.md)にも `--sign-key` を追加できる。プロジェクトのDockerfileを使う場合は、内容をレビューしたうえで `--dockerfile` と `--base` を組で指定する。署名付き証拠と署名なしの旧証拠は同じコマンドで再生できる。

## ローカルで試す

次は既にあるLinuxランナーを検査用とDockerfile用の両方に使うデモ。Unixソケット、Docker CLI、BuildxのdockerドライバとOCI出力、containerd image storeを使用する。ランナーの準備後は外部レジストリへの接続を必要としない。再検証側はDocker自体が不要。

```sh
cargo build --release --locked --offline
bin=target/release/osv-concierge
socket=/var/run/docker.sock
image=$(docker --host "unix://$socket" image inspect --format '{{.Id}}' osv-concierge-runner)
service='arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api'
demo=$(mktemp -d)
keys=$(mktemp -d)
"$bin" keygen "$keys/builder"
"$bin" build-proof tests/fixtures/update "$image" "$service" "$demo/proof" "$socket" \
  --sign-key "$keys/builder/signing.key" \
  --dockerfile tests/fixtures/update/App.Dockerfile --base "$image" > "$demo/summary.json"
cat "$demo/summary.json"
```

成功時に表示された `proof_sha256` と `built_at` をそれぞれ `pin`、`built` に設定する。**公開鍵と期待するビルドのハッシュを証拠一式とは独立した信頼経路で渡す。** 配布物に同梱された値だけで検証を始めると、別の鍵や過去の正規ビルドへの丸ごとの交換を見抜けない。秘密鍵はビルド側のみに置く。

```sh
public="$keys/builder/verify.pub"
"$bin" verify-proof "$demo/proof" "$pin" "$public"
cargo run --locked --offline --example simulate_ecs -- "$demo/summary.json" > "$demo/synthetic.json"
"$bin" trace-ecs "$demo/proof" "$pin" "$demo/synthetic.json" "$((built + 35))" 30 --verify-key "$public"
```

`verify-proof` は両イメージを含めて確認できた場合のみ終了0。合成観測の最終状態は再発で終了3。署名や証拠の不整合は両コマンドとも無出力で終了2、理由は標準エラーに出す。署名付き証拠に鍵を指定しない場合や、署名が消えている場合も停止する。検証を必須にする運用では常に `--verify-key` を指定する。従来の署名なし証拠は鍵を指定しない再生に限る。

## 署名が保証する範囲

- `keygen` は既存ディレクトリを上書きしない。新規ディレクトリは0700、鍵ファイルは0600。OSの乱数で作った鍵を使う。秘密鍵は暗号化されていないので所有者だけが読める作業ツリー外のディレクトリで管理する。秘密鍵が流出したら配布済みの信頼鍵を更新し、対象期間の成果物を再ビルドする。自動失効・鍵のローテーションはない。
- 署名対象は ASCII の `osv-concierge/build-proof/v1`、NUL 1バイト、保存した `proof.json` の全バイトを順につないだもの。形式はEd25519、`proof.sig` は64バイト。鍵は8バイトの識別子 `OC-SEC01` または `OC-PUB01` と32バイトのシードまたは公開鍵。鍵の識別には公開鍵本体のSHA-256を使う。[ed25519-dalekの厳密な検証](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict) を使用する。
- 成功したビルドの保存内容を再読込してから署名する。外部から渡された任意のJSONに署名する操作は用意していない。検証時は署名、期待ハッシュ、署名者、検査と試験の整合性、DockerfileとOCIアーカイブの実体を確認し、最後にECS観測を照合する。信頼できる対象は鍵の保有者まで。ビルダーの侵害、観測の捏造、署名時刻の偽装には別の対策が必要。ECS応答はビルド後の入力で署名対象外。
- 鍵を使わない `build-proof` も利用可能。出力ファイルの存在だけで成功扱いしない。終了0と発行時のハッシュを確認する。失敗時には中間アーカイブが残り得る。

## 自分のDockerfileを使う

1. `DIR/source` に検証対象のアプリだけを入れる。Dockerfileは別の通常ファイルを指定する。リポジトリ全体の転送やホストのディレクトリのマウントはしない。アプリのソース、テスト、依存tarballやDockerfileに秘密値を含めない。Dockerfileも証拠ディレクトリに保存される。
2. モノレポで `COPY examples/frontend-next/package.json ./` のように参照する場合は `--context-prefix examples/frontend-next` を指定する。検証に使ったスナップショットをその配下に配置し、lockfileだけを各候補に切り替える。`vendor/npm` は常にコンテキスト直下。コンテキストのルートには指定したDockerfileを配置する。既存のルートのDockerfileとignoreファイルは混ぜない。
3. 同一の外部ベースを使う複数段と、先行する名前付きステージからのCOPYを扱う。`--base` で指定したローカルイメージの実体を [Buildxの名前付きOCIコンテキスト](https://docs.docker.com/reference/cli/docker/buildx/build/#build-context) としてリテラルのFROM名に割り当てる。タグとベースの対応は呼び出し側が決める。元のタグがそのイメージを指すという保証はない。ベースIDと展開後の各レイヤーのハッシュを記録し、完成品の先頭レイヤー群に一致することを要求する。
4. RUNのネットワークを無効化し、外部フロントエンド、ADD、別の外部イメージ、動的FROM、RUNのマウント、複数行継続などを拒否する。依存はローカルのキャッシュや同梱tarballで解決する。BuildKitによるDockerfileのRUNはコードを実行する。信頼するDockerfileと専用のローカルビルダーを使う。通常の隔離テストのリソース制限はビルド中のRUNにそのまま適用されない。
5. 最終イメージはLinux単一マニフェスト、絶対パスのWORKDIR、npmとシェル、`/usr/bin/timeout` が必要。完成品では既定のCMDを上書きして非rootで `npm test` を実行する。起動コマンドやヘルスチェックの合否は別途確認する。
6. 展開後のWORKDIRを各レイヤーからメモリ上で復元し、ソース・試験・lockfileの一致を確認する。さらに隔離環境で同じlockfileから導入した `node_modules` の各パスと全ファイル内容を比較する。記録する `installed_sha256` はソート済みパスと内容の長さとバイト列を使う。メタデータはこの値の対象外。OCI自体のハッシュでアーカイブ全体を検証する。

### 対応範囲

このDockerfile経路の初期対応はソースを保持するnpmアプリ。生成物だけを入れるNext.jsとRustは[専用の手順](release.md)を使用する。生成物の追加やソースの省略、開発依存の除外、WORKDIR内のリンク・whiteout、別のビルド成果物だけを配置する構成は拒否する。一般のNext.js本番用イメージ、任意のDockerfile、レジストリ上で再圧縮された成果物は未検証。ベースの読込256 MiB、OCI各384 MiB、展開各層384 MiB・合計1 GiB、アプリ累積128 MiB、隔離した依存のtar出力16 MiBまで。Dockerキャッシュとタグなしイメージがローカルに残り得る。

[結合テスト](../tests/update/signed.rs)は[更新検証のDocker試験](update-validation.md#実環境テストを再実行する)と同時に実行する。
