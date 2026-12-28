# 生成物だけを配備する

`build-release` は1つのソースを検証し、固定した手順でビルドして、起動確認まで通ったLinuxイメージに署名付きの証拠を発行する。最終イメージは空のファイルシステムから作る。入力に既存のバイナリ、ビルド済みディレクトリ、任意のDockerfileは指定できない。

対象の勧告や旧版との比較が必要な場合は[OSV検出から生成物の配備判定まで](remediation.md)を参照する。このページの経路ではOSVの再検査や脆弱性解消判定を行わない。単一のリリースについて、観測されたマニフェストとの一致を判定する。

## 準備

信頼するローカルのプロジェクト、コンパイラ、依存、ローカルDockerデーモンを使用する。OS、CPU、ツールチェーンごとに事前にビルド依存を用意する。macOS arm64、Dockerのcontainerd image storeで確認した。Linuxのビルド経路はbubblewrapを使用し、未検証。macOSではsandbox-execを使用する。隔離コマンドを起動できない場合はビルドを停止する。

```sh
cargo build --locked --offline --release
bin="$PWD/target/release/osv-concierge"
demo=$(mktemp -d)
keys=$(mktemp -d)
socket=/var/run/docker.sock
service='arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api'
"$bin" keygen "$keys/builder"
secret="$keys/builder/signing.key"
public="$keys/builder/verify.pub"
```

### Next.js standalone

TypeScript、Next.js、React、React DOMを含むpackage-lock.jsonと、その版を導入したnode_modulesが必要。node_modulesは既存のものを別の作業ディレクトリへコピーする。ホストのPATHにはNodeを、Dockerには使用するCPU用の信頼するDebian系Nodeランタイムを用意する。ローカルの検査用ランナーもランタイムの供給元にできる。

```sh
node_image=$(docker --host "unix://$socket" image inspect --format '{{.Id}}' osv-concierge-runner)
src=/path/to/next-app
out="$demo/next"
"$bin" build-release next "$src" "$service" "$out" "$secret" "$node_image" "$socket" > "$demo/next.json"
cat "$demo/next.json"
```

1. 空の作業先で `tsc --noEmit --incremental false`、別の空の作業先で `next build --webpack` を実行する。Next.js 16.2.6で確認。公式の [output: 'standalone'](https://nextjs.org/docs/app/api-reference/config/next-config-js/output) を推奨する。既定設定のプロジェクトでも出力できるよう `NEXT_PRIVATE_STANDALONE=1` を渡す。非公開の設定なのでバージョンごとに確認が必要。検証は型検査と本番ビルド、起動試験まで。任意のnpmテストスクリプトは実行しない。
2. `.next/standalone`、`.next/static`、存在する場合は `public` をまとめる。standaloneが必要とするpackage.jsonや依存ファイルは含む。プロジェクト全体、開発用node_modules、ホストのビルドキャッシュはコピーしない。Nodeと指定した共有ライブラリだけを固定イメージから取得し、実行に必要なファイルを1レイヤーにまとめる。
3. コンテナを非root、読み取り専用、外部ネットワークなしで起動する。別の試験用コンテナから同じ隔離ネットワーク内のループバックへ `GET /` を送り、HTTP 200とHTMLを要求する。ホスト側のポートは公開しない。

ネイティブ依存の移植は初期範囲外。macOS用のSharpとlibvipsは除外し、残る `.node` や `.dylib` は拒否する。Sharp依存の画像最適化、認証や外部サービスが必要なページ、全API、CDN、書き込み可能なキャッシュは未検証。供給元にはglibcと所定のライブラリ、tar、bash、catが必要。アプリ側の処理によっては追加の証明書やデータが必要になる。

### Rustの静的CLI

対象は `--version` で標準出力に情報を出して終了0になるCLI。ホストと同じCPUのLinux muslターゲット、rust-lld、Cargo.lockとオフラインキャッシュが必要。PATHにはrustupのプロキシを介さず、対象ツールチェーンのcargoとrustcを指定する。次の例はこのリポジトリで実行できる。

```sh
src="$PWD"
out="$demo/rust"
tools=$(dirname "$(rustup which cargo)")
PATH="$tools:$PATH" "$bin" build-release rust "$src" "$service" "$out" "$secret" osv-concierge "$socket" > "$demo/rust.json"
cat "$demo/rust.json"
```

ホスト用の `cargo test --workspace --frozen --all-targets` を実行する。次に別の作業先で `cargo build --release --frozen --target <CPU>-unknown-linux-musl --bin <BIN>` を実行し、rust-lldで静的リンクする。空のイメージに実行ファイル1本だけを入れ、実際に起動して `--version` の成功と空でない出力を確認する。常駐サービスのヘルスチェック、外部ライブラリが必要な構成、git依存には未対応。

## 検証とECS観測

ビルドの終了0を確認し、発行時の `proof_sha256` を `pin` に、`release.built_at` を `built` に設定する。公開鍵と期待ハッシュは証拠とは独立して管理する。[鍵の扱いと署名仕様](signed-build.md)は共通。秘密鍵は入力ディレクトリや配布物に含めない。

```sh
"$bin" verify-release "$out" "$pin" "$public" "$src"
cargo run --offline --locked --example simulate_ecs -- "$demo/rust.json" > "$demo/synthetic.json"
"$bin" trace-release "$out" "$pin" "$public" "$demo/synthetic.json" "$((built + 35))" 30
```

上記はRust例に続けた場合。Next.jsの場合は `next.json` を使う。デモ専用の合成応答は最後に異なるイメージが現れるため終了3。通常は[保存したECS応答](ecs-replay.md)をそのまま渡す。観測は署名対象外で、出所と時刻を信頼する必要がある。

| コマンドまたは状態 | 契約 |
|---|---|
| `verify-release` | 署名、ハッシュ、OCIを照合。最後のソース引数があれば、その時点の入力も再照合する。省略時は `source_checked=false`。再ビルドは行わない |
| `matched` | 新鮮で完全な観測、期待数が正、全台のマニフェストが一致。終了0 |
| `different` | 新鮮な観測で異なるdigestを1台以上確認。終了3。別リリースの脆弱性の有無は不明 |
| `unknown` | 取得不足、世代変更、期限切れなどで一致を確認できない。終了4 |
| エラー | 署名・証拠・成果物・指定ソースの不一致や対象外の観測は終了2。正常結果を出さない |

## 証拠と信頼境界

- schema 2の `proof.json` とEd25519の `proof.sig`、単一マニフェストの `image.tar` を保存する。署名対象は共通の用途識別子とJSONの全バイト。ソース、lockfile、ツール実体、検証・ビルド・起動試験の出力ハッシュ、生成物、OCIレイヤー・設定・マニフェスト・アーカイブ、対象と発行時刻を結び付ける。検証側はイメージを展開実行せず、レイヤー内のファイルからOCIを再構成して完全一致を要求する。
- ソースと生成物はパス順に、パス、正規化したモード、内容を長さ付きでハッシュ化する。ソースはルートの `.git`、`target`、`.next`、`out`、`node_modules`、`dist`、`coverage` とTypeScriptの増分キャッシュなどを除くため、古い出力は引き継がない。秘密値を含まない入力に限定し、リンク、特殊ファイル、一般的な秘密ファイルは拒否する。ソース64 MiB、Next.jsの依存640 MiB、Rustバイナリ128 MiB、完成レイヤー320 MiBまで。
- Next.jsの依存は `.bin` を除くローカルのファイル集合で、主要4パッケージの版をlockfileと比較する。Rustの依存識別子はCargo.lockのハッシュで、Cargoの[凍結ビルド](https://doc.rust-lang.org/cargo/commands/cargo-build.html#manifest-options)を利用する。レジストリ由来の全依存を独自に再認証する機能はない。
- 同じソーススナップショットを検証とビルドに使い、各工程後にも入力が一致することを確認する。証拠は信頼するビルダーの実行記録。再現可能ビルドの証明、ソースの正当な作者の認証、侵害済みコンパイラや悪意あるビルド処理に対する完全な隔離は保証しない。ビルド・テストはコードを実行するので信頼する入力と専用環境を使う。途中で失敗した場合は未署名のファイルが残り得る。

## 結合試験

[Dockerの試験環境](update-validation.md#実環境テストを再実行する)に加え、`CONCIERGE_TEST_NEXT` に上記のNext.jsアプリのパスを指定する。対象のRustツールチェーンをPATHの先頭に置き、以下を実行する。

```sh
cargo test --offline --release --locked -p osv-concierge --test release -- --ignored --test-threads=1
```
