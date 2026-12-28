# 検証したnpm更新とECSの配備を結ぶ

この試作で答える問いは「今回ビルドして試験した修正版と同じイメージが、対象コンテナで何台確認できたか」。対象はローカルで作った単一プラットフォームのOCIイメージと[保存済みのECS応答](ecs-replay.md)。レジストリへの送信、AWS接続、配備、ソースの更新は行わない。

以下は組み込みビルダーを使った署名なしの最小例。署名を必須にする場合や、プロジェクトのDockerfileを使う場合は[署名付きビルドと照合](signed-build.md)を参照する。

## 試す

実行環境はUnixと、[更新検証用のローカルLinuxイメージ](update-validation.md#試す)を保持するDockerデーモン。確認済みの構成はmacOS arm64、Docker Engine 29.5.2、containerd image store。DockerのOCI形式での保存、読み込み、マニフェストdigestによる起動を必要とする。事前にイメージを用意してから実行する。

```sh
cargo build --release --locked --offline
bin=target/release/osv-concierge
socket=/var/run/docker.sock
image=$(docker --host "unix://$socket" image inspect --format '{{.Id}}' osv-concierge-runner)
service='arn:aws:ecs:ap-northeast-1:123456789012:service/prod/demo-api#api'
demo=$(mktemp -d)
"$bin" build-proof tests/fixtures/update "$image" "$service" "$demo/proof" "$socket" > "$demo/summary.json"
cat "$demo/summary.json"
```

成功時に `baseline.tar`、`candidate.tar`、`proof.json` を作る。出力先は入力の外側にある未作成のディレクトリを指定する。親は既存の信頼する場所を使う。アーカイブにはアプリのソース、テスト、導入した依存が含まれる。専用の入力だけを使い、公開しない。Dockerにもタグなしのイメージが残る。失敗時には途中のファイルが残り得る。終了0と標準出力の `proof_sha256` が揃ったときだけ採用する。

**ビルド時に出力した `proof_sha256` を証拠ディレクトリとは独立した信頼できる場所に記録する。** 後から受け取った `proof.json` のハッシュをその場で計算して信用すると、証拠一式の交換を検知できない。

以下は付属の架空サービスに限るデモ。Rustのサンプルが2つのマニフェストdigestを合成の観測履歴に埋め込む。実環境でこの置換を行ってはいけない。

```sh
cargo run --locked --offline --example simulate_ecs -- "$demo/summary.json" > "$demo/synthetic.json"
```

`pin` には先ほどの `proof_sha256` を接頭辞込みで、`built` には `built_at` の数値を入れる。デモの最後の観測はビルドの30秒後。終了3の再発が期待結果になる。

```sh
"$bin" trace-ecs "$demo/proof" "$pin" "$demo/synthetic.json" "$((built + 35))" 30
```

値の手入力を含まない一連の実行は、[Docker試験の環境変数](update-validation.md#実環境テストを再実行する)を設定して次の結合テストで再現できる。

```sh
cargo test --release --locked --offline --test update proof:: -- --ignored --test-threads=1
```

## どのバイト列を結び付けるか

| 段階 | 根拠と検証 |
|---|---|
| 更新検証 | `build-proof DIR IMAGE_ID SERVICE OUT [UNIX_SOCKET]` が `validate-update` と同じ処理を新しく実行する。任意の推薦JSONや手入力の合格フラグを受け付けない。DB、ランナー、ツール版、候補別の検査と試験結果を保存する |
| ビルド入力 | 基準版と先頭の適格候補だけを保持。同じソースのスナップショットと該当lockfileから試験tarを再構成し、`input_sha256` の一致を要求。後からパスで読み直さない |
| アプリ層 | 別コンテナでオフライン導入し、配置パス、名前、版をlockfileと照合。`vendor/npm` を除いたソースの `source_sha256`、lockfile、導入済みの依存を記録・検証する |
| OCI | Rustが固定ランナーのLinuxレイヤーと新しいアプリ層から[OCIマニフェスト](https://github.com/opencontainers/image-spec/blob/v1.1.1/manifest.md)と[設定](https://github.com/opencontainers/image-spec/blob/v1.1.1/config.md)を生成。Dockerに読み込んだ後にもマニフェストdigestを確認し、そのdigestで起動して再試験する |
| 証拠の発行 | 両イメージの試験成功と再生規則上の適格性を確認。出力したOCIアーカイブを再読込し、内容を検証してから最後に `proof.json` を作る。正規化したOSV報告、各種ハッシュ、対象サービス、両試験完了後のUnix秒を含む |
| オフライン照合 | `trace-ecs OUT PROOF_SHA256 CAPTURE.json AS_OF MAX_AGE` が信頼済みハッシュ、両アーカイブ、マニフェスト、設定、レイヤー、ソース、lockfile、導入済み部品とOSVの部品集合を再確認。Dockerを起動しない |
| 配備 | [ECS Container.imageDigest](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Container.html) に対して単一プラットフォームの `manifest_sha256` を照合する。タグ、設定、tar、lockfileのハッシュは代用できない。証拠作成時刻より前の観測は拒否する |

`trace-ecs` の `validation.recommended` は選んだファイル名、最上位の `recommended` はそのイメージのマニフェストdigest。各時点の `history[].verified` は推薦版の確認台数、`affected` は基準版、`unverified` は対応不明の台数。取得漏れの理由は `ecs[].issues` に残す。`capture_sha256`、`as_of`、`max_age` で観測と再生条件を記録する。通常再生と同じく解消0、不整合2、未反映・再発3、確認不足4。ビルドの不成立は終了2。

## 信頼境界と制限

- 信頼する対象はビルド環境、CLI、Dockerデーモン、ランナー、DBとテスト定義、独立保管したハッシュ、観測の取得元。ハッシュはビルド者の署名ではない。侵害済みビルダー、偽の取得時刻、捏造されたECS応答は防げない。試験が業務上十分かも別途判断する。
- 今回の検査範囲はnpm lockfileとアプリ層の部品。ベースOS全体の脆弱性検査は行わない。ランナーをベースにするためOSV-Scannerも含む検証用イメージになる。開発依存も含み、既定コマンドはオフラインの `npm start`。完成品の試験は `npm test`。実運用の起動、ヘルスチェック、外部サービス接続は別の検証が必要。
- `linux/arm64` または `linux/amd64` の単一Linuxマニフェストを選べるローカルベースに限定。ベース保存後の読込上限256 MiB、完成アーカイブ各384 MiB、導入依存のtar出力16 MiB。regular fileのみを詰め直すため、リンクを含む依存や省略された任意依存などは失敗し得る。別途指定したDockerfileには[対応範囲](signed-build.md#対応範囲)がある。任意の既存イメージに後付けで証拠を発行する機能はない。
- レジストリでの再圧縮やマルチアーキテクチャ変換でdigestが変わった場合は未確認として扱う。異なる版や別のイメージを自動的に同一とみなす仕組みはない。
