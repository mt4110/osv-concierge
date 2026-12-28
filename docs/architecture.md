# アーキテクチャと変更の置き場所

この試作で守る境界は、**何を根拠に判断するか、どこから根拠を得るか、利用者にどう伝えるか**の3つ。Cargo workspaceで依存方向を固定し、各クレート内は機能でまとめる。配布する本体は Rust CLI 1本。`check` と `review` の依存勧告には公式 OSV-Scanner を使う。試験版の [guard](guard.md) はモードごとに異なる検査器と保存済みの入力を使う。互換性の対象は[コマンドとJSON](design.md)で、内部クレートは個別に公開しない。

## 依存方向

矢印はCargoの直接依存を表す。CLIから判定だけを呼べるので、保存済みデータの比較や再生にGitやDockerの起動は要らない。

```text
osv-concierge (src/) ──────► concierge-local (crates/local/)
        │                              │
        └───────────────► concierge-core ◄┘
                          (crates/core/)
```

| 責務 | 所有する場所 | この境界の外に置くもの |
|---|---|---|
| 引数、標準入出力、終了コード、表示の上限 | [src](../src/) | 警告と停止の規則、GitやDockerのコマンド組み立て |
| Gitオブジェクト、フック設置、ファイルとプロセスの資源制限、隔離 | [crates/local/src](../crates/local/src/) | 推薦順位、解消や再発の判断、端末表示 |
| OSV、npm、Cargo.lockの解釈、証拠の照合、判定、実行順 | [crates/core/src](../crates/core/src/) | ファイルや環境変数の直接参照、現在時刻の取得、プロセス起動 |

coreは `#![no_std]` と `alloc` を使う。直接の `std::fs` や `std::process` 参照は通常のビルドで失敗する。外部依存の実装や注入された処理まで隔離する仕組みではない。ファイル名を渡す関数や `Runner` がどの権限で何を実行するかはlocalでレビューする。

## 公式 OSV-Scanner への移行

日常の検査と更新判断の構成。操作は [日常利用](daily-use.md)、判定は [設計](design.md) を参照。新しいクレート、サービス、検査器の選択設定は作らない。

```text
pre-commit ── Git HEAD / index ── staged::policy ── 通過・警告・停止
check ─────── 直下のロック ─┐
setup ─────── DB の確認 ───┼─ local で公式 CLI を実行 ─ core で結果と対象範囲を照合
review ────── 基準・候補 ──┘                              │
                        1案だけ隔離試験 ◄── 更新差分と勧告集合の比較
                                └───────── 採用判断・残存・未適用
```

### 責務と変更箇所

| 担当 | 変更の単位 | 禁止する近道 |
|---|---|---|
| local の `update/scanner.rs` | 実行ファイルの解決、版確認、検査用一時領域、プロセス監督。既存 [runner](../crates/local/src/update/runner.rs) の制限付き収集を再利用 | シェル文字列の連結、利用者のプロジェクトで起動、API への切替、内蔵照合への自動復帰 |
| local の `update/profile.rs`・`profile/automatic.rs`・`check.rs` | DB 登録、確認用入力、対象ファイルと未検査範囲、検査結果の要求 | 検出結果を表示時に補正する、DB やロックをパスだけで再利用する |
| core の `osv.rs`・`update/{selection,execution}.rs` | 公式 JSON の読取、入力に対する完全性、公開依存とローカルの区別、勧告の正規化 | OSV の版範囲や脆弱性該当性の再実装、欠落を空集合で補う |
| core の `check.rs`・`staged/policy.rs`・`update/daily.rs` | 未検査を含めた判定、Git 停止規則、候補の採否 | 件数を深刻度とみなす、条件を満たさない候補への自動変更 |
| local の `update/build/release/review{.rs,/daily.rs}` | 候補ごとの実ロック検査、採用可能な1案の試験、実行直後の再確認 | 座標を全案で合算した疑似ロック、検証済みという自己申告、ホスト試験への切替 |
| CLI の `src/{daily,review,diagnostics,help}.rs` | 同じ判定から表示と終了コードを生成。Git と OSV の対象、残存、試験範囲を分ける | 表示専用の Go 判定、推薦をリポジトリ全体の合格と表示すること |

### 検査プロセスの契約

[公式のオフライン仕様](https://google.github.io/osv-scanner/usage/offline-mode/)と既存 Docker runner の呼び出しを基に、Mac の 2.7.1 で確認した最小構成。日常検査ではホスト上の公式 CLI を直接使う。

```text
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=<private>/db
<private>/db/osv-scalibr/{npm,crates.io}/all.zip
<absolute-osv-scanner> scan source --offline --no-resolve --all-packages
  --verbosity error --format json --config <private>/empty.toml -L <absolute-lock>
```

1. 起動時に信頼する PATH の絶対ディレクトリから公式 CLI を解決し、空・相対・対象ツリー内の候補を除外する。リンク解決後の実体も確認。OSV を使う操作に限り `--version` を確認し、対象は v2 系でこの契約を満たす版。実体の SHA-256 と版を同一実行内で固定する。版表示やハッシュだけで配布元を認証できるとは扱わない。不在・非互換なら導入手順を示して終了2。Git 専用操作は影響を受けない。
2. 利用者専用の一時領域で、読み取り検証済みの同一バイト列から DB と既知名のロックを用意する。DB は1実行・同一ハッシュにつき1コピー。ホーム、作業場所、キャッシュを分離し、環境を初期化。空の設定を明示し、リポジトリの設定、認証情報、外部解決、設定済みの除外、ダウンロード機能を引き継がない。Docker、npm、Cargo、Go ツールチェーンは検出に不要。
3. 1回にロック1件を `-L` で指定。最長120秒、標準出力16 MiB、標準エラー64 KiB を上限とし、超過・中断時は子を終了して回収。失敗時も一時領域を解放する。生の出力・パス・認証付き URL を診断や永続ログに流さない。新しい常駐キャッシュは持たない。
4. [既存の検査結果検証](../crates/core/src/update/execution.rs)を基に、終了0かつ生の勧告ゼロ、または終了1かつ生の勧告ありだけを受理する。空でない標準エラー、その他の終了、重複キー、切断、不正な groups、予期しない source・別ファイル・座標の過不足はエラー。パスは一時領域の実体と照合する。[JSON](https://google.github.io/osv-scanner/output/) の付加項目は判定用の座標に含めない。
5. **生の結果を検証してから**、元ロックの出所を照合し、公開依存だけを判定へ渡す。Cargo では生の集合にはローカルも現れ得る。チェックサム付き crates.io の全座標は必須。ローカルだけに一意に帰属できる座標の出現・省略は許し、公開分の集合に欠落・余分がないことを再確認する。両方に帰属し得る組はスキャン前に保留。ローカルしかなければ検査を開始せず公開依存なし。公開依存の経路解決には従来の全グラフを保持する。
6. 生の `Capture` と正規化した `LockScan` を区別する。生の終了1がローカル分だけであれば、公開依存の勧告は0件になり得る。この組み合わせも必ず回帰試験に含める。生の終了値を再計算して証拠を捏造しない。`review` の最終評価でも同じ出所規則を使う。既存の署名検証・過去の証拠再生が依存する生の照合契約は変更しない。

### 移行時の注意点

- `setup`・`check`・`review`・`scan-lock`・`review-update` の本番の `native::` 呼び出しをすべて置き換える。特に `WorkspaceRunner::scan` のキャッシュ不一致時と `versions`、`scan_lockfile`、`profile::register` を忘れない。ZIP の構造・サイズ・CRC・破損検証は維持する。内蔵 Matcher と ranges を本番の検出経路から外す。古い実装の一括削除や証拠の作り直しは行わない。
- 自動管理と手動登録の確認用勧告は npm の lodash 4.17.15（GHSA-35jh-r3h4-6jhm）、Cargo の time 0.1.44（RUSTSEC-2020-0071）。既知の正常な検証用ロックを別に検査し、同一実行の同一 DB・検査器では一度だけ確認する。実プロジェクトの結果に混入させない。明示入力の小型 ZIP の扱いは従来契約を守る。
- `Profile::decode` は再エンコードのバイト一致を要求する。旧設定1〜3（3の `scanner=native` を含む）を元の形式で検証し、DB 固定値と時刻のみ引き継ぐ。読取では書き換えない。設定保存が必要な明示的な setup の成功時のみ新形式4（`scanner=osv-scanner`）で一括保存。旧版では新形式を読めない点を移行手順に記す。未知キー、書換え競合、リンク差し替えの拒否を維持する。
- `PreparedScan` と `WorkspaceRunner` の再利用キーは種類、ロック・DB・検査器の SHA-256、版、検査条件。候補は順位順に照合し、試験対象が確定した時点で後続を打ち切れる。検査していない候補は成功に数えない。既存の `native::report` による全案の座標の合算、`as_capture` による疑似出力生成は日常経路で使わない。
- 実行ファイルの追加により `tools/dist/osv-concierge.rb.in`、導入案内、ヘルプとテストの「追加依存なし」「内蔵検査器」の前提が変わる。公式 CLI は利用者環境の外部依存として扱う。バイナリの同梱や自動取得はしない。

## 既存の運用経路と互換性

既存の証拠・監視コマンドは従来の実行範囲を保つ。

## 配布の境界

配布者だけが使う [tools/dist](../tools/dist/) は workspace メンバーだが、CLI と内部ライブラリは依存しない。`cargo build` の既定対象からも外している。利用者の設定や Docker に触れずに、[未公開の Homebrew 配布物](homebrew.md)を生成する。

| 責務 | 場所 |
|---|---|
| ホスト用 CLI のビルド、バージョン・パス確認 | `tools/dist/src/build.rs` |
| Cargo の依存関係と Rust 標準ライブラリの表記 | `tools/dist/src/notices.rs` |
| 許可した4ファイルだけを格納する tar.gz | `tools/dist/src/archive.rs` |
| Homebrew 用定義と自己完結した Git bundle | `tools/dist/src/tap.rs` と `tools/dist/osv-concierge.rb.in` |

利用者が `setup` を実行した時点で、必要な種類の DB だけを準備する。Formula はインストール時に検査やフック登録を開始しない。

## 日常の更新判断で扱う外部形式

自動提案は [npm のキャッシュ](https://docs.npmjs.com/cli/v11/commands/npm-cache/) の `index-v5`・`content-v2` と、[Cargo home](https://doc.rust-lang.org/cargo/guide/cargo-home.html) の crates.io sparse キャッシュ v3 を読む。どちらも内部形式に依存する。読めない版や見つからない候補があるときは理由を残し、レジストリの検索やプロジェクトのコマンドで補わない。対応形式を増やすときは読み取りの上限、破損、シンボリックリンク、実キャッシュとの照合を確認する。

試験の既定イメージは [Docker の配布 digest](https://docs.docker.com/reference/cli/docker/image/pull/#pull-an-image-by-digest-immutable-identifier) を固定し、実行時のローカル ID を記録する。Cargo の依存解決はコンテナ内の [`cargo test --frozen`](https://doc.rust-lang.org/cargo/commands/cargo-test.html#manifest-options) でも確認する。イメージの更新は新しい配布 digest、ローカル ID への解決、両版の試験を確認した上で行う。

## 変更箇所を探す

日常の動線は [main.rs](../src/main.rs) → [daily.rs](../src/daily.rs) から始まる。[help.rs](../src/help.rs) は副作用のある処理より先に引数を受け取り、[構文一覧](../src/commands.txt) から用途別・個別の案内を出す。既存の自動化の入口は [commands.rs](../src/commands.rs)。通常の検査を高度な運用の設定に依存させない。

次の表のcoreとlocalは各クレートの `src/` を指す。親の `機能名.rs` が入口で、同名ディレクトリに内部の実装がある。

| コマンド | 入口から辿るファイル | 守る契約 |
|---|---|---|
| 引数なし・`check` | CLI `daily.rs` → local `update/check.rs` → core `check.rs`、`update/execution.rs`、`update/graph/origins.rs` → CLI `daily/display.rs` | 読み込んだ同一のバイト列で依存一覧と検査結果を照合。Git は別判定。グラフ復元に失敗しても勧告を残す |
| `setup` | local `update/profile/automatic.rs` → `profile/download.rs` → core `check/freshness.rs` → local `update/scanner.rs`・`profile.rs` → 通常検査 | 初回は対象の確定後に取得し、確認用ロックとプロジェクトのロックを個別に照合。全対象の成功後に固定。手動 ZIP 登録は確認用ロックのみ |
| `scan-lock` と共通の照合 | local `update/scanner.rs` → core `LockInventory::verify_public` | ZIP の構造確認と勧告の検出を分担。公式 CLI の出力とロックの座標を照合 |
| `diff` | CLI `json.rs` → core `osv.rs` | 全部品の集合差。検出座標が消えても配備の判定に使わない |
| `replay` | core `replay.rs` → `replay/history.rs` | 候補の適格性と配備履歴を分離。履歴は入力時刻だけで再現 |
| `replay --ecs` | CLI `json.rs` → core `ecs.rs` と `ecs/{input,service,tasks}.rs` → `replay.rs` | [保存済みECS応答](ecs-replay.md)を観測に変換。対象と取得範囲を検証し、確認済みの旧版を残す |
| `assemble` | local `evidence.rs` → core `assemble.rs` と `assemble/input.rs` → `replay.rs` | 同じバイト列のハッシュとJSONを確認。再生可能と確認してから出力 |
| `git-diff` | local `git.rs` → core `staged.rs` と `npm_lock.rs` | HEADとindexのblobだけを比較。生の取得先やintegrityを表示しない |
| `pre-commit` | 同じ差分 → core `staged/policy.rs` → CLI `diagnostics.rs` | 全件判定を続け、表示だけを打ち切る。検査不能時は停止 |
| `hook install` | local `git/install.rs` と `git/command.rs` | 既存フックやカスタム設定を保護。検査から設置を呼ばない |
| `validate-update` | local `update.rs` → core `update/plan.rs`、`selection.rs`、`update.rs`、`execution.rs` | 同じDBで再検査し、適格な候補だけを試験。推薦までで入力を更新しない |
| `build-proof` | local `update/build.rs` と `build/{oci,layer,verify}.rs` が core `update/{proof,installed}.rs` の契約を実装 | 検証直後の候補と基準版からイメージを作成。完成品の再試験と保存内容の検証を経て証拠を発行 |
| `keygen` と `verify-proof` | local `update/build/signature.rs` と `build.rs` | 鍵は証拠の外から指定する。署名とビルドごとのハッシュを確認し、両アーカイブを照合 |
| `build-proof --dockerfile` | local `update/build/{dockerfile,oci,tree}.rs` と `runner.rs` | 入力を固定し、ローカルのOCIベースをBuildxに渡す。WORKDIRのソース・導入依存を検証してから署名 |
| `plan-remediation` | core `update/automatic.rs` → local `update/build/release/catalog.rs` | 入力外に検査済み候補を出力。署名鍵と配備先を受け取らない |
| `review` | CLI `src/review.rs` → local `update/build/release/review/daily.rs` → core `update/daily.rs` | core は順位・候補の差分・検出の比較を担当。local の `review/{cargo,npm}.rs` はキャッシュを読み、メモリ上で候補を生成。`profile/engine/image.rs` は固定 digest をローカル ID に解決 |
| `review-update` と `review` の試験 | local `update/build/release/review.rs` → core `update/remediation.rs`、local `update/runner/{review_sandbox,rust_review,npm_review}.rs` | テストに限りローカル Docker を使う。TCP と外部通信遮断の確認は runner。基準と候補の作業領域は独立。ソース、プローブ、ロックに対応する依存をまとめて入力ハッシュに含める |
| `build-remediation` | core `update/{plan,selection,execution,remediation}.rs` → local `update/build/release/{remediation,npm,host}.rs` | 基準版と推薦版の検査・生成物・起動試験・再検査を同じ署名に束ねる |
| `verify-remediation` と `trace-remediation` | local `update/build/release/remediation.rs` → core `update/remediation.rs`、`ecs.rs`、`replay/history.rs` | 署名、両lockfile・OSV出力、両OCIを検証した後で履歴を判定 |
| `trace-ecs` | local `update/build/verify.rs` と core `update/proof.rs`、`ecs.rs` | 別に記録したハッシュと保存済みのOCIを照合し、既存のECS再生に渡す。Docker不要 |

日常検査の ZIP は `zip` のバージョンを固定し、既存の `flate2` の Rust バックエンドで展開する。展開先はメモリだけ。ZIP64 に対応し、1件ずつメタデータと本文を読む。ファイル名、重複、ヘッダーと実体の境界、CRC、不正な JSON、対象の判定不能はエラーとする。上限は圧縮時384 MiB、50万件、展開後1件8 MiB・合計1 GiB。ライブラリの反復 API は unstable のため更新時は破損試験と公式2種の ZIP で再検証する。

共有する処理は用途が一致するときに限る。例えば、`assemble` と `validate-update` はlocalの `files.rs` で通常ファイルの検証と上限付き読み取りを共有し、合計容量の管理は各呼び出し元に残す。両者のdigestの意味も異なる。lockfileのハッシュを配備イメージのdigestとして再生に渡してはいけない。

## 実行順と権限の分離

[更新検証](update-validation.md)では、同じ計画を毎回同じ順に評価できるようにした。

1. localが入力を読み、coreの `ValidatedPlan::parse` で候補ファイル名を検証する。`prepare` が指定された読み取り関数で候補を取り込み、重複を除いて最大3件を選ぶ。
2. localがソースのスナップショットと固定イメージを持つ `LocalRunner` を用意する。アーカイブは `update/bundle.rs`、Dockerの制約とタイムアウトは `update/runner.rs` に閉じる。
3. coreの `Prepared::evaluate` が [Runner](../crates/core/src/update/execution.rs) を通じて検査と試験を要求する。検査に渡すのはDBとlockfileだけ。外部処理から受け取るのは終了状態、取得した出力、試験入力のハッシュ。検査範囲の不足や失敗を評価し、推薦を決めるのはcore。
4. CLIが判定をJSONと終了コードに変換する。試験ログのハッシュは各実行の記録。再実行の比較では入力のハッシュ、検査結果、試験結果、除外理由、推薦を確認する。

[ビルド証拠](build-proof.md)の発行では `Prepared::for_build` から受け取った入力だけを使う。coreが候補の選択と証拠の整合性を管理し、localがOCIの生成・検査、完成イメージの試験、時計とファイルの操作を担当する。保存済みの推薦JSONからビルド入力を復元する経路は設けない。

[署名付きビルド](signed-build.md)も同じ判定規則を使う。localが署名検証で得た公開鍵の識別子をcoreに渡し、coreが証拠の署名者と照合する。`verify-proof` と `trace-ecs` は同じ読込と実体検証を通る。秘密鍵の処理はlocalに閉じ、検証用コンテナやBuildxに渡さない。

Unixのlocalだけに、Ed25519の署名検証用に `ed25519-dalek`、OS乱数用に `getrandom`、シードの一時バッファ消去用に `zeroize`、圧縮レイヤーの上限付き展開用に `flate2` のRustバックエンドを追加した。coreの直接依存は維持する。

## 生成物の署名と配備照合

[生成物の証拠](release.md)は単一リリースが対象。coreの `release.rs` にschema 2の検証と一致判定を置く。`ecs::observations` は更新案の再生と共通で、対象と取得範囲の解釈を統一する。勧告の履歴は引き続き `replay/history.rs` だけが判定する。

localの `update/build/release.rs` が処理を組み立てる。同名ディレクトリの `files.rs` はスナップショット、`host.rs` は隔離した検証とビルド、`runtime.rs` はNodeランタイムの抽出と実起動、`image.rs` は生成物の許可範囲とOCI再構成を担当する。既存の署名とOCI実装を共有し、生成物に存在しないlockfileやOSV検査結果を補わない。

## 機能を増やすとき

- 同じ権限で完結する変更は既存の機能内に置く。判定、取得、表示で変更理由が分かれたら分割する。内部実装は非公開を基本とし、親から必要なものだけを公開する。
- 保存済みECS応答と同様に、新しい配備先の取得範囲と観測の完全性を判断する変換はcoreに置く。既存の `replay/history.rs` を状態遷移の唯一の実装として使う。ファイルを開く処理は外側に保つ。将来の認証付き収集は権限と依存が増えるため、その時点で独立クレートを検討する。
- 直接依存やクレートの追加は [tests/architecture.rs](../tests/architecture.rs) で検出する。追加する理由と境界への影響を確認してから許可リストを更新する。検査対象は通常・ビルド用の直接依存とローカルパスのテスト依存。推移依存や関数の意味はレビュー対象として残る。
- 判定の例は [coreのテスト](../crates/core/tests/)、終了コードと実際のGit・ファイル操作は [CLI結合テスト](../tests/) に追加する。共有の入力は `tests/fixtures/`、利用者が試す例は `examples/`。実Dockerは明示実行に限定する。

[標準検証手順](../CONTRIBUTING.md#変更を確認する) を参照。

## 修正候補と生成物を結ぶ経路

[統合手順](remediation.md)のschema 3は、2件のschema 2相当の生成物記録と1件の候補評価を一括署名する。単独で発行済みの証拠を後から組み合わせる経路は持たない。coreの `update/remediation.rs` は既存の `Prepared::for_build` で選んだ直後の入力を `Builder` へ渡す。署名前と再読込時に、同じ `Proof::open` が両版のOSV出力とlockfileから再生条件を復元する。履歴は `ecs::replay_case` へ渡す。

localの `update/build/release/remediation.rs` がホストの入力と一時作業場所、固定ランナー、出力先を管理する。生成物をOCIに収める処理は単一リリースと共通の `Packager` を使う。新しい直接依存はCargo.lockのTOML構文を扱うcoreの `toml`（parseとserde）、SHA-512のSRI表記を扱うlocalの `base64`。どちらもMITまたはApache-2.0。暗号処理は既存のsha2とed25519-dalekに集約する。

## 複数依存の自動生成

[自動モード](automatic.md)は入力schema 2と証拠schema 4を使う。coreの `update/automatic.rs` がOSV座標の集約、バージョンの順位、組み合わせの探索、記録の整合性を担当する。`selection.rs` は対象全件が進み、その他のlockfile内容が一致することを要求する。生成した候補は既存の `Prepared` 経由で比較する。プレビューとして保存したファイルを署名処理へ入力する経路は持たない。

localの `catalog.rs` が `Generator` の権限を具体化する。npmは保存したレジストリ応答とtgz、Cargoはローカルキャッシュと隔離したCargoプロセスを使用する。`npm.rs` は全対象をまとめて差し替え、その他の依存のハッシュを固定する。`host.rs` は全対象のstandalone出力またはLinux依存ツリーを確認する。

全対象が同じ修正前後のイメージを共有し、基準版は全件該当、推薦版は全件解消を必須とする。検証時に各勧告で既存のreplay適格性を再計算する。対象ごとに異なるイメージを認めないため、観測履歴の状態遷移を共有できる。片方だけを修正した別イメージは未確認として扱う。

## 依存グラフ比較

[graphモード](graph.md)は入力schema 3と証拠schema 5を使う。coreの `update/graph/model.rs` がlockfileのノードと辺を復元し、`graph.rs` が全差分を判定する。npmのGit検査と同じ `npm_lock::PackageChange` と `staged::policy` を使う。Cargoのsourceとchecksumは同じ規則への変換に閉じ込める。Gitプロセスやindexへのアクセスは不要。

`graph/search.rs` は探索上限、OSVとの比較、順位、証拠の再照合を担当する。`graph/npm.rs` の解決器は保存済みメタデータを関数引数から受け取る。localの `update/build/release/graph.rs` はキャッシュとアーカイブを読み、Cargo解決を `host.rs` に委譲する。比較時は候補群で変更するパッケージの和集合を使い、追加と削除も基準版と同じ条件で扱う。署名、イメージ照合、配備状態の遷移は従来経路を共有する。

## 完成品の実行記録

[実行時検査](runtime.md)ではplan schema 4がグラフ探索と同じ経路を選ぶ。実行環境へのアクセスはlocalの `update/build/release/` 配下に置く。`host.rs` がRustの計測設定を明示したビルドを行い、`probe.rs` は `runtime.rs` の完成品試験から計測データを回収する。`probe/v8.rs` と `probe/llvm.rs` が版とファイルを特定する。`probe/elf.rs` は外部ツールを起動せず、保存済みELFの計測セクションを確認する。

coreの `update/runtime.rs` はファイル別の記録から収録と実行を別々に判定する。`update/remediation.rs` が基準版と採用版を証拠schema 6にまとめ、発行時と読込時に同じ規則で照合する。配備時点の計測結果への対応は `ecs::observations` から算出し、解消判定は従来のreplayに任せる。現時点での未観測を理由に対象や勧告を減らす経路は持たない。

## 署名後の再検査

[再検査](rescan.md)は発行済みの証拠を読み取り専用に保つ。`local/update/build/release/rescan.rs` は既存の署名・OCI検証を通し、元のランナーでDBごとに両版をスキャンする。DBと実行結果は同じ呼び出し内で再利用する。スキャン対象は署名に結び付いたlockfileで、ビルダーやアプリを起動する経路を持たない。

- coreの `update/rescan.rs` が入力順、時刻、lockfileの全依存と検査結果の一致を確認する。DBごとの検出差分と、同じイメージ・名前・版の実行記録を関連付ける。ECS応答は既存の `ecs::observations` で検証する。
- `update/rescan/lifecycle.rs` が配備上の勧告の状態を保持する。DBの変化と配備の変化には異なる証拠が必要になるため、単一DBを前提とする既存のreplayから独立させた。過去のレポートから状態を復元せず、各回の入力から再計算する。
- 候補生成を指定した場合だけ、localは署名済みソースと一致する入力から当該配備版を復元し、coreの `graph::generate` に渡す。検出と候補の生成可否は別々に返す。生成したファイルを証拠やソースに混ぜない。

## 署名済みDBと再検査履歴

[操作と信頼境界](signed-history.md)を参照。CLIの `src/ledger.rs` は引数、標準出力と終了コードを担当する。coreの `update/rescan/ledger.rs` はDBと履歴それぞれの連番、前後のハッシュ、有効時刻、時系列と内容の整合性を検証する。判定状態を所有するMonitorが、直前の検出集合、過去の検出集合、解消履歴と最終観測時刻をCheckpointに移す。未署名の過去レポートから状態を取り込む経路はない。

localの `update/build/release/ledger/` はDBの取り込みと履歴の保存を分ける。`database.rs` は承認済みZIPのバイト列を署名済みメタデータと照合する。`journal.rs` は過去の全区間を認証後、最新のCheckpointだけを再検査に渡す。従来コマンドとスキャン・候補生成処理を共有する。新たな署名はビルド証拠と別のドメインを用い、連番ディレクトリの排他的作成で同じ位置への二重書き込みを防ぐ。入力の収集や外部ハッシュの管理はこの層の外に置く。

## ローカル定期実行と差分通知

[watchの手順と復旧](watch.md)を参照。時計と待機はCLIの `src/watch.rs` に置き、coreの `update/rescan/watch.rs` が設定の厳密な読込、実行期限、通知差分を決定する。履歴の再検査とDB更新は既存の署名処理を共有する。`Prepared` は検証・署名を済ませた未公開のファイル群。通常の単発操作ではそのまま追記し、監視中は次の手順で公開する。

1. localの `update/build/release/ledger/watch.rs` が外部保管先を排他ロックし、署名済みの記録とDB・履歴の両方を照合する。
2. 単一ファイルでは `watch/tick.rs` が1件、キューでは `watch/inbox.rs` が連続した最大64件を1区間として準備する。前回の最終観測から順に各観測の差分を取る。
3. `watch/storage.rs` がストアの隣に準備した内容を同期し、ファイルごとのハッシュと次の両ハッシュ、通知のハッシュを履歴鍵で署名する。署名の識別子は履歴区間と分ける。外部保管先のpendingが復旧の起点になる。
4. 準備した区間を番号順に公開し、再検証後にpendingをrecords配下へ移す。最後の移動で外部ハッシュと通知を同時に確定する。ストアと外部保管先をまたぐ一括のrenameは使わない。

## 観測の順序とプロジェクトの分離

[連番キューと一括監視](queue.md)の責務を次のように分ける。

- core の `update/rescan/queue.rs` は受付順のハッシュ連鎖を検証し、送信元の連番で並べた処理可能な範囲を決める。`ledger.rs` が区間をまたぐ連番と観測時刻を検証する。同一の評価時刻を使えるのはキュー用の署名区間だけ。履歴の手動入力は従来どおり。
- local の `ledger/watch/inbox.rs` が受け付けた原本を同期し、署名付きのディレクトリを排他的に公開する。受付ロックと再検査ロックを分ける。検査開始時に読んだ範囲だけを確定し、後から届いた分は次回の対象になる。`journal.rs` が監視時に各区間の観測ハッシュを受付記録と照合する。処理済み連番は履歴の末尾、DBの末尾、受付の末尾、通知と同じ署名済み記録で確定する。
- core の `fleet.rs` は一括設定を検証する。CLI の `src/fleet.rs` は各プロジェクトを独立した周期で起動し、処理結果を集約する。local の `update/fleet.rs` が書き込み先の重なりを点検し、自身の単体コマンドを子プロセスとして呼ぶ。`runner.rs` はそのグループの期限と出力量を制限する。グループ作成は一括監視の起動時のみ。検査用Dockerクライアントはそのグループを継承する。プロジェクトの間で共通の確定点は作らない。

## 収集・転送・監視の停止判定

[運用と判定表](delivery.md)を参照。schema 3で収集鍵を追加し、既存の設定ハッシュに収集公開鍵も含める。schema 1・2は元のハッシュ計算を維持する。

| 責務 | 実装 | 境界 |
|---|---|---|
| 送信予定と停止の判定 | core の `update/rescan/delivery.rs` | 予定が増えた時刻、原本の連番、受信と確定の位置を検証し、警告と復旧を判定する。予定番号の大きさに比例する領域は確保しない |
| 収集側の控え | local の `ledger/watch/delivery/source.rs` | 専用鍵で予定とハートビートを署名し、原本があれば同時に公開する。開始時のみ受信側のサービスと時刻下限を取り込む |
| 転送 | local の `ledger/watch/delivery.rs` | 両側の記録を検証し、未受信の原本だけを既存inboxへ渡す。受信ロックの間だけ直列化する。転送は生存報告を更新しない |
| 独立した見守り | local の `ledger/watch/delivery/guard.rs` | 監視の排他ロックを取らず、確定した記録だけを読む。収集末尾と監視末尾、判定と差分を監視鍵で独立の署名ドメインに記録する |
| 一括処理 | CLI の `src/fleet.rs` と local の `update/fleet.rs` | 転送・監視・見守りを独立した実行単位に分ける。保管先の競合検出にoutboxも含める |

通常の監視・転送では原本を整理しない。再送は収集原本と受付記録の比較で決定し、署名済みの未確定処理を受領確認には使わない。見守りの署名済み記録が次回の差分基準になる。異なるストアを同時に固定する分散トランザクションは持たないため、実行中に進んだ処理は次の照合で反映される。見守りの末尾は独立保管して `verify-delivery` で照合できる。

## 署名付きチェックポイントと世代

[操作・復旧手順](archive.md)を参照。監視設定schema 1〜3を共用し、受領記録に任意の `archive_head` を追加する。既存の記録は変更しない。記録鍵、DB鍵、収集鍵をまたいで署名検証を代替しない。

| 責務 | 所有する場所 | 契約 |
|---|---|---|
| 世代の形式 | core の `update/rescan/archive.rs` | 6系列の順序と区間、世代番号、前世代への参照、件数と展開量の制限 |
| 検証・世代作成 | local の `ledger/watch/archive.rs` | 監視・受付・収集・見守りを排他し、通常の履歴検証を再利用する。未確定処理は復旧を先に行う |
| 検証済み署名の参照 | 同 `archive/catalog.rs` | 設定と公開鍵の一致、チェックポイント署名と連鎖、索引と圧縮内容を確認する。系列と連番で索引を引き、署名を含む原本と照合する |
| 格納形式 | 同 `archive/codec.rs` | 既存のRust版flate2で圧縮する。展開先は署名済みの範囲と固定名から組み立て、入力にパスを許さない |
| 容量・保管期間 | core の `update/rescan/archive/policy.rs`、local の `archive/policy.rs` | ポリシーの判定、署名済み時刻、稼働側の確定と媒体同期の区間を分ける |
| 別媒体の複製 | local の `archive/policy/media.rs` | マウント境界と署名付き媒体識別を検査し、ディレクトリ記述子で複製・公開する |
| 監視側の退避 | 同 `archive/tier.rs`、`archive/tier/reader.rs` | 検証した複製と署名済み範囲を固定し、古い本体だけ整理する。受領・DB・再検査の検証器が同じ連番で圧縮世代の本体を読む |
| 復元 | 同 `archive/restore.rs` | 最新ハッシュと選択世代の対応を確認し、一時領域に展開、全署名と末尾を検証後に新規ディレクトリとして公開する |

`history-check` と通常の監視は同じ検証器を使う。収集単独の操作はANCHORに依存しない。監視の各操作は従来どおり対象の系列だけを読む。全系列を調べる入口は `history-check`。署名付き世代はアーカイブと差分検証の根拠であり、未封入の末尾を固定する役割は引き続き受領記録・見守り記録と独立保管する各ハッシュが持つ。

## 収集原本と容量監視

[保管契約と運用手順](collector-storage.md)。schema 3 の収集側は監視ストアの有無に依存しない。監視鍵の署名を収集鍵の代替として扱わない。

| 責務 | 変更先 |
|---|---|
| 世代の連続性、退避境界、容量の判定 | core の `update/rescan/delivery/{checkpoint,space}.rs` |
| 収集・一括受付・再送・監視履歴への記録 | local の `ledger/watch/delivery/source.rs` |
| グループ単位の取り込み・ペース制御・同じ入力からの再開 | 同 `source/ingest.rs` |
| 署名済み圧縮データと追加分の照合 | 同 `source/pack.rs` |
| 別保存先への複製、復元、明示的な重複原本の整理 | 同 `source/retire.rs` |
| 保存先の計測、署名付きの履歴、状態変化通知 | 同 `space.rs`、`guard.rs` |
| 引数と操作の区別 | `src/watch.rs` |

圧縮済みの範囲と生の追加分は同じ `Source::accept` に通す。連番で並べた論理的な記録を転送、見守り、監視世代作成から共用する。監視用アーカイブは収集の格納方式に依存せず、従来の6系列で復元できる。退避処理は、別の複製と稼働側の検証、退避境界の署名と永続化、該当する原本の一致確認、整理、再検証の順。途中で停止しても同じ境界で再開する。
