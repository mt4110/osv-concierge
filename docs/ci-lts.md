# 回帰試験と本体の LTS 更新

**現在は正式 LTS の配信前です。** ソース版と従来の Homebrew 版に定期通信は加わりません。既存の RC も更新対象外です。LTS は本体の長期保守系列を指します。保守期間と対象版は正式な採用時に公表し、検査器・DB の期限とは区別します。

## 利用者向け

正式 LTS の提供開始後、専用のインストールを選ぶと、ログイン中のユーザー権限で原則毎日、本体の新しい LTS を確認して切り替えます。検査や Git フックでは更新処理を起動しません。対象は Apple Silicon Mac と GNU/Linux x86_64 です。既存の本体、設定、Git フック、検査器、DB、プロジェクトの依存は書き換えません。

初回は信頼済みのソース、Rust、Git、システムリンカー、OpenSSH の署名検証に対応する `/usr/bin/ssh-keygen` と `/usr/bin/curl` が必要です。macOS では launchd、Linux では systemd のユーザータイマーを使います。ホームパスは英数字と `/._-` に対応します。

```sh
# 正式 LTS の配信開始後、検証したソースのルートで一度だけ実行
cargo fetch --locked
bash tools/dist/install-lts.sh --enable
```

初回の取得に成功したら次の専用パスを使います。PATH や Homebrew のリンクは自動変更しません。

```sh
"$HOME/.local/share/osv-concierge-lts/bin/osv-concierge" --version
```

更新時は GitHub Releases の Latest にある対象 OS 用の承認と署名を取得し、新しい版だけを固定のリポジトリからダウンロードします。配信先に IP アドレス、対象 OS と CPU、取得する版が伝わります。検査対象や結果を送信する処理はありません。承認の有効期間は最長30日です。期限切れ、署名不一致、同一版の差し替え、巻き戻し、通信障害、起動確認失敗では切り替えません。既存版は動き続けます。承認の有効期限は製品のサポート期限とは別です。

- 再試行するには `"$HOME/.local/share/osv-concierge-lts/update-lts"` を実行します。配信前や初回の失敗時には専用の本体はまだありません。
- macOS では専用フォルダの `update.log`、Linux では `journalctl --user -u osv-concierge-lts.service` を確認してください。
- 一時停止は macOS では `launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/jp.mt4110.osv-concierge-lts.plist"`（次回ログインまで）、Linux では `systemctl --user disable --now osv-concierge-lts.timer` です。
- 更新補助プログラムと信頼鍵の交代は手動です。以前の世代は残します。ユーザー領域や時計そのものの改ざんは防げません。

## メンテナー向け

[ワークフロー](../.github/workflows/ci.yml) は GitHub ホストの macOS arm64 と Ubuntu x86_64 で実行します。トークンは読み取り専用、チェックアウト後の資格情報保存なし。PR は fork でも `pull_request` を使います。独自の秘密鍵、書き込みトークン、共有キャッシュは使いません。

1. PR と main で署名タグの受入・拒否、整形、Clippy、LTS 更新の試験、タイマー設定の検証、通常の回帰試験とネイティブ配布物の起動を確認します。実 DB などが必要な ignored 試験は別途実施します。Rust と検査用 OSV-Scanner の固定版は管理者が確認して更新します。Cargo と Actions の依存更新は週ごとの Dependabot PR で確認します。
2. `vX.Y.Z` または `vX.Y.Z-rc.N` のタグ push 時に実行します。過去版を再作成するときは Actions の「Regression and signed builds」で main を選び、署名済みタグ名を入力します。タグにワークフローがない既存 RC にはこの手順を使います。
3. main の [許可鍵](../tools/ci/allowed_signers) で注釈付きタグの SSH 署名を確認します。内部のタグ名、対象コミット、main の祖先であること、Cargo の版を照合し、タグのソースで通常試験と配布物の起動確認を行います。鍵の指紋は `SHA256:i9id47kAF+P8PHfopi0n1u7sopVYscp94HVYXONPlk8` です。初回の信頼は別経路で確認してください。
4. 各環境で成功したアーカイブと SHA256SUMS を Actions に7日保管します。公開リポジトリの Actions 成果物は閲覧者が取得できるため、非公開資材は置きません。両環境の成功、レビュー完了、署名タグのコミットと配布内容を確認してから採否を判断します。ワークフローにリリース作成権限はありません。
5. 正式版形式のタグのときだけ、未署名の `lts-<target>.txt` も生成します。LTS として承認する場合に限り、端末上でタグと対象コミット、版、CPU、アーカイブの SHA-256、承認開始・終了時刻を独立に照合し、専用名前空間 `osv-concierge-lts` で許可鍵による SSH 署名を付けます。CI が作ったファイルを無検証で署名しないでください。署名対象は改行込みで次の1行です。

```text
lts-v1 VERSION TARGET COMMIT_SHA ARCHIVE_SHA256 NOT_BEFORE_UNIX EXPIRES_UNIX
```

承認後に限り、同じ版の正式 Release（Latest）に `lts-<target>.txt`、同名に `.sig` を付けた署名、`osv-concierge-<version>-<target>.tar.gz` を揃える運用です。承認を継続する場合は期限内に再審査します。署名者は配布物に責任を持ちます。タグ署名だけではビルドされたバイナリの真正性は証明できません。

**English** — Opt-in daily LTS updates use a dedicated installation and separately signed, time-limited approvals. No stable LTS is available yet. CI builds candidates only and cannot publish releases.
