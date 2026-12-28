//! Keep the first screen short. Derive per-command usage from the full reference.
use std::io::{self, Write};

const COMMANDS: &str = include_str!("commands.txt");
const UNKNOWN: &str = "不明なコマンドです。依存の確認は osv-concierge check [DIR]、使い方は osv-concierge --help を参照してください。";
const TOP: &str = "osv-concierge  |  コミット前の変更と依存更新を手元で確認します。

npm・Cargo のロックがあるフォルダで、公式 OSV-Scanner v2 を使います。
  osv-concierge check         登録済みの DB でオフライン検査（引数なしと同じ）
  osv-concierge setup         必要な公開 OSV DB を取得して検査
  osv-concierge review        検出した依存の更新案を1件だけ隔離試験
  osv-concierge pre-commit    ステージ済みの npm 差分のみ（OSV 不要）
試験版の検査器一式は一般配布前です。詳しくは osv-concierge help guard
  osv-concierge setup --guard 検査器の準備状況を確認（変更・通信なし）
  osv-concierge guard         作業中の依存・秘密情報・Dockerfile・コード・Actions
  osv-concierge guard --staged  コミット予定の npm 差分・秘密情報・Dockerfile（OSV 不要）
結果の送信・修正の適用は行いません。手元の ZIP で始めるには osv-concierge help setup
終了3は要確認です。結果の見方は osv-concierge help check
全コマンドは osv-concierge help all";

const CHECK: &str = "引数なしの osv-concierge も現在地で同じ検査を実行します。
  OSV 検査    指定ディレクトリ直下の npm・Cargo のロックファイルを
              登録済みのローカル DB と照合します。サブフォルダは探索しません。
  Git 差分    Git ルートなら、ステージ済みの npm 変更も確認します。
              OSV 検査は作業ツリー、差分検査はコミット予定の内容を使います。
  --json      自動処理向けの JSON を出力します。

終了コード  0 対応範囲で検出なし  /  2 エラー  /  3 要確認  /  4 未検査・鮮度不足
終了3でも未検査の範囲が残る場合があります。DB の準備は osv-concierge help setup";

const SETUP: &str = "試験版の検査器の準備（通信なし）
  setup --guard で準備状況を確認。署名付き一式の導入・更新は --accept を追加。
  取得元の指定は --from DIR。初回の照合方法は osv-concierge help guard

依存の勧告（公式 OSV-Scanner v2 が必要） https://google.github.io/osv-scanner/installation/
  setup は curl 7.83 以降で必要な npm・Cargo の公開 OSV DB を取得して検査します。
  自動取得分は配布元の更新から24時間で再取得。--refresh は手動分も公式 DB に切替。
  外部取得なしで登録済み DB を使うには osv-concierge または osv-concierge setup --offline
  手元の ZIP を登録する場合は次の該当行を実行し、続けて osv-concierge で検査します。
    npm    osv-concierge setup --npm ./npm-all.zip
    Cargo  osv-concierge setup --cargo ./crates-all.zip
  ZIP は元の場所に残してください。手動登録分は鮮度不明で、通常の setup では更新しません。
  設定先は ~/.config/osv-concierge/scan.json。ZIP 登録のみの終了0は未検査です。";

const HOOK: &str = "ステージ済みの npm 変更をコミット前に検査します。OSV 検査は含みません。
警告のみ・対象なしは終了0です。停止条件に該当すれば終了3、実行異常は2です。
既存のフックは上書きしません。登録には固定の場所に置いた実行ファイルを使います。
登録せずに判定を試すには osv-concierge pre-commit [DIR] を実行してください。";

const GUARD: &str =
    "guard は現在のフォルダ以下の作業ファイルを検査します。未追跡のファイルも対象です。
  Apple Silicon Mac と GNU/Linux x86_64 の試験版です。署名済み検査器一式は一般配布前です。
  Linux は /usr/bin/bwrap と非特権ユーザー名前空間が必要です。利用できない検査は保留します。
  直下の npm・Cargo ロックには公式 OSV-Scanner v2 と登録済み DB が必要です。
  guard 用の配置は Mac が Homebrew、Linux が root 所有の /usr/local/bin/osv-scanner です。
  直下の package.json・Cargo.toml に対応するロックがなければ依存は未確認です。
  秘密情報、Dockerfile、対象コード、GitHub Actions の検査不足は未確認として残します。
  依存の更新候補は案内された review を別途実行して確認します。修正は適用しません。
  --staged  Git のコミット予定分だけを検査。npm 差分・秘密情報・Dockerfile が対象、OSV 不要。
  --image-archive TAR  保存イメージの実行設定、構成・最終状態・過去の層の秘密を検査。
  OS パッケージと収録済み npm を照合するには --trivy-db TGZ --trivy-db-sha256 sha256:… を追加。
  --artifact FILE  配布前の成果物を ClamAV LTS でオフライン検査。
  --artifact-sha256 sha256:…  生成元で確認した照合値。
  --clamav-bundle DIR --clamav-trust sha256:…  署名済み一式と承認の照合値。
  --guest-inventory FILE --guest-id sha256:… --guest-signer sha256:…
  Debian VM の署名済み台帳を検査。パッケージ照合は --trivy-db と --trivy-db-sha256 が必要です。
  --nix-closure FILE --nix-closure-sha256 sha256:…  NixOS 稼働世代の保存した参照閉包を検査。
  --nix-db FILE --nix-db-sha256 sha256:…  保存したSyft・Grypeの結果または登録版の勧告DB。
  --nix-review FILE --nix-review-sha256 sha256:…  Syft・Grype の --nix-db に対応する確認記録。
  NixOS は部分検査です。候補が残らない場合も終了4です。
  --explain  各検査の詳細    --json  全項目を JSON で出力
  osv-concierge setup --guard           検査器の準備状況と期限を表示（変更なし）
  osv-concierge setup --guard --accept  署名済み一式の受入。取得元の指定は --from DIR
  初回の基準がないビルドは別経路で確認した --trust sha256:… を指定。詳細は docs/guard.md
終了 0 対象内で通過 / 2 実行異常 / 3 停止・要確認 / 4 保留
イメージ検査は単一 Linux の保存物が対象です。手動実行ではフックを登録しません。";

const REVIEW: &str = "鮮度を確認できる登録済み DB が必要です。手動登録分では保留になります。
プロジェクトのファイルは変更しません。
手元のキャッシュから互換版を探し、同じ DB で再検査します。
対象の勧告がすべて解消して新規検出のない候補を1件選びます。
基準版と候補をローカル Docker で試験します。イメージの自動取得はありません。
  --package   検出済みの依存名に絞る（既定は勧告数順）
  --kind      npm と Cargo の両方がある場合に next または rust を指定
  --test      npm スクリプト名。既定は test → verify → typecheck → build の順で最初の1つ
  --npm-cache npm の保存先。既定は npm_config_cache、NPM_CONFIG_CACHE、~/.npm の順
  Cargo       $CARGO_HOME/registry（既定 ~/.cargo/registry）の索引とアーカイブを使用
  準備        基準版・候補版と Linux 用の依存を手元に揃えてください。
  --test-image 既定の固定イメージの代わりに信頼済みローカル ID を使う
  --socket / --start   接続先を指定、または desktop / colima:NAME を明示起動
  --json      比較・試験結果の全件を表示
推薦は選んだ依存1件の判断です。他の勧告が残ることがあります。
終了コード  0 推薦または検出なし  /  2 入力・実行エラー  /  4 保留";

const REVIEW_UPDATE: &str = "更新候補を再検査し、基準版と候補でテストします。自動適用はしません。
DIR には検証用の入力をまとめます。DB はホスト上の公式 OSV-Scanner で照合します。
  Docker は隔離テストに使います。旧 Rust 構文にはホスト隔離の経路もあります。
  --test-image  Node.js または Rust を含むローカルイメージの完全な sha256 ID
  --socket      Unix ソケットの絶対パス。省略時は稼働中のローカル環境を検出
  --start       desktop または colima:NAME を明示的に起動（--socket と併用不可）
  共通    source/ に基準版、plan.json に対象パッケージ・勧告・候補ファイル名
  next    npm-osv.zip と候補の package-lock.json（例 candidate.json）
          --npm-cache に保存済みの npm キャッシュを指定。既定のスクリプトは test
  rust    crates.io-osv.zip と候補の Cargo.lock（例 candidate.lock）
          既定では全ターゲットを試験。--test で個別の統合テストを指定

終了コード  0 推薦  /  2 エラー  /  4 保留
入力例と試験範囲は docs/daily-use.md にあります。";

fn syntax(command: &str) -> String {
    COMMANDS
        .lines()
        .filter(|line| {
            line.starts_with("osv-concierge ")
                && line.split_ascii_whitespace().nth(1) == Some(command)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn invalid(args: &[String]) -> String {
    let Some(command) = args.first() else {
        return TOP.to_owned();
    };
    let usage = syntax(command);
    if usage.is_empty() {
        UNKNOWN.into()
    } else {
        format!("引数を確認してください。\n{usage}\n詳しくは osv-concierge help {command}")
    }
}

pub(super) fn show(args: &[String]) -> Result<bool, String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Ok(false);
    };
    let flag = |s: &String| s == "-h" || s == "--help";
    let topic = if command == "help" {
        match &args[1..] {
            [] => "help",
            [name] if flag(name) => "help",
            [name] => name,
            [name, sub] if name == "hook" && sub == "install" => name,
            _ => return Err(invalid(args)),
        }
    } else if flag(&args[0]) {
        "help"
    } else if args.iter().any(flag) {
        command
    } else {
        return Ok(false);
    };

    let text = match topic {
        "help" => TOP.to_owned(),
        "all" => COMMANDS.trim_end().to_owned(),
        _ => {
            let usage = syntax(topic);
            if usage.is_empty() {
                return Err(UNKNOWN.into());
            }
            let details = match topic {
                "check" => CHECK,
                "setup" => SETUP,
                "hook" | "pre-commit" => HOOK,
                "guard" => GUARD,
                "review" => REVIEW,
                "review-update" => REVIEW_UPDATE,
                _ => "",
            };
            if details.is_empty() {
                usage
            } else {
                format!("{usage}\n\n{details}")
            }
        }
    };
    writeln!(io::stdout().lock(), "{text}").map_err(|error| error.to_string())?;
    Ok(true)
}
