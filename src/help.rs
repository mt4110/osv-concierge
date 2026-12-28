//! Keep the first screen short. Derive per-command usage from the full reference.
use std::io::{self, Write};

const COMMANDS: &str = include_str!("commands.txt");
const UNKNOWN: &str = "不明なコマンドです。依存の確認は osv-concierge check [DIR]、使い方は osv-concierge --help を参照してください。";
const TOP: &str = "osv-concierge  |  npm・Cargo の依存に関する既知の勧告を調べます。

package-lock.json、npm-shrinkwrap.json、Cargo.lock のある場所で実行します。
  osv-concierge        登録済みの DB でオフライン検査（check と同じ）
  osv-concierge setup  初回・更新時に必要な公開 OSV DB を取得して検査

検査は公式 OSV-Scanner v2 を使用します。Docker は不要です。依存一覧や結果は送信せず、修正も適用しません。
手元の ZIP で始めるには osv-concierge help setup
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

const SETUP: &str = "公式 OSV-Scanner v2 が必要です。未導入の場合は https://google.github.io/osv-scanner/installation/\n公開 DB を取得して検査する場合
  osv-concierge setup  必要な npm・Cargo の OSV DB を curl 7.83 以降で取得します。
  自動取得した DB は配布元の更新から24時間たつと、次の setup で再取得します。
  --refresh  手動登録分も含め、対象を公式 DB に切り替えて再取得します。

外部から取得しない場合
  登録済みなら osv-concierge または osv-concierge setup --offline で検査します。
  初回は手元の ZIP を登録し、続けて osv-concierge を実行します。
    npm    osv-concierge setup --npm ./npm-all.zip
    Cargo  osv-concierge setup --cargo ./crates-all.zip
  ZIP は元の場所に残してください。手動登録分は鮮度不明で、通常の setup では更新しません。

検査の終了コードは check と共通です。設定先は ~/.config/osv-concierge/scan.json です。";

const HOOK: &str = "ステージ済みの npm 変更をコミット前に検査します。OSV 検査は含みません。
既存のフックは上書きしません。登録には固定の場所に置いた実行ファイルを使います。
登録せずに判定を試すには osv-concierge pre-commit [DIR] を実行してください。";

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
