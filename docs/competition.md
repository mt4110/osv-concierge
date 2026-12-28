# 無償OSSの競合調査と選定

調査日 2026-12-24。当時の比較記録です。現行の対応範囲は [README](../README.md#対応範囲) を参照してください。対象は個人開発者と、開発から本番保守まで兼任する小規模チーム。非公開リポジトリ、アカウント登録不要、外部への部品一覧送信なしでも価値が残ることを重視する。

**一番近い総合型はDevGuard。更新前後はWarden、本番の履歴はOrteliusが強い。** この三つと同じ機能を列挙するだけでは選ぶ理由が弱い。狙いは、検査と試験を通った複数候補のうちどれが実際に全台へ届いたか、後から手元で再判定できること。

## 比較の読み方

公式リポジトリ、機能文書、ライセンスを調べた。ホスト版とセルフホスト、リリース版と開発ブランチを可能な範囲で区別した。比較製品で実機試験はしていない。OSS欄はソフトウェア利用料なしで導入できるソースがあるという意味で、クラウド、CI、DB、再配布権まで一律に無償とは判断していない。

- A は依存コードの初回実行前にリスクを調べる。
- B はコード・依存・秘密・構成等のうち複数領域の検査をまとめる。
- C は更新・修正の提案または適用を扱う。
- D は更新を実際のプロジェクトテストにかける。
- E は配備先のコンポーネントまたは稼働実体を対応付ける。
- F は複数候補の比較から、全台反映、観測欠落、旧版再登場までアカウント不要のローカルCLIで一貫して再判定できる。

○ は資料に記載、△ は部分対応・外部連携、？ はこの調査で確認できず。？ は非対応の断定に使わない。各行のリンクは判断の根拠。

| 有力候補 | A | B | C | D | E | F | 無償範囲と重なる点 |
|---|---|---|---|---|---|---|---|
| [OWASP DevGuard](https://github.com/l3montree-dev/devguard) | ○ | ○ | △ | ？ | ○ | ？ | AGPL-3.0。[セルフホスト](https://docs.devguard.org/getting-started/)、[取得前の拒否・公開後待機](https://docs.devguard.org/how-to-guides/dependency-proxy/)、[Renovate併用](https://docs.devguard.org/how-to-guides/dependency-proxy/renovate/)、[稼働Podの自動収集](https://docs.devguard.org/how-to-guides/integrations/kubernetes-devguard-integration/) |
| [Warden](https://github.com/hamza-paracha/warden) | ○ | △ | ○ | ○ | ？ | ？ | ISC。[mainの説明](https://raw.githubusercontent.com/hamza-paracha/warden/main/README.md)ではnpm導入前の変更検査、修正PR、再検査・試験、署名。掲載時点で一部は次回配布予定と明記 |
| [Ortelius](https://github.com/ortelius/ortelius) | ？ | ？ | △ | ？ | ○ | ？ | Apache-2.0。セルフホストの選択肢あり。[SBOMと配備情報を統合](https://ortelius.io/)しOSVと継続照合。導入・解消履歴も競合する |
| [Argus](https://github.com/zer0d4y5/argus) | ？ | ○ | △ | ？ | △ | ？ | Apache-2.0。ローカルCLIでコード、クラウド、イメージ、SBOM、CI判定を集約。外部検査器の要件は別 |
| [depup](https://github.com/owayo/depup) | △ | ？ | ○ | ？ | ？ | ？ | MIT。Rust製。更新候補のOSV照合、待機期間、多言語更新。レジストリとOSVへの問い合わせを明記 |
| [OWASP CVE Lite CLI](https://github.com/OWASP/cve-lite-cli) | ？ | ？ | ○ | ？ | ？ | ？ | MIT。ローカルの依存解析、オフラインモード、間接依存の修正案、修正コマンドの検証 |
| [Renovate](https://github.com/renovatebot/renovate) | △ | ？ | ○ | △ | ？ | ？ | AGPL-3.0。自己運用可能。[OSV修正PR](https://docs.renovatebot.com/configuration-options/#osvvulnerabilityalerts)は対象制限あり。[公開後の待機](https://docs.renovatebot.com/key-concepts/minimum-release-age/)と外部CIを使える |
| [npm-check-updates](https://github.com/raineorshine/npm-check-updates#doctor) | ？ | ？ | ○ | ○ | ？ | ？ | Apache-2.0。doctorは更新とテストを反復し失敗を切り分ける。作業ファイルを変更する |
| [Kubescape](https://kubescape.io/docs/operator/relevancy/) | ？ | ○ | ？ | ？ | ○ | ？ | [Apache-2.0](https://github.com/kubescape/kubescape)。Kubernetesの実行時情報で脆弱性の関連度を評価 |
| [KubeClarity](https://openclarity.github.io/kubeclarity/) | ？ | ？ | ？ | ？ | ○ | ？ | [Apache-2.0](https://github.com/openclarity/kubeclarity)。CIと稼働クラスタのSBOM・脆弱性を管理。保守状況は採用前に要再確認 |
| 今回の試作 | 未実装 | 未実装 | △ | 入力のみ | 入力のみ | △ | MIT。既存JSONの比較と観測履歴の再生を実装。検査・試験・実環境の証拠生成はこれから |

## 部分的に重なる製品と部品

| 領域 | 公式資料と確認結果 | 採用判断 |
|---|---|---|
| 取得時の防御 | [Datadog SCFW](https://github.com/DataDog/supply-chain-firewall) はApache-2.0でインストール対象を照合して拒否。[Aikido Safe Chain](https://github.com/AikidoSec/safe-chain) は依存のダウンロードを仲介。[AGPLと商用の条件](https://github.com/AikidoSec/safe-chain/blob/main/LICENSE)を個別確認する必要あり | 取得前防御自体は既存。既定でシェル・証明書・プロキシを変更しない |
| 無料サービス | [Socket Firewall Free](https://docs.socket.dev/docs/socket-firewall-overview) はAPIキー不要、公開レジストリ、コマンドラッパー。独自レジストリ等はEnterprise側 | 無料版を比較対象に含めた。サービス全体のOSS性は未確認 |
| GitHub | [Dependency Review Action](https://github.com/actions/dependency-review-action) はMITだが[非公開での利用条件](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review)あり。[Dependabot](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-security-updates)は修正可能な最小版へのPR | 非公開でもローカル判定を使えることを維持 |
| 依存管理 | [OSV-Scanner](https://github.com/google/osv-scanner) はソース・イメージ検査と実験的な修正支援。[cargo-deny](https://github.com/EmbarkStudios/cargo-deny) はRust依存の取得元、ライセンス等 | JSONを受ける。検査器を全移植しない |
| 自動検査 | [Gitleaks](https://github.com/gitleaks/gitleaks)、[zizmor](https://docs.zizmor.sh/audits/)、[Trivy](https://trivy.dev/docs/latest/scanner/misconfiguration/) が秘密情報、Actions、IaCをカバー | まず結果を取り込む。実行バイナリは個別選択 |
| コードとファイル | [ast-grep](https://github.com/ast-grep/ast-grep)で構造ルールを作成。[Semgrep](https://docs.semgrep.dev/licensing)と[SonarQube](https://www.sonarsource.com/license/)はエンジンとルール・解析器の条件が異なる。[ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html) はファイル検査 | 独自ルールを優先。外部の検査結果は必要時に連携。第三者ルールの転用なし |
| SBOM継続監視 | [Dependency-Track](https://dependencytrack.org/) はポートフォリオ全体を再評価。[Syft](https://github.com/anchore/syft) はイメージからSBOMを生成 | 保存済みSBOMの再評価は基本機能。部品表の由来・網羅性を重視 |
| 検出の集約 | [DefectDojo OSS](https://github.com/DefectDojo/django-DefectDojo) は取り込み・重複排除・修正管理。Proとの境界に注意 | 組織横断の管理画面は既存製品に出力できる形にする |
| クラウド | [Prowler](https://github.com/prowler-cloud/prowler) はApache-2.0のクラウドセキュリティ検査 | 全サービスの設定検査を自作する優先度は低い。既存結果や読み取り専用の稼働情報を使う |

## 独自性を検証する方法

最も厳しい比較対象はDevGuardとRenovateと既存CIを組み合わせた環境。もう一つはWardenとOrteliusを併用する構成。これらの間で必要な変換や連携の実装量は未測定。単機能で上回る保証はない。

1. 同じ依存の二つの修正版を用意する。一つは変更小・試験成功、もう一つは試験失敗。候補の採否と根拠が分かるか。
2. 選んだ修正版を2台中1台、次に全台へ反映する。途中でチケットを閉じないか。
3. 取得権限の不足、古い観測、ページ欠落、同一個体の二重報告を入れる。正常と誤認しないか。
4. 全台更新の後で1台だけ旧版へ戻す。どのサービスが再発したかを、同じ証拠で第三者が再現できるか。
5. 比較するのは誤完了数、見落とした再発数、初回設定時間、必要な常駐サービス数、外部へ出るデータ、日々の手作業とする。

既存構成が同じ判定を小さな設定で再現できたら、連携部品としての価値も検証する。今回の探索範囲でFの全条件を明記した単体OSSは確認できなかった。世界初、特許性、商標や配布名の空き、需要はいずれも未確定。
