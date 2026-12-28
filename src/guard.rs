//! A single decision drives the human and machine views.
mod artifact;
mod guest;
mod image;
mod nixos;
mod setup;
mod staged;
mod worktree;
pub(super) use setup::run as setup;
use std::{
    io::{self, Write},
    path::Path,
};

pub(super) fn run(args: &[String]) -> Result<u8, String> {
    let (mut staged, mut json, mut explain) = (false, false, false);
    let (mut archive, mut db, mut db_pin) = (None, None, None);
    let (mut artifact, mut artifact_sha, mut clamav, mut clamav_pin) = (None, None, None, None);
    let (mut review, mut review_pin) = (None, None);
    let (mut closure, mut closure_pin, mut nix_db, mut nix_pin) = (None, None, None, None);
    let (mut guest_inventory, mut guest_id, mut guest_signer) = (None, None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .ok_or_else(usage)
        };
        match flag.as_str() {
            "--staged" if !staged => staged = true,
            "--json" if !json => json = true,
            "--explain" if !explain => explain = true,
            "--image-archive" if archive.is_none() => archive = Some(Path::new(value()?)),
            "--trivy-db" if db.is_none() => db = Some(Path::new(value()?)),
            "--trivy-db-sha256" if db_pin.is_none() => db_pin = Some(value()?.as_str()),
            "--artifact" if artifact.is_none() => artifact = Some(Path::new(value()?)),
            "--artifact-sha256" if artifact_sha.is_none() => artifact_sha = Some(value()?.as_str()),
            "--clamav-bundle" if clamav.is_none() => clamav = Some(Path::new(value()?)),
            "--clamav-trust" if clamav_pin.is_none() => clamav_pin = Some(value()?.as_str()),
            "--nix-closure" if closure.is_none() => closure = Some(Path::new(value()?)),
            "--nix-closure-sha256" if closure_pin.is_none() => {
                closure_pin = Some(value()?.as_str())
            }
            "--nix-review" if review.is_none() => review = Some(Path::new(value()?)),
            "--nix-review-sha256" if review_pin.is_none() => review_pin = Some(value()?.as_str()),
            "--nix-db" if nix_db.is_none() => nix_db = Some(Path::new(value()?)),
            "--nix-db-sha256" if nix_pin.is_none() => nix_pin = Some(value()?.as_str()),
            "--guest-inventory" if guest_inventory.is_none() => {
                guest_inventory = Some(Path::new(value()?))
            }
            "--guest-id" if guest_id.is_none() => guest_id = Some(value()?.as_str()),
            "--guest-signer" if guest_signer.is_none() => guest_signer = Some(value()?.as_str()),
            _ => return Err(usage()),
        }
    }
    if review.is_some()
        || review_pin.is_some()
        || closure.is_some()
        || closure_pin.is_some()
        || nix_db.is_some()
        || nix_pin.is_some()
    {
        let (path, pin) = closure.zip(closure_pin).ok_or_else(usage)?;
        if staged
            || archive.is_some()
            || artifact.is_some()
            || artifact_sha.is_some()
            || clamav.is_some()
            || clamav_pin.is_some()
            || db.is_some()
            || db_pin.is_some()
            || guest_inventory.is_some()
            || guest_id.is_some()
            || guest_signer.is_some()
            || nix_db.is_some() != nix_pin.is_some()
            || review.is_some() != review_pin.is_some()
            || review.is_some() && nix_db.is_none()
        {
            return Err(usage());
        }
        return nixos::run(
            path,
            pin,
            nix_db.zip(nix_pin),
            review.zip(review_pin),
            json,
            explain,
        );
    }
    if let Some(path) = guest_inventory {
        if staged
            || archive.is_some()
            || artifact.is_some()
            || artifact_sha.is_some()
            || clamav.is_some()
            || clamav_pin.is_some()
            || db.is_some() != db_pin.is_some()
        {
            return Err(usage());
        }
        let (id, signer) = guest_id.zip(guest_signer).ok_or_else(usage)?;
        return guest::run(path, id, signer, db.zip(db_pin), json, explain);
    }
    if guest_id.is_some() || guest_signer.is_some() {
        return Err(usage());
    }
    if let Some(path) = artifact {
        if staged
            || archive.is_some()
            || db.is_some()
            || db_pin.is_some()
            || clamav.is_some() != clamav_pin.is_some()
        {
            return Err(usage());
        }
        return artifact::run(path, artifact_sha, clamav.zip(clamav_pin), json, explain);
    }
    if artifact_sha.is_some() || clamav.is_some() || clamav_pin.is_some() {
        return Err(usage());
    }
    if let Some(path) = archive {
        if staged || db.is_some() != db_pin.is_some() {
            return Err(usage());
        }
        return image::run(path, db.zip(db_pin), json, explain);
    }
    if db.is_some() || db_pin.is_some() {
        return Err(usage());
    }
    if !staged {
        return worktree::run(json, explain);
    }
    let report = concierge_local::guard::staged(Path::new("."));
    let mut out = io::stdout().lock();
    let written = if json {
        serde_json::to_writer(&mut out, &report)
            .map_err(io::Error::other)
            .and_then(|_| writeln!(out))
    } else {
        staged::render(&mut out, &report, explain)
    };
    written
        .and_then(|_| out.flush())
        .map_err(|_| "検査結果を書き出せませんでした。".to_owned())?;
    Ok(report.exit_code)
}

fn decision_label(d: &concierge_core::guard::Decision) -> &'static str {
    use concierge_core::guard::{Action, Execution};
    match (d.execution, d.action) {
        (Execution::Error, Action::Block) => "実行異常・停止",
        (Execution::Error, Action::Review) => "実行異常・要確認",
        (Execution::Error, _) => "実行異常",
        (_, Action::Pass) => "通過",
        (_, Action::Block) => "停止",
        (_, Action::Review) => "要確認",
        (_, Action::Hold) => "保留",
    }
}

fn write_summary(
    out: &mut impl Write,
    scope: &str,
    d: &concierge_core::guard::Decision,
) -> io::Result<()> {
    use concierge_core::guard::{Coverage, Execution};
    let action = decision_label(d);
    let coverage = match d.coverage {
        Coverage::Complete => "対象内の検査完了",
        Coverage::Partial => "一部未確認",
        Coverage::None => "確認済みなし",
    };
    let execution = if d.execution == Execution::Error {
        ""
    } else {
        "実行正常  /  "
    };
    writeln!(
        out,
        "{action}  {scope}  /  {coverage}  /  {execution}終了 {}",
        d.exit_code
    )
}

fn usage() -> String {
    crate::help::invalid(&["guard".to_owned()])
}

pub(super) fn reason(code: &str) -> &str {
    match code {
        "duplicate_task" => "同じ対象の検査記録が重複しています",
        "nix_anchore_invalid" => "Syft・Grypeの形式、検査設定、パッケージの対応を確認してください",
        "nix_anchore_binding" => "稼働台帳とSyft・Grypeの対象またはストア内容が一致しません",
        "nix_review_invalid" => "判断記録の対象・勧告・改訂・根拠を確認してください",
        "nix_anchore_empty" => "稼働閉包と一致するSyftの出力がありません",
        "nix_anchore_expired" => "検査器の見直し期限切れ。判断記録の適用は保留です",
        "nix_anchore_partial" => {
            "CPE一致は候補です。対象外の出力・未確認のパッチ・実行状況は判定できません"
        }
        "nix_closure_required" => "稼働世代の閉包を確定できません",
        "nix_private_input" => "非公開パスは参照できません",
        "nix_capture_invalid" => "保存した NixOS 台帳の形式を確認してください",
        "nix_input_changed" | "nix_digest_mismatch" => "指定した照合値と入力が一致しません",
        "nix_closure_incomplete" => "参照グラフと世代別のストア一覧が一致しません",
        "nix_capture_future" | "nix_db_future" => "台帳または勧告の時刻が未来です",
        "nix_capture_stale" => "採取から24時間以上経過。候補は採取時点の参考です",
        "nix_db_required" => "確認済みの --nix-db と --nix-db-sha256 が必要です",
        "nix_db_invalid" => "勧告一覧または修正根拠の形式を確認してください",
        "nix_db_stale" => "勧告DBが期限切れ。修正済み判定は保留です",
        "nix_advisories_partial" => {
            "登録された勧告の版照合のみ。未収録の依存・パッチ・実行状況は未確認です"
        }
        "guest_capture_invalid" | "guest_capture_changed" => {
            "台帳の形式または検査中の差し替えを確認してください"
        }
        "guest_private_input" => "非公開パスの台帳は検査できません",
        "guest_identity_required" => "署名とゲストの一致が必要です",
        "guest_identity_mismatch" => "指定したゲストと台帳のゲストが一致しません",
        "guest_capture_signature" => "台帳の署名、署名者、または内容が一致しません",
        "guest_capture_stale" => "採取から24時間以上経過。新しい台帳を保存してください",
        "guest_capture_clock_error" => {
            "採取時刻が未来です。ゲストと検査端末の時計を確認してください"
        }
        "guest_unsupported_architecture" => "未対応のゲストCPUです",
        "guest_unsupported_os" => "Debian 12・13 の台帳を指定してください",
        "guest_inventory_invalid" | "guest_inventory_missing" => "通常のdpkg台帳が必要です",
        "guest_inventory_incomplete" => "Trivyで確認した内容とdpkg台帳の件数・版を照合できません",
        "guest_inventory_unsettled" => "台帳に設定途中のパッケージがあります",
        "guest_report_invalid" => "Trivyの対象OSまたは結果を台帳と照合できません",
        "artifact_input_invalid" => {
            "成果物を読み取れません。通常ファイルとサイズを確認してください"
        }
        "artifact_input_changed" => "検査中に成果物が差し替わりました",
        "artifact_origin_unverified" => "生成元で確認した SHA-256 を指定してください",
        "artifact_digest_mismatch" => "成果物が指定された生成記録の SHA-256 と一致しません",
        "artifact_private_input" => "非公開パスを検出しました。内容は検査器に渡していません",
        "artifact_member_path_invalid" => "アーカイブ内のパスを安全に確定できません",
        "artifact_container_unverified" => "アーカイブの展開または読み取りを確認できません",
        "artifact_format_unsupported" => "この形式の内容は確認できません",
        "artifact_encrypted" => "暗号化されているため内容を確認できません",
        "artifact_scan_limits" => "サイズ、展開深さ、または項目数の上限に達しました",
        "artifact_scan_skipped" => "処理済みの記録がありません",
        "artifact_scan_incomplete" => "検査器に追加の診断があり、検査完了を確認できません",
        "artifact_clamav_required" => "署名付き ClamAV 一式と承認の照合値を指定してください",
        "artifact_clamav_approval_invalid" => {
            "ClamAV 一式の署名、照合値、または定義を確認してください"
        }
        "artifact_clamav_input_changed" => "承認済みの ClamAV 実行物または定義と一致しません",
        "artifact_clamav_expired" => "ClamAV LTS の承認または保守期限が切れています",
        "artifact_clamav_failed" | "artifact_clamav_report_invalid" => {
            "ClamAV の実行または処理済みの照合に失敗しました"
        }
        "artifact_definitions_stale" => {
            "ClamAV の定義が期限切れです。更新して同じ成果物を再検査してください"
        }
        "approval_required" => "検査器の一式が未登録です",
        "tool_revoked" | "key_revoked" => "検査器または署名鍵が失効しています",
        "tool_support_ended" => "署名付きの保守終了期限に達したため、この検査器は利用停止中です",
        "tool_retired" => "署名付き承認でこの検査器は利用停止中です",
        "tool_replaced" => "代替検査器へ切り替わりました。再検査してください",
        "invalid_lifecycle" => "検査器の停止・代替の承認記録を確認してください",
        "approval_rollback" | "approval_key_changed" | "approval_signature" => {
            "署名と保存した世代のつながりを確認できません"
        }
        "guard_no_space" => "保存先または一時領域の空き容量を確認してください",
        "guard_busy" => "別の更新処理の完了後に再試行してください",
        "guard_storage" | "guard_switch_pending" => "検査器の保存先と世代を確認してください",
        "approval_expired" => "承認期限切れ。版と規則を再確認してください",
        "tool_missing" => "検査器が未準備です。承認した配布物を確認してください",
        "tool_integrity" | "tool_changed" | "approval_changed" => {
            "検査器または承認内容が一致しません"
        }
        "isolation_unavailable" | "osv_isolation_unavailable" if cfg!(target_os = "linux") => {
            "隔離できません。/usr/bin/bwrap、非特権ユーザー名前空間、実行環境の制限を確認してください"
        }
        "isolation_unavailable" | "platform_unverified" => {
            "通信を遮断できる検証済みの環境がありません"
        }
        "incomplete_scan" => "対象の解析または全規則の処理を確認できません",
        "unsupported_input" => "非対応の形式、リンク、またはサイズ上限です",
        "scanner_error" => "検査器の実行または出力の確認に失敗しました",
        "npm_invalid_lock" => "npm ロックを正しく読み取れません",
        "git_snapshot_changed" => "検査中に HEAD またはステージ内容が変わりました",
        "invalid_guard_approval" => "承認ファイルの内容・所有者・権限を確認してください",
        "guard_timeout" => "検査全体の期限を超えました",
        "image_db_missing" => {
            "照合済みの Trivy DB を --trivy-db と --trivy-db-sha256 で指定してください"
        }
        "image_db_stale" => "Trivy DB の期限切れ。所見を保持し、更新した DB で再検査してください",
        "image_db_clock_error" => "Trivy DB の生成日時が未来です。時計を確認してください",
        "image_db_invalid" | "image_db_digest_mismatch" => {
            "Trivy DB の形式または照合値が一致しません"
        }
        "unsupported_image_archive" => "Docker 保存形式の単一イメージが必要です",
        "image_user_id_unresolved" => "ユーザー名から実行 UID は確定できません",
        "image_configuration_invalid" => "保存された実行設定を解釈できません",
        "image_secret_report_invalid" => "秘密検査の入力と結果を照合できません",
        "image_secret_scan_incomplete" => {
            "読み取れない資料、検査上限、または未走査の入力があります"
        }
        "image_secret_scanner_unsupported" => "承認された代替検査器のイメージ対応待ちです",
        "image_layer_invalid" => "層の内容、差分の照合値、または変更の適用順を確認できません",
        "image_layer_limit" => "層の展開サイズまたは項目数が上限に達しました",
        "image_layer_unsupported" => "未対応の圧縮方式または層の項目があります",
        "image_archive_invalid" | "image_input_changed" | "image_report_invalid" => {
            "イメージまたは検査の証拠が一致しません"
        }
        "image_private_input" => "非公開ディレクトリの内容は検査対象外です",
        "image_multiplatform" | "image_unsupported_platform" => {
            "単一の Linux arm64 または amd64 が必要です"
        }
        "image_unsupported_os" => "この OS の台帳形式は対象外です",
        "image_package_inventory_missing" => "OS パッケージの台帳を確認できません",
        "image_scan_incomplete" | "image_unverified_packages" => {
            "OS パッケージの検査範囲を確定できません"
        }
        "image_os_eol" => "サポート終了として報告された OS です",
        "image_application_inventory_missing" => "収録されたアプリ依存の台帳を確認できません",
        "image_application_unsupported" => "収録済み npm 以外の依存形式は判定対象外です",
        "image_application_scan_incomplete" => "収録済み npm の検査範囲を確定できません",
        "clock_error" => "承認時刻と端末の時計を確認してください",
        "worktree_changed" => "検査中に作業ファイルが変わりました",
        "opengrep_unavailable" => "Opengrep とローカル規則が未準備です",
        "zizmor_unavailable" => "zizmor のローカル監査が未準備です",
        "worktree_pack_invalid" => "コード・Actions 検査器の署名付き記録と照合できません",
        "workflow_online_audits_unavailable" => {
            "参照先の監査は未確認です。手元の定義だけを確認しました"
        }
        "dependency_npm_locks_conflict" => "複数の npm ロックがあります",
        "npm_lock_missing" => {
            "直下の package.json に対応する npm ロックがないため、依存は未検査です"
        }
        "cargo_lock_missing" => {
            "直下の Cargo.toml に対応する Cargo.lock がないため、依存は未検査です"
        }
        "dependency_no_public_packages" => "照合できる公開依存がありません",
        "osv_database_missing" => "対象の OSV DB が未登録です",
        "osv_database_invalid" | "osv_evidence_changed" => "OSV の登録内容と実体を確認してください",
        "osv_database_stale" => "OSV DB の確認期限が切れています",
        "osv_database_age_unknown" => "OSV DB の鮮度を確認できません",
        "osv_database_clock_error" => "OSV DB の時刻と端末の時計を確認してください",
        "osv_isolation_unavailable" => "OSV-Scanner を隔離できません",
        "osv_scanner_unavailable" if cfg!(target_os = "linux") => {
            "guard 用に root 所有の /usr/local/bin/osv-scanner v2 を確認してください"
        }
        "osv_scanner_unavailable" => {
            "Apple Silicon 用 Homebrew の OSV-Scanner v2 を確認してください"
        }
        "osv_scan_failed" | "dependency_lock_unreadable" => "依存の照合を完了できませんでした",
        "unsupported_language" => "この言語のコード規則は対象外です",
        "unsupported_lockfile" | "dependency_lock_unsupported" => "対応外の依存ロックです",
        "nested_lockfile" => "サブフォルダの依存はそのフォルダで検査してください",
        "symlink_input" | "hardlink_input" | "special_input" | "cross_device_input" => {
            "リンクや特殊な入力をたどりません"
        }
        "binary_input" | "lfs_pointer" => "バイナリや LFS ポインタの中身は未確認です",
        "file_size_limit" | "snapshot_size_limit" | "traversal_depth_limit" => {
            "検査対象の上限を超えました"
        }
        "review_lock_unsupported" | "review_manifest_missing" => {
            "更新試験に対応するロックとマニフェストが必要です"
        }
        "review_target_ineligible" => "1件の更新で試せる対象を特定できません",
        "review_candidate_unavailable" => "ローカルで試せる修正候補が見つかりません",
        "review_candidate_scan_unverified" => "修正候補の再検査が完了していません",
        _ if code.starts_with("git_") => "Git リポジトリ、競合、選択した index を確認してください",
        _ => "この検査の完了を確認できません",
    }
}
