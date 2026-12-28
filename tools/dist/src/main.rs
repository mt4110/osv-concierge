//! Build a private Homebrew tap for one native platform. No network or publishing.
mod archive;
mod build;
mod notices;
mod tap;

use sha2::{Digest, Sha256};
use std::{env, fs, io, path::Path, process::ExitCode};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const CLI: &str = "osv-concierge";

fn sha(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut checksum = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(checksum, "{byte:02x}").expect("writing to a string");
    }
    checksum
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [out] = &args[..] else {
        eprintln!(
            "使い方  cargo run --locked --offline -p concierge-dist -- 新しい出力ディレクトリ"
        );
        return ExitCode::from(2);
    };
    if out == "--help" || out == "-h" {
        println!(
            "cargo run --locked --offline -p concierge-dist -- OUT\n現在の OS と CPU 向けに未公開の Homebrew 配布物を作成します。OUT には未使用のディレクトリ名を指定します。"
        );
        return ExitCode::SUCCESS;
    }
    if out.as_encoded_bytes().starts_with(b"-") {
        eprintln!("出力先の指定を確認してください。");
        return ExitCode::from(2);
    }
    match package(Path::new(out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("配布物を作成できませんでした。{e}");
            ExitCode::from(2)
        }
    }
}

fn package(out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    if out.try_exists()? || out.file_name().is_none() {
        return Err("既存のファイルを保護するため、未使用の出力先を指定してください。".into());
    }
    let platform = build::Platform::native()?;
    let binary = build::compile(&root, &platform)?;
    let notices = notices::collect(&root, platform.target)?;
    let archive = archive::pack(&binary, notices.as_bytes())?;
    let file = format!("{CLI}-{VERSION}-{}.tar.gz", platform.target);
    let recipe = tap::formula(&platform, &file, &sha(&archive));
    let bundle = tap::bundle(&file, &archive, &recipe)?;
    let checksum = format!(
        "{}  {CLI}.bundle\n{}  {file}\n{}  {CLI}.rb\n{}  INSTALL.md\n",
        sha(&bundle),
        sha(&archive),
        sha(recipe.as_bytes()),
        sha(include_bytes!("../INSTALL.md"))
    );
    fs::create_dir(out).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("出力先の親ディレクトリと権限を確認してください。{e}"),
        )
    })?;
    fs::write(out.join(format!("{CLI}.bundle")), bundle)?;
    fs::write(out.join(file), archive)?;
    fs::write(out.join(format!("{CLI}.rb")), recipe)?;
    fs::write(out.join("INSTALL.md"), include_bytes!("../INSTALL.md"))?;
    // A partially written distribution must never have a complete checksum list.
    fs::write(out.join("SHA256SUMS"), checksum)?;
    println!(
        "{} に {CLI} {VERSION} ({}) を作成しました。導入手順は INSTALL.md にあります。",
        out.display(),
        platform.target
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_existing_output_before_building() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("osv-concierge.bundle");
        fs::write(&path, b"prior").unwrap();
        assert!(package(tmp.path()).is_err());
        assert!(package(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"prior");
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[test]
    fn brew_checksum_is_unprefixed_lowercase_hex() {
        assert_eq!(
            sha(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
