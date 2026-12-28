#![cfg(unix)]

mod docker;
mod inputs;
mod proof;
mod signed;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const EXE: &str = env!("CARGO_BIN_EXE_osv-concierge");
const FIXTURE: &str = "tests/fixtures/update";

fn invoke(bundle: &Path, image: &str, socket: &str) -> Output {
    Command::new(EXE)
        .arg("validate-update")
        .arg(bundle)
        .args([image, socket])
        .output()
        .unwrap()
}

fn copy_fixture(to: &Path) {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    copy(Path::new(FIXTURE), to);
}
