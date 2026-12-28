//! Local, synthetic inputs only. No private keys or external services.
#[path = "support/batches.rs"]
mod batches;
fn main() {
    let mut args = std::env::args_os().skip(1);
    let bytes = std::fs::read(args.next().expect("supply summary.json")).unwrap();
    let dest = args.next().expect("supply a new directory");
    batches::generate(&serde_json::from_slice(&bytes).unwrap(), dest.as_ref());
}
