//! Supplier-side notices for the private Linux guard archive.
#[path = "../src/notices.rs"]
mod notices;

fn main() -> Result<(), String> {
    println!(
        "{}",
        notices::collect(std::path::Path::new("."), "x86_64-unknown-linux-gnu")?
    );
    Ok(())
}
