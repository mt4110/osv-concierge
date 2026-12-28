//! Seal a local guest inventory with an explicitly trusted collector key.
#[cfg(unix)]
fn main() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [input, key, output] = args.as_slice() else {
        return Err("usage: seal_guest_inventory CAPTURE_DIR SIGNING_KEY OUTPUT_JSON");
    };
    use std::path::Path;
    println!(
        "{}",
        concierge_local::guard::guest::seal(Path::new(input), Path::new(key), Path::new(output))?
    );
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    std::process::exit(2);
}
