//! Sign an explicitly reviewed, local ClamAV bundle for offline use.
#[cfg(unix)]
fn main() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [bundle, key] = args.as_slice() else {
        return Err("usage: clamav_approve BUNDLE SIGNING_KEY");
    };
    println!(
        "{}",
        concierge_local::guard::artifact::approve(
            std::path::Path::new(bundle),
            std::path::Path::new(key)
        )?
    );
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    std::process::exit(2);
}
