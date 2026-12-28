//! For an offline supplier only. Consumers need only setup --guard.
#[cfg(unix)]
fn main() -> Result<(), String> {
    use std::path::Path;
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [key, tools, previous, mode, out, args @ ..] = args.as_slice()
        && mode == "lifecycle"
    {
        let id = concierge_local::guard::supply::lifecycle(
            Path::new(key),
            Path::new(previous),
            Path::new(out),
            Path::new(tools),
            args,
        )?;
        println!("{id}");
        return Ok(());
    }
    let [key, tools, previous, action, out] = args.as_slice() else {
        return Err(
            "guard_issue KEY TOOLS PREVIOUS_OR_DASH ACTION NEW_DIRECTORY [LIFECYCLE_ARGS]".into(),
        );
    };
    let previous = (previous != "-").then(|| Path::new(previous));
    let id = concierge_local::guard::supply::issue(
        Path::new(key),
        previous,
        Path::new(out),
        Path::new(tools),
        action,
    )?;
    println!("{id}");
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    eprintln!("unsupported guard platform");
    std::process::exit(2)
}
