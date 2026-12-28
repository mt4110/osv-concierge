fn version() -> String {
    format!(
        "qa-cli {}.{}",
        itoa::Buffer::new().format(1),
        ryu::Buffer::new().format(2.0)
    )
}

fn main() {
    println!("{}", version());
}

#[test]
fn cli_version() {
    assert_eq!(version(), "qa-cli 1.2.0");
}
