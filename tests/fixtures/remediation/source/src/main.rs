fn label() -> String {
    format!("qa-cli {}", itoa::Buffer::new().format(1))
}

fn main() {
    println!("{}", label());
}

#[test]
fn reports_version() {
    assert_eq!(label(), "qa-cli 1");
}
