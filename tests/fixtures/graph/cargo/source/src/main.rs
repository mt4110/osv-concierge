fn value() -> u8 {
    indexmap::IndexMap::from([("version", 1)])["version"]
}

fn main() {
    println!("qa-cli {}", value());
}

#[test]
fn reads_key() {
    assert_eq!(value(), 1);
}
