//! Byte-level path policy. Call before opening files or descending into directories.
pub fn private(path: &[u8]) -> bool {
    path.split(|b| *b == b'/').any(|component| {
        component.eq_ignore_ascii_case(b"private_docs")
            || component.eq_ignore_ascii_case(b".private_docs")
    })
}

pub fn dockerfile(path: &[u8]) -> bool {
    let file = path
        .rsplit(|b| *b == b'/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    file == b"dockerfile"
        || file.starts_with(b"dockerfile.") && !file.ends_with(b".dockerignore")
        || file.ends_with(b".dockerfile")
}
