//! Offline check for coverage tables in the exact signed Linux executable.
//! Only the two supported little-endian ELF64 targets with ordinary section indices.
const BAD: &str = "invalid or missing LLVM sections in release ELF";
fn number<const N: usize>(data: &[u8], at: usize) -> Result<[u8; N], String> {
    data.get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| BAD.into())
}
fn contents<'a>(elf: &'a [u8], header: &[u8]) -> Result<&'a [u8], String> {
    let start = usize::try_from(u64::from_le_bytes(number(header, 24)?)).map_err(|_| BAD)?;
    let len = usize::try_from(u64::from_le_bytes(number(header, 32)?)).map_err(|_| BAD)?;
    elf.get(start..)
        .and_then(|s| s.get(..len))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BAD.into())
}
pub(super) fn verify(elf: &[u8], arch: &str) -> Result<(), String> {
    let machine = u16::from_le_bytes(number(elf, 18)?);
    if !elf.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!((arch, machine), ("arm64", 183) | ("amd64", 62))
        || u16::from_le_bytes(number(elf, 58)?) != 64
    {
        return Err(BAD.into());
    }
    let start = usize::try_from(u64::from_le_bytes(number(elf, 40)?)).map_err(|_| BAD)?;
    let count = usize::from(u16::from_le_bytes(number(elf, 60)?));
    let index = usize::from(u16::from_le_bytes(number(elf, 62)?));
    let table = elf
        .get(start..)
        .and_then(|s| s.get(..count * 64))
        .ok_or(BAD)?;
    let (sections, _) = table.as_chunks::<64>();
    let names = sections.get(index).ok_or(BAD)?;
    if u32::from_le_bytes(number(names, 4)?) != 3 {
        return Err(BAD.into());
    }
    let names = contents(elf, names)?;
    let keys = [
        "__llvm_covmap",
        "__llvm_covfun",
        "__llvm_prf_cnts",
        "__llvm_prf_data",
    ];
    let mut required = std::collections::BTreeSet::from(keys);
    for section in sections {
        let at = u32::from_le_bytes(number(section, 0)?) as usize;
        let name = names.get(at..).ok_or(BAD)?;
        for key in keys {
            if name
                .strip_prefix(key.as_bytes())
                .is_some_and(|s| s.first() == Some(&0))
            {
                if !required.remove(key) || u32::from_le_bytes(number(section, 4)?) != 1 {
                    return Err(BAD.into());
                }
                contents(elf, section)?;
            }
        }
    }
    if !required.is_empty() {
        return Err(BAD.into());
    }
    Ok(())
}

#[test]
fn strings_and_invalid_offsets_do_not_count_as_instrumentation() {
    let mut bytes = [0u8; 128];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[18] = 183;
    bytes[58] = 64;
    bytes[60] = 1;
    bytes[64..77].copy_from_slice(b"__llvm_covmap");
    for offset in [0u64, 64, u64::MAX] {
        bytes[40..48].copy_from_slice(&offset.to_le_bytes());
        assert!(verify(&bytes, "arm64").is_err());
    }
}
