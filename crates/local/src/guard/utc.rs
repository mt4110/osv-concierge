//! Shared UTC timestamp decoder for offline database metadata.
const DAY: u64 = 86400;
// Official UTC RFC3339 timestamps, with optional nanoseconds. Rounding down
// the deadline is conservative by less than a second.
pub(super) fn timestamp(text: &str) -> Option<u64> {
    fn integer(bytes: &[u8]) -> Option<u64> {
        bytes.iter().try_fold(0, |n, &b| {
            b.is_ascii_digit().then(|| n * 10 + u64::from(b - b'0'))
        })
    }
    let bytes = text.strip_suffix('Z')?.as_bytes();
    let [
        y1,
        y2,
        y3,
        y4,
        b'-',
        m1,
        m2,
        b'-',
        d1,
        d2,
        b'T',
        h1,
        h2,
        b':',
        n1,
        n2,
        b':',
        s1,
        s2,
        tail @ ..,
    ] = bytes
    else {
        return None;
    };
    match tail {
        [] => {}
        [b'.', fraction @ ..]
            if (1..=9).contains(&fraction.len()) && fraction.iter().all(u8::is_ascii_digit) => {}
        _ => return None,
    }
    let year = integer(&[*y1, *y2, *y3, *y4])?;
    let month = integer(&[*m1, *m2])?;
    let day = integer(&[*d1, *d2])?;
    let hour = integer(&[*h1, *h2])?;
    let min = integer(&[*n1, *n2])?;
    let second = integer(&[*s1, *s2])?;
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || min > 59 || second > 59 {
        return None;
    }
    let leap = |year: u64| {
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    };
    let months = [
        31,
        28 + u64::from(leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > months[month as usize - 1] {
        return None;
    }
    let days = (year - 1970) * 365
        + (1970..year).filter(|&y| leap(y)).count() as u64
        + months[..month as usize - 1].iter().sum::<u64>()
        + day
        - 1;
    Some(days * DAY + hour * 3600 + min * 60 + second)
}
