use uuid::Uuid;

use crate::Error;

pub fn parse(s: &str) -> Result<Uuid, Error> {
    let u = Uuid::parse_str(s).map_err(|_| Error::Format("invalid UUID".into()))?;
    if u.get_version_num() != 7 || u.hyphenated().to_string() != s {
        return Err(Error::Format("id must be a lowercase hyphenated UUIDv7".into()));
    }
    Ok(u)
}

pub fn timestamp_ms(u: &Uuid) -> i64 {
    let b = u.as_bytes();
    let mut ms = 0i64;
    for x in &b[..6] {
        ms = (ms << 8) | *x as i64;
    }
    ms
}
