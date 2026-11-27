//! Address syntax (SPEC §3.1).

use crate::Error;

pub fn validate(addr: &str) -> Result<(), Error> {
    split(addr).map(|_| ())
}

/// Returns (local, domain).
pub fn split(addr: &str) -> Result<(&str, &str), Error> {
    let bad = || Error::Format(format!("invalid address: {addr}"));
    let (local, domain) = addr.split_once('@').ok_or_else(bad)?;
    let lok = !local.is_empty()
        && local.len() <= 64
        && local.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
        && local.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let dok = !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        });
    if lok && dok { Ok((local, domain)) } else { Err(bad()) }
}
