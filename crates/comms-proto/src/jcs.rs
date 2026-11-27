//! RFC 8785 JSON Canonicalization Scheme, restricted to what comms/0 uses:
//! objects, arrays, strings, booleans, null and integers. Non-integer numbers are rejected.

use serde_json::Value;

use crate::Error;

pub fn canonicalize(v: &Value) -> Result<String, Error> {
    let mut out = String::new();
    write(v, &mut out)?;
    Ok(out)
}

pub fn to_bytes<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, Error> {
    let v = serde_json::to_value(v).map_err(|e| Error::Format(e.to_string()))?;
    Ok(canonicalize(&v)?.into_bytes())
}

fn write(v: &Value, out: &mut String) -> Result<(), Error> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > (1u64 << 53) {
                    return Err(Error::Format("integer outside IEEE-754 safe range".into()));
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                if u > (1u64 << 53) {
                    return Err(Error::Format("integer outside IEEE-754 safe range".into()));
                }
                out.push_str(&u.to_string());
            } else {
                return Err(Error::Format("non-integer numbers are not allowed".into()));
            }
        }
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write(&m[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_and_escapes() {
        let v = json!({"b": [1, "x\n\u{1}"], "a": {"€": true, "z": null}, "\u{e9}": 0});
        assert_eq!(
            canonicalize(&v).unwrap(),
            "{\"a\":{\"z\":null,\"€\":true},\"b\":[1,\"x\\n\\u0001\"],\"é\":0}"
        );
    }

    #[test]
    fn rejects_floats() {
        assert!(canonicalize(&json!(1.5)).is_err());
    }
}
