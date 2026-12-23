//! Linux file names are bytes, and need not be text. Inside pounce a path is
//! a string that keeps every byte: a byte that is not part of valid UTF-8
//! becomes one character of a block no real name uses (U+10FF00 to U+10FFFF),
//! and a real character of that block is taken apart the same way.

const BASE: u32 = 0x10_FF00;

/// A name's bytes as a string that `to_bytes` turns back into them.
pub fn from_bytes(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let byte = |out: &mut String, x: u8| {
        out.push(char::from_u32(BASE + u32::from(x)).expect("inside plane 16"));
    };
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            if u32::from(c) >= BASE {
                let mut buf = [0u8; 4];
                for x in c.encode_utf8(&mut buf).bytes() {
                    byte(&mut out, x);
                }
            } else {
                out.push(c);
            }
        }
        for x in chunk.invalid() {
            byte(&mut out, *x);
        }
    }
    out
}

/// The byte an escaped character stands for.
fn escaped(c: char) -> Option<u8> {
    u32::from(c).checked_sub(BASE).map(|x| x as u8)
}

pub fn to_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut buf = [0u8; 4];
    for c in s.chars() {
        match escaped(c) {
            Some(x) => out.push(x),
            None => out.extend(c.encode_utf8(&mut buf).bytes()),
        }
    }
    out
}

/// For people and for the manifest: a byte that is not text is `\xFF`.
pub fn shown(s: &str) -> String {
    if !s.chars().any(|c| escaped(c).is_some()) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match escaped(c) {
            Some(x) => out.push_str(&format!("\\x{x:02X}")),
            None => out.push(c),
        }
    }
    out
}

/// A path as it is stored in the collection. Windows cannot hold some
/// characters Linux names can, and a `\` or `:` would put the file somewhere
/// else there, so those are written `%5C`, as are control characters and
/// bytes that are not text. The manifest's `source` keeps the real name.
pub fn stored(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut buf = [0u8; 4];
    for c in path.chars() {
        if let Some(x) = escaped(c) {
            out.push_str(&format!("%{x:02X}"));
        } else if c.is_control() || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            for x in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{x:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_survives() {
        let all: Vec<u8> = (0..=255).collect();
        let odd = "caf\u{e9}\u{10FFFE}x\u{10FF00}".as_bytes().to_vec();
        for b in [
            &all[..],
            &odd,
            b"plain",
            b"a\xffb\xc3",
            "\u{65e5}\u{672c}".as_bytes(),
        ] {
            assert_eq!(to_bytes(&from_bytes(b)), b);
        }
        assert_eq!(shown(&from_bytes(b"a\xffb")), "a\\xFFb");
        assert_eq!(
            stored(&from_bytes(b"etc/a\xff:b\\x2d\n")),
            "etc/a%FF%3Ab%5Cx2d%0A"
        );
    }
}
