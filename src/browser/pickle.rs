//! Chromium's `base::Pickle` (`base/pickle.cc`): a 4-byte payload length and
//! then values, each at a 4-byte boundary, in little-endian order.

/// Reads the values of a pickle in the order they were written.
#[derive(Debug, Clone)]
pub struct Pickle<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Pickle<'a> {
    /// `None` when the payload length does not fit in `b`.
    pub fn new(b: &'a [u8]) -> Option<Self> {
        let n = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize;
        Some(Pickle {
            data: b.get(4..4usize.checked_add(n)?)?,
            at: 0,
        })
    }

    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let b = self.data.get(self.at..end)?;
        self.at = end.next_multiple_of(4).min(self.data.len());
        Some(b)
    }

    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }

    pub fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }

    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes(2)?.try_into().ok()?))
    }

    pub fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }

    fn len(&mut self) -> Option<usize> {
        usize::try_from(self.i32()?).ok()
    }

    /// `WriteString`: a length in bytes and the bytes.
    pub fn string(&mut self) -> Option<String> {
        let n = self.len()?;
        Some(String::from_utf8_lossy(self.bytes(n)?).into_owned())
    }

    /// `WriteString16`: a length in UTF-16 units and the units.
    pub fn string16(&mut self) -> Option<String> {
        let n = self.len()?.checked_mul(2)?;
        let u: Vec<u16> = self
            .bytes(n)?
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&u))
    }
}

/// Writes pickles for tests.
#[cfg(test)]
#[derive(Default)]
pub struct Writer(Vec<u8>);

#[cfg(test)]
impl Writer {
    pub fn raw(mut self, b: &[u8]) -> Self {
        self.0.extend(b);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }
    pub fn i32(self, v: i32) -> Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn i64(self, v: i64) -> Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn string(self, s: &str) -> Self {
        self.i32(s.len() as i32).raw(s.as_bytes())
    }
    pub fn string16(self, s: &str) -> Self {
        let u: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        self.i32(u.len() as i32 / 2).raw(&u)
    }
    pub fn done(self) -> Vec<u8> {
        let mut v = (self.0.len() as u32).to_le_bytes().to_vec();
        v.extend(self.0);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_and_ends() {
        let b = Writer::default()
            .i32(-7)
            .string("abc")
            .string16("caf\u{e9}")
            .i64(1 << 40)
            .done();
        let mut p = Pickle::new(&b).unwrap();
        assert_eq!(p.i32(), Some(-7));
        assert_eq!(p.string().as_deref(), Some("abc"));
        assert_eq!(p.string16().as_deref(), Some("caf\u{e9}"));
        assert_eq!(p.i64(), Some(1 << 40));
        assert_eq!(p.i32(), None);
        // a length past the end, and a negative one
        assert!(Pickle::new(&b[..b.len() - 1]).is_none());
        let bad = Writer::default().i32(-1).done();
        assert_eq!(Pickle::new(&bad).unwrap().string(), None);
        let bad = Writer::default().i32(i32::MAX).done();
        assert_eq!(Pickle::new(&bad).unwrap().string16(), None);
    }
}
