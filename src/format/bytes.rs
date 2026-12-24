//! Reading the parts of a file that says itself how long they are.

/// Bytes that are read from the front to the back.
///
/// Everything here is `None` when there are fewer bytes left than asked for, whatever number of
/// them the file claims to have.
pub(crate) struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Bytes(data)
    }

    pub(crate) fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        if length > self.0.len() {
            return None;
        }
        let (front, rest) = self.0.split_at(length);
        self.0 = rest;
        Some(front)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.take(2).and_then(u16_at_start)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.take(4).and_then(u32_at_start)
    }

    /// Bytes with their number in front of them.
    pub(crate) fn with_length(&mut self) -> Option<&'a [u8]> {
        let length = self.u32()?;
        self.take(length as usize)
    }

    /// The bytes nobody has taken yet.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.0
    }
}

pub(crate) fn u16_at_start(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_le_bytes(array(bytes)?))
}

pub(crate) fn u32_at_start(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(array(bytes)?))
}

pub(crate) fn u64_at_start(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(array(bytes)?))
}

fn array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    let mut out = [0; N];
    out.copy_from_slice(bytes.get(..N)?);
    Some(out)
}
