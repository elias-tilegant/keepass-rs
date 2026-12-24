use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;
use thiserror::Error;

use crate::format::limits::LimitError;

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;

    /// The same format, but as large as before.
    #[cfg(feature = "save_kdbx4")]
    fn store(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;

    /// What was compressed, unpacked while it is read.
    fn reader<'a>(&self, in_buffer: &'a [u8]) -> Box<dyn Read + 'a>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    #[cfg(feature = "save_kdbx4")]
    fn store(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn reader<'a>(&self, in_buffer: &'a [u8]) -> Box<dyn Read + 'a> {
        Box::new(in_buffer)
    }
}

pub struct GZipCompression;

impl GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn write(in_buffer: &[u8], level: flate2::Compression) -> Result<Vec<u8>, std::io::Error> {
        let mut encoder = GzEncoder::new(Vec::new(), level);
        encoder.write_all(in_buffer)?;
        encoder.finish()
    }
}

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Self::write(in_buffer, flate2::Compression::default())
    }
    #[cfg(feature = "save_kdbx4")]
    fn store(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Self::write(in_buffer, flate2::Compression::none())
    }
    fn reader<'a>(&self, in_buffer: &'a [u8]) -> Box<dyn Read + 'a> {
        Box::new(GzDecoder::new(in_buffer))
    }
}

#[derive(Debug, Error)]
pub enum UnpackError {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Limit(#[from] LimitError),
}

/// Compressed bytes that are unpacked from the front to the back, and no more than a certain number
/// of them. What was not asked for is not in memory.
pub(crate) struct Unpacked<'a> {
    reader: Box<dyn Read + 'a>,
    left: usize,
}

impl<'a> Unpacked<'a> {
    pub(crate) fn new(compression: &dyn Compression, packed: &'a [u8], limit: usize) -> Self {
        Unpacked {
            reader: compression.reader(packed),
            left: limit,
        }
    }

    /// The next bytes, exactly as many as asked for.
    pub(crate) fn take(&mut self, length: usize) -> Result<Vec<u8>, UnpackError> {
        self.left = self.left.checked_sub(length).ok_or(LimitError::TooLarge)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| LimitError::TooLarge)?;
        (&mut self.reader).take(length as u64).read_to_end(&mut bytes)?;
        if bytes.len() < length {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        Ok(bytes)
    }

    /// All that is left, and how much more there may have been.
    pub(crate) fn rest(mut self) -> Result<(Vec<u8>, usize), UnpackError> {
        let mut bytes = Vec::new();
        // One byte more than allowed tells that there is more.
        let most = (self.left as u64).saturating_add(1);
        (&mut self.reader).take(most).read_to_end(&mut bytes)?;
        let left = self.left.checked_sub(bytes.len()).ok_or(LimitError::TooLarge)?;
        Ok((bytes, left))
    }
}
