use hex_literal::hex;
use hybrid_array::{
    typenum::{U32, U64},
    Array as GenericArray,
};
use thiserror::Error;

use crate::format::bytes::Bytes;

pub const HMAC_KEY_END: [u8; 1] = hex!("01");

/// How much a block holds. A reader has to take a whole one before it can check it.
#[cfg(feature = "save_kdbx4")]
const BLOCK_SIZE: usize = 1024 * 1024;

/// Read from a HMAC block stream into a raw buffer
pub(crate) fn read_hmac_block_stream(
    data: &[u8],
    key: &GenericArray<u8, U64>,
) -> Result<Vec<u8>, BlockStreamError> {
    // keepassxc src/streams/HmacBlockStream.cpp

    let mut out = Vec::new();
    let mut data = Bytes::new(data);

    for block_index in 0.. {
        let hmac = data.take(32).ok_or(BlockStreamError::Eof)?;
        let block = data.with_length().ok_or(BlockStreamError::Eof)?;

        // verify block hmac
        if hmac != get_block_hmac(block_index, block, key).as_slice() {
            return Err(BlockStreamError::BlockHashMismatch { block_index });
        }

        // Only the empty block tells that nothing is missing.
        if block.is_empty() {
            break;
        }

        out.extend_from_slice(block);
    }

    Ok(out)
}

#[cfg(feature = "save_kdbx4")]
/// Write a raw buffer as a HMAC block stream
pub(crate) fn write_hmac_block_stream(
    data: &[u8],
    key: &GenericArray<u8, U64>,
    writer: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    // the end of the HMAC block stream should be an empty block, but with a valid HMAC
    let blocks = data.chunks(BLOCK_SIZE).chain(std::iter::once(&[][..]));

    for (block_index, block) in (0..).zip(blocks) {
        writer.write_all(&get_block_hmac(block_index, block, key))?;
        writer.write_all(&(block.len() as u32).to_le_bytes())?;
        writer.write_all(block)?;
    }

    Ok(())
}

/// The HMAC of a block, over its place, its length and its contents
fn get_block_hmac(block_index: u64, block: &[u8], key: &GenericArray<u8, U64>) -> GenericArray<u8, U32> {
    let index = block_index.to_le_bytes();
    let size = (block.len() as u32).to_le_bytes();
    crate::crypt::calculate_hmac(&[&index, &size, block], &get_hmac_block_key(block_index, key))
        .expect("Block stream key always correctly sized")
}

pub(crate) fn get_hmac_block_key(block_index: u64, key: &GenericArray<u8, U64>) -> GenericArray<u8, U64> {
    crate::crypt::calculate_sha512(&[&block_index.to_le_bytes(), key])
}

/// Errors reading from the HMAC block stream
#[derive(Debug, Error)]
pub enum BlockStreamError {
    #[error("Block hash mismatch for block {}", block_index)]
    BlockHashMismatch { block_index: u64 },

    #[error("unexpected end of file")]
    Eof,
}

#[cfg(all(test, feature = "save_kdbx4"))]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    fn key() -> GenericArray<u8, U64> {
        crate::crypt::calculate_sha512(&[b"key"])
    }

    /// The lengths of the blocks, as they stand in the stream.
    fn blocks(stream: &[u8]) -> Vec<usize> {
        let mut stream = Bytes::new(stream);
        std::iter::from_fn(|| {
            stream.take(32)?;
            stream.with_length().map(|block| block.len())
        })
        .collect()
    }

    fn written(data: &[u8]) -> Vec<u8> {
        let mut stream = Vec::new();
        write_hmac_block_stream(data, &key(), &mut stream).unwrap();
        stream
    }

    /// KeePass and KeePassXC write blocks of this size. The length of one has 32 bits only, and
    /// KeePass reads it as a number with a sign.
    #[test]
    fn a_block_has_a_mebibyte_at_most() {
        for (length, expected) in [
            (0, vec![0]),
            (5, vec![5, 0]),
            (MIB, vec![MIB, 0]),
            (2 * MIB + 7, vec![MIB, MIB, 7, 0]),
        ] {
            let data: Vec<u8> = (0..length).map(|byte| byte as u8).collect();
            let stream = written(&data);
            assert_eq!(blocks(&stream), expected);
            assert!(read_hmac_block_stream(&stream, &key()).unwrap() == data);
        }
    }

    /// The last block is empty. Without it the file was cut, and be it between two blocks.
    #[test]
    fn a_stream_without_its_last_block_was_cut() {
        let block = 36 + MIB;
        let stream = written(&vec![1; 2 * MIB]);
        for length in [0, 1, 36, block - 1, block, block + 1, 2 * block, 2 * block + 35] {
            let result = read_hmac_block_stream(&stream[..length], &key());
            assert!(matches!(result, Err(BlockStreamError::Eof)), "{}", length);
        }
    }
}
