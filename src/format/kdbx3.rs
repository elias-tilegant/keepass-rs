use crate::{
    compression::{UnpackError, Unpacked},
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    crypt::{calculate_sha256, ciphers::Cipher, CryptographyError},
    db::{Database, DatabaseFormatError, DatabaseOpenError},
    format::{
        bytes::{u32_at_start, u64_at_start, Bytes},
        limits::{most_unpacked, LimitError},
        DatabaseVersion,
    },
    key::{DatabaseKey, DatabaseKeyError},
};

use thiserror::Error;

use std::convert::TryFrom;

/// The number of bytes the contents begin with that tell a wrong password.
const STREAM_START_SIZE: usize = 32;

#[derive(Debug)]
struct KDBX3Header {
    // https://gist.github.com/msmuenchen/9318327
    outer_cipher: OuterCipherConfig,
    compression: CompressionConfig,
    master_seed: Vec<u8>,

    transform_seed: Vec<u8>,
    kdf_config: KdfConfig,

    outer_iv: Vec<u8>,
    protected_stream_key: Vec<u8>,
    stream_start: Vec<u8>,
    inner_cipher: InnerCipherConfig,
    body_start: usize,
}

fn parse_outer_header(data: &[u8]) -> Result<KDBX3Header, Kdbx3OuterHeaderError> {
    let mut outer_cipher: Option<OuterCipherConfig> = None;
    let mut compression: Option<CompressionConfig> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut transform_seed: Option<Vec<u8>> = None;
    let mut transform_rounds: Option<u64> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut protected_stream_key: Option<Vec<u8>> = None;
    let mut stream_start: Option<Vec<u8>> = None;
    let mut inner_cipher: Option<InnerCipherConfig> = None;

    // skip over the version header
    let mut fields = Bytes::new(data);
    fields
        .take(DatabaseVersion::get_version_header_size())
        .ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;

    // parse header
    loop {
        // parse header blocks.
        //
        // every block is a triplet of (3 + entry_length) bytes with this structure:
        //
        // (
        //   entry_type: u8,                        // a numeric entry type identifier
        //   entry_length: u16,                     // length of the entry buffer
        //   entry_buffer: [u8; entry_length]       // the entry buffer
        // )

        let entry_type = fields.u8().ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;
        let entry_length = fields.u16().ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;
        let entry_buffer = fields
            .take(entry_length as usize)
            .ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;

        match entry_type {
            // END - finished parsing header
            0 => {
                break;
            }

            // COMMENT
            1 => {}

            // CIPHERID - a UUID specifying which cipher suite
            //            should be used to encrypt the payload
            2 => {
                outer_cipher = Some(OuterCipherConfig::try_from(entry_buffer)?);
            }

            // COMPRESSIONFLAGS - first byte determines compression of payload
            3 => {
                let id = u32_at_start(entry_buffer).ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;
                compression = Some(CompressionConfig::try_from(id)?);
            }

            // MASTERSEED - Master seed for deriving the master key
            4 => master_seed = Some(entry_buffer.to_vec()),

            // TRANSFORMSEED - Seed used in deriving the transformed key
            5 => transform_seed = Some(entry_buffer.to_vec()),

            // TRANSFORMROUNDS - Number of rounds used in derivation of transformed key
            6 => {
                let rounds = u64_at_start(entry_buffer).ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;
                transform_rounds = Some(rounds);
            }

            // ENCRYPTIONIV - Initialization Vector for decrypting the payload
            7 => outer_iv = Some(entry_buffer.to_vec()),

            // PROTECTEDSTREAMKEY - Key for decrypting the inner protected values
            8 => protected_stream_key = Some(entry_buffer.to_vec()),

            // STREAMSTARTBYTES - First bytes of decrypted payload (to check correct decryption)
            9 => stream_start = Some(entry_buffer.to_vec()),

            // INNERRANDOMSTREAMID - specifies which cipher suite
            //                       to use for decrypting the inner protected values
            10 => {
                let id = u32_at_start(entry_buffer).ok_or(Kdbx3OuterHeaderError::UnexpectedEof)?;
                inner_cipher = Some(InnerCipherConfig::try_from(id)?);
            }

            _ => {
                return Err(Kdbx3OuterHeaderError::InvalidOuterHeaderEntry(entry_type));
            }
        };
    }

    // at this point, the header needs to be fully defined - unwrap options and return errors if
    // something is missing

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx3OuterHeaderError> {
        v.ok_or(Kdbx3OuterHeaderError::IncompleteOuterHeader(err))
    }

    let outer_cipher = get_or_err(outer_cipher, "Outer Cipher ID")?;
    let compression = get_or_err(compression, "Compression ID")?;
    let master_seed = get_or_err(master_seed, "Master seed")?;
    let transform_seed = get_or_err(transform_seed, "Transform seed")?;
    let transform_rounds = get_or_err(transform_rounds, "Number of transformation rounds")?;
    let outer_iv = get_or_err(outer_iv, "Outer cipher IV")?;
    let protected_stream_key = get_or_err(protected_stream_key, "Protected stream key")?;
    let stream_start = get_or_err(stream_start, "Stream start bytes")?;
    let inner_cipher = get_or_err(inner_cipher, "Inner cipher ID")?;

    // KeePass writes 32 bytes and compares as many. With none at all, every password would fit.
    if stream_start.len() != STREAM_START_SIZE {
        return Err(Kdbx3OuterHeaderError::IncompleteOuterHeader("Stream start bytes"));
    }

    // KDF type is always AES for KDBX3
    let kdf_config = KdfConfig::Aes {
        rounds: transform_rounds,
    };

    Ok(KDBX3Header {
        outer_cipher,
        compression,
        master_seed,
        transform_seed,
        kdf_config,
        outer_iv,
        protected_stream_key,
        stream_start,
        inner_cipher,
        body_start: data.len() - fields.rest().len(),
    })
}

#[derive(Debug, Error)]
pub enum Kdbx3OuterHeaderError {
    #[error("Unexpected end of file while parsing outer header")]
    UnexpectedEof,

    #[error(transparent)]
    InnerCipher(#[from] crate::config::InnerCipherConfigError),

    #[error(transparent)]
    OuterCipher(#[from] crate::config::OuterCipherConfigError),

    #[error(transparent)]
    Compression(#[from] crate::config::CompressionConfigError),

    #[error("Encountered invalid outer header entry with type {0}")]
    InvalidOuterHeaderEntry(u8),

    #[error("Outer header is missing {0}")]
    IncompleteOuterHeader(&'static str),
}

/// Open, decrypt and parse a KeePass database from a source and a password
pub(crate) fn parse_kdbx3(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    let (config, mut inner_decryptor, xml, left) = decrypt_kdbx3(data, db_key)?;

    // Parse XML data blocks
    let mut db = crate::format::xml_db::parse_xml(xml, Vec::new(), &mut *inner_decryptor, left)
        .map_err(Kdbx3OpenError::Xml)?;

    db.config = config;

    Ok(db)
}

/// Open and decrypt a KeePass KDBX3 database from a source and a password. With the XML comes how
/// many bytes the attachments in it may unpack to.
#[allow(clippy::type_complexity)]
pub(crate) fn decrypt_kdbx3(
    data: &[u8],
    db_key: &DatabaseKey,
) -> Result<(DatabaseConfig, Box<dyn Cipher>, Vec<u8>, usize), DatabaseOpenError> {
    let version = DatabaseVersion::parse(data)?;
    let header = parse_outer_header(data).map_err(Kdbx3OpenError::OuterHeader)?;

    let inner_decryptor = header.inner_cipher.get_cipher(&header.protected_stream_key)?;

    let config = DatabaseConfig {
        version,
        outer_cipher_config: header.outer_cipher,
        compression_config: header.compression,
        inner_cipher_config: header.inner_cipher,
        kdf_config: header.kdf_config,
        public_custom_data: Default::default(),
    };

    // Turn enums into appropriate trait objects
    let compression = config.compression_config.get_compression();

    // Rest of file after header is payload
    let payload_encrypted = data
        .get(header.body_start..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    // derive master key from composite key, transform_seed, transform_rounds and master_seed
    let key_elements = db_key.get_key_elements()?;
    let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
    let composite_key = calculate_sha256(&key_elements);

    // transform the key
    let transformed_key = config
        .kdf_config
        .get_kdf_seeded(&header.transform_seed)
        .transform_key(&composite_key)?;

    let master_key = calculate_sha256(&[header.master_seed.as_ref(), &transformed_key]);

    let outer_iv = &header.outer_iv;
    let decrypt = |start: Option<&[u8]>| {
        let mut cipher = config.outer_cipher_config.get_cipher(&master_key, outer_iv)?;
        match start {
            Some(start) => cipher.decrypt_start(start),
            None => cipher.decrypt(payload_encrypted),
        }
    };

    // Check the key by the first bytes alone. What is wrong with the rest is not the key.
    let start = payload_encrypted
        .get(..STREAM_START_SIZE)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;
    if decrypt(Some(start)).map_err(Kdbx3OpenError::Payload)? != header.stream_start {
        return Err(DatabaseKeyError::IncorrectKey.into());
    }

    // Decrypt payload
    let payload = decrypt(None).map_err(Kdbx3OpenError::Payload)?;
    let mut payload = Bytes::new(&payload);
    payload
        .take(STREAM_START_SIZE)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let mut buf = Vec::new();

    let mut block_index = 0;
    loop {
        // Parse blocks in payload.
        //
        // Each block is a tuple of size (40 + block_size) with structure:
        //
        // (
        //   block_id: u32,                                 // a numeric block ID (starts at 0)
        //   block_hash: [u8, 32],                          // SHA256 of block_buffer_compressed
        //   block_size: u32,                               // block_size size in bytes
        //   block_buffer_compressed: [u8, block_size]      // Block data, possibly compressed
        // )

        let _block_id = payload.u32().ok_or(DatabaseOpenError::UnexpectedEof)?;
        let block_hash = payload.take(32).ok_or(DatabaseOpenError::UnexpectedEof)?;
        let block_buffer_compressed = payload.with_length().ok_or(DatabaseOpenError::UnexpectedEof)?;

        // A block with size 0 means we have hit EOF
        if block_buffer_compressed.is_empty() {
            break;
        }

        // Test block hash
        let block_hash_check = calculate_sha256(&[block_buffer_compressed]);
        if block_hash != block_hash_check.as_slice() {
            return Err(Kdbx3OpenError::BlockHashMismatch(block_index).into());
        }

        // Decompress block_buffer_compressed
        buf.extend_from_slice(block_buffer_compressed);

        block_index += 1;
    }

    let (xml, left) = Unpacked::new(&*compression, &buf, most_unpacked(buf.len()))
        .rest()
        .map_err(Kdbx3OpenError::Unpack)?;

    Ok((config, inner_decryptor, xml, left))
}

#[derive(Debug, Error)]
pub enum Kdbx3OpenError {
    #[error(transparent)]
    OuterHeader(#[from] Kdbx3OuterHeaderError),

    #[error("error decrypting the contents: {0}")]
    Payload(#[from] CryptographyError),

    #[error("block hash mismatch at block index {0}")]
    BlockHashMismatch(usize),

    #[error("error unpacking the contents: {0}")]
    Unpack(#[from] UnpackError),

    #[error(transparent)]
    Xml(#[from] crate::format::xml_db::ParseXmlError),
}

impl Kdbx3OpenError {
    fn limit(&self) -> Option<LimitError> {
        match self {
            Kdbx3OpenError::Unpack(UnpackError::Limit(limit)) => Some(*limit),
            Kdbx3OpenError::Xml(error) => error.limit(),
            _ => None,
        }
    }
}

impl From<Kdbx3OpenError> for DatabaseOpenError {
    fn from(error: Kdbx3OpenError) -> Self {
        match error.limit() {
            Some(limit) => DatabaseOpenError::Limit(limit),
            None => DatabaseOpenError::Format(DatabaseFormatError::Kdbx3(error)),
        }
    }
}
