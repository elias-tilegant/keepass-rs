//! Parse the kdbx4 format

use std::{
    convert::{TryFrom, TryInto},
    io::ErrorKind,
};

use byteorder::{ByteOrder, LittleEndian};
use thiserror::Error;

use crate::{
    compression::{UnpackError, Unpacked},
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    crypt::{self, ciphers::Cipher, CryptographyError},
    db::{Database, DatabaseFormatError, DatabaseOpenError, Value},
    format::{
        bytes::{u32_at_start, Bytes},
        hmac_block_stream,
        kdbx4::{
            KDBX4OuterHeader, HEADER_COMMENT, HEADER_COMPRESSION_ID, HEADER_ENCRYPTION_IV, HEADER_END,
            HEADER_KDF_PARAMS, HEADER_MASTER_SEED, HEADER_OUTER_ENCRYPTION_ID, HEADER_PUBLIC_CUSTOM_DATA,
            INNER_HEADER_BINARY_ATTACHMENTS, INNER_HEADER_END, INNER_HEADER_RANDOM_STREAM_ID,
            INNER_HEADER_RANDOM_STREAM_KEY,
        },
        limits::{check_attachments, most_unpacked, LimitError},
        variant_dictionary::VariantDictionary,
        DatabaseVersion,
    },
    key::{DatabaseKey, DatabaseKeyError},
};

use super::KDBX4InnerHeader;

/// Open, decrypt and parse a KeePass database from a source and key elements
pub(crate) fn parse_kdbx4(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    let (config, header_attachments, mut inner_decryptor, xml, left) = decrypt_kdbx4(data, db_key)?;

    let mut db = crate::format::xml_db::parse_xml(xml, header_attachments, &mut *inner_decryptor, left)
        .map_err(Kdbx4OpenError::Xml)?;

    db.config = config;

    Ok(db)
}

/// Decrypt a KDBX4 file and return the inner cleartext XML, no further
/// XML→Database parsing. Intended for diagnostics - comparing what the
/// crate's writer produces against what KeePass2/XC expect on read.
///
/// Returns the XML bytes (typically UTF-8). Caller can `String::from_utf8_lossy`.
pub fn debug_decrypt_to_xml(data: &[u8], key: &DatabaseKey) -> Result<Vec<u8>, DatabaseOpenError> {
    let (_config, _attachments, _inner, xml, _left) = decrypt_kdbx4(data, key)?;
    Ok(xml)
}

/// Open and decrypt a KeePass KDBX4 database from a source and key elements. With the XML comes how
/// many bytes any attachments in it may unpack to.
#[allow(clippy::type_complexity)]
pub(crate) fn decrypt_kdbx4(
    data: &[u8],
    db_key: &DatabaseKey,
) -> Result<
    (
        DatabaseConfig,
        Vec<Value<Vec<u8>>>,
        Box<dyn Cipher>,
        Vec<u8>,
        usize,
    ),
    DatabaseOpenError,
> {
    let version = DatabaseVersion::parse(data)?;

    // parse header
    let (outer_header, inner_header_start) = parse_outer_header(data).map_err(Kdbx4OpenError::OuterHeader)?;

    // split file into segments:
    //      header_data         - The outer header data
    //      header_sha256       - A Sha256 hash of header_data (for verification of header integrity)
    //      header_hmac         - A HMAC of the header_data (for verification of the key_elements)
    //      hmac_block_stream   - A HMAC-verified block stream of encrypted and compressed blocks
    let header_data = &data[0..inner_header_start];

    let header_sha256 = data
        .get(inner_header_start..(inner_header_start + 32))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let header_hmac = data
        .get((inner_header_start + 32)..(inner_header_start + 64))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let hmac_block_stream = data
        .get((inner_header_start + 64)..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    // verify header
    if header_sha256 != crypt::calculate_sha256(&[header_data]).as_slice() {
        return Err(Kdbx4OpenError::HeaderHashMismatch.into());
    }

    #[cfg(feature = "challenge_response")]
    let db_key = db_key.clone().perform_challenge(&outer_header.kdf_seed)?;

    // derive master key from composite key, transform_seed, transform_rounds and master_seed
    let key_elements = db_key.get_key_elements()?;
    let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
    let composite_key = crypt::calculate_sha256(&key_elements);
    let transformed_key = outer_header
        .kdf_config
        .get_kdf_seeded(&outer_header.kdf_seed)
        .transform_key(&composite_key)?;
    let master_key = crypt::calculate_sha256(&[outer_header.master_seed.as_ref(), &transformed_key]);

    // verify credentials
    let hmac_key = crypt::calculate_sha512(&[
        &outer_header.master_seed,
        &transformed_key,
        &hmac_block_stream::HMAC_KEY_END,
    ]);
    let header_hmac_key = hmac_block_stream::get_hmac_block_key(u64::MAX, &hmac_key);
    if header_hmac
        != crypt::calculate_hmac(&[header_data], &header_hmac_key)
            .expect("HMAC block key always correctly sized")
            .as_slice()
    {
        return Err(DatabaseKeyError::IncorrectKey.into());
    }

    // read encrypted payload from hmac-verified block stream
    let payload_encrypted = hmac_block_stream::read_hmac_block_stream(hmac_block_stream, &hmac_key)
        .map_err(Kdbx4OpenError::BlockStream)?;

    // Decrypt and decompress encrypted payload
    let payload_compressed = outer_header
        .outer_cipher_config
        .get_cipher(&master_key, &outer_header.outer_iv)
        .and_then(|mut cipher| cipher.decrypt(&payload_encrypted))
        .map_err(Kdbx4OpenError::Payload)?;

    drop(payload_encrypted);

    // The inner header and the XML after it are unpacked while they are read, so that an attachment
    // is in memory once.
    let compression = outer_header.compression_config.get_compression();
    let limit = most_unpacked(payload_compressed.len());
    let mut payload = Unpacked::new(&*compression, &payload_compressed, limit);
    let (header_attachments, inner_header) =
        parse_inner_header(&mut payload).map_err(Kdbx4OpenError::InnerHeader)?;
    let (xml, left) = payload.rest().map_err(Kdbx4OpenError::Unpack)?;
    drop(payload_compressed);

    // initialize the inner decryptor
    let inner_decryptor = inner_header
        .inner_random_stream
        .get_cipher(&inner_header.inner_random_stream_key)?;

    let config = DatabaseConfig {
        version,
        outer_cipher_config: outer_header.outer_cipher_config,
        compression_config: outer_header.compression_config,
        inner_cipher_config: inner_header.inner_random_stream,
        kdf_config: outer_header.kdf_config,
        public_custom_data: outer_header.public_custom_data,
    };

    Ok((config, header_attachments, inner_decryptor, xml, left))
}

fn parse_outer_header(data: &[u8]) -> Result<(KDBX4OuterHeader, usize), Kdbx4OuterHeaderError> {
    // skip over the version header
    let mut pos = DatabaseVersion::get_version_header_size();

    let mut outer_cipher: Option<OuterCipherConfig> = None;
    let mut compression_config: Option<CompressionConfig> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut kdf_config: Option<KdfConfig> = None;
    let mut kdf_seed: Option<Vec<u8>> = None;
    let mut public_custom_data: Option<VariantDictionary> = None;

    // parse header
    loop {
        // parse header blocks.
        //
        // every block is a triplet of (3 + entry_length) bytes with this structure:
        //
        // (
        //   entry_type: u8,                        // a numeric entry type identifier
        //   entry_length: u32,                     // length of the entry buffer
        //   entry_buffer: [u8; entry_length]       // the entry buffer
        // )

        let entry_type = data.get(pos).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let entry_length = data
            .get(pos + 1..(pos + 5))
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;

        let entry_buffer = data
            .get((pos + 5)..(pos + 5 + entry_length))
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        pos += 5 + entry_length;

        match *entry_type {
            HEADER_END => {
                break;
            }

            HEADER_COMMENT => {}

            HEADER_OUTER_ENCRYPTION_ID => {
                outer_cipher = Some(OuterCipherConfig::try_from(entry_buffer)?);
            }

            HEADER_COMPRESSION_ID => {
                let id = u32_at_start(entry_buffer).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
                compression_config = Some(CompressionConfig::try_from(id)?);
            }

            HEADER_MASTER_SEED => master_seed = Some(entry_buffer.to_vec()),

            HEADER_ENCRYPTION_IV => outer_iv = Some(entry_buffer.to_vec()),

            HEADER_KDF_PARAMS => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseKdfConfig)?;

                let (kconf, kseed) = vd.try_into()?;
                kdf_config = Some(kconf);
                kdf_seed = Some(kseed)
            }

            HEADER_PUBLIC_CUSTOM_DATA => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseCustomData)?;

                public_custom_data = Some(vd)
            }

            _ => return Err(Kdbx4OuterHeaderError::InvalidEntry(*entry_type)),
        };
    }

    // at this point, the header needs to be fully defined - unwrap options and return errors if
    // something is missing

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4OuterHeaderError> {
        v.ok_or(Kdbx4OuterHeaderError::Incomplete(err))
    }

    let outer_cipher_config = get_or_err(outer_cipher, "Outer Cipher ID")?;
    let compression_config = get_or_err(compression_config, "Compression ID")?;
    let master_seed = get_or_err(master_seed, "Master seed")?;
    let outer_iv = get_or_err(outer_iv, "Outer IV")?;
    let kdf_config = get_or_err(kdf_config, "Key Derivation Function Parameters")?;
    let kdf_seed = get_or_err(kdf_seed, "Key Derivation Function Seed")?;

    Ok((
        KDBX4OuterHeader {
            outer_cipher_config,
            compression_config,
            master_seed,
            outer_iv,
            kdf_config,
            kdf_seed,
            public_custom_data,
        },
        pos,
    ))
}

#[derive(Debug, Error)]
pub enum Kdbx4OuterHeaderError {
    #[error("Unexpected end of file while parsing outer header")]
    UnexpectedEof,

    #[error(transparent)]
    OuterCipherConfig(#[from] crate::config::OuterCipherConfigError),

    #[error(transparent)]
    CompressionConfig(#[from] crate::config::CompressionConfigError),

    #[error("error parsing KDF config: {0}")]
    ParseKdfConfig(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    #[error("error parsing public custom data: {0}")]
    ParseCustomData(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    #[error(transparent)]
    KdfConfig(#[from] crate::config::KdfConfigError),

    #[error("Invalid outer header entry: {0}")]
    InvalidEntry(u8),

    #[error("Outer header incomplete - missing {0}")]
    Incomplete(&'static str),
}

#[allow(clippy::type_complexity)]
fn parse_inner_header(
    payload: &mut Unpacked,
) -> Result<(Vec<Value<Vec<u8>>>, KDBX4InnerHeader), Kdbx4InnerHeaderError> {
    let mut inner_random_stream = None;
    let mut inner_random_stream_key = None;
    let mut header_attachments = Vec::new();

    loop {
        let start = payload.take(5)?;
        let mut start = Bytes::new(&start);
        let entry_type = start.u8().ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let entry_length = start.u32().ok_or(Kdbx4InnerHeaderError::UnexpectedEof)? as usize;

        // An attachment has flags in front, which are not a part of it.
        if entry_type == INNER_HEADER_BINARY_ATTACHMENTS {
            let length = entry_length
                .checked_sub(1)
                .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
            let protected = payload.take(1)?.iter().any(|flags| flags & 0x01 != 0);
            let data = payload.take(length)?;
            header_attachments.push(if protected {
                Value::protected(data)
            } else {
                Value::unprotected(data)
            });
            // Many small ones take far more memory than they have bytes.
            check_attachments(header_attachments.len()).map_err(UnpackError::Limit)?;
            continue;
        }

        let entry_buffer = payload.take(entry_length)?;
        match entry_type {
            INNER_HEADER_END => break,

            INNER_HEADER_RANDOM_STREAM_ID => {
                let id = u32_at_start(&entry_buffer).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
                inner_random_stream = Some(InnerCipherConfig::try_from(id)?);
            }

            INNER_HEADER_RANDOM_STREAM_KEY => inner_random_stream_key = Some(entry_buffer),

            _ => {
                return Err(Kdbx4InnerHeaderError::InvalidEntry(entry_type));
            }
        }
    }

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4InnerHeaderError> {
        v.ok_or(Kdbx4InnerHeaderError::Incomplete(err))
    }

    let inner_random_stream = get_or_err(inner_random_stream, "Inner random stream")?;
    let inner_random_stream_key = get_or_err(inner_random_stream_key, "Inner random stream key")?;

    let inner_header = KDBX4InnerHeader {
        inner_random_stream,
        inner_random_stream_key,
    };

    Ok((header_attachments, inner_header))
}

#[derive(Debug, Error)]
pub enum Kdbx4InnerHeaderError {
    #[error("Unexpected end of file while parsing inner header")]
    UnexpectedEof,

    #[error(transparent)]
    Unpack(UnpackError),

    #[error(transparent)]
    InnerCipherConfig(#[from] crate::config::InnerCipherConfigError),

    #[error("Invalid inner header entry: {0}")]
    InvalidEntry(u8),

    #[error("Inner header incomplete - missing {0}")]
    Incomplete(&'static str),
}

impl From<UnpackError> for Kdbx4InnerHeaderError {
    fn from(error: UnpackError) -> Self {
        match error {
            UnpackError::Io(error) if error.kind() == ErrorKind::UnexpectedEof => {
                Kdbx4InnerHeaderError::UnexpectedEof
            }
            error => Kdbx4InnerHeaderError::Unpack(error),
        }
    }
}

#[derive(Debug, Error)]
pub enum Kdbx4OpenError {
    #[error(transparent)]
    Xml(#[from] crate::format::xml_db::ParseXmlError),

    #[error(transparent)]
    OuterHeader(#[from] Kdbx4OuterHeaderError),

    #[error(transparent)]
    InnerHeader(#[from] Kdbx4InnerHeaderError),

    #[error("Header hash mismatch - the header may be corrupted")]
    HeaderHashMismatch,

    #[error(transparent)]
    BlockStream(#[from] hmac_block_stream::BlockStreamError),

    #[error("error decrypting the contents: {0}")]
    Payload(#[from] CryptographyError),

    #[error("error unpacking the contents: {0}")]
    Unpack(#[from] UnpackError),
}

impl Kdbx4OpenError {
    fn limit(&self) -> Option<LimitError> {
        match self {
            Kdbx4OpenError::InnerHeader(Kdbx4InnerHeaderError::Unpack(UnpackError::Limit(limit)))
            | Kdbx4OpenError::Unpack(UnpackError::Limit(limit)) => Some(*limit),
            Kdbx4OpenError::Xml(error) => error.limit(),
            _ => None,
        }
    }
}

impl From<Kdbx4OpenError> for DatabaseOpenError {
    fn from(error: Kdbx4OpenError) -> Self {
        match error.limit() {
            Some(limit) => DatabaseOpenError::Limit(limit),
            None => DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(error)),
        }
    }
}
