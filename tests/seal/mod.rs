//! Builds whole KDBX files out of parts a test can choose freely: header fields, inner header and
//! XML. Everything is sealed with the right hashes and keys, so that a damaged part reaches the
//! code that reads it. None of the code under test is used here.
#![allow(dead_code)] // not every test needs all of it

use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20::ChaCha20;
use cipher::{BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use keepass::DatabaseKey;
use salsa20::Salsa20;
use sha2::{Digest, Sha256, Sha512};
use std::{convert::TryInto, io::Write};

const PASSWORD: &str = "test";
const MASTER_SEED: [u8; 32] = [1; 32];
const KDF_SEED: [u8; 32] = [2; 32];
const KDF_ROUNDS: u64 = 1;
const OUTER_IV: [u8; 12] = [3; 12];
const INNER_KEY: [u8; 32] = [4; 32];
const STREAM_START: [u8; 32] = [5; 32];

const CHACHA20: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];
const AES: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const TWOFISH: [u8; 16] = [
    0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c,
];
const AES_KDF: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];

pub fn key() -> DatabaseKey {
    DatabaseKey::new().with_password(PASSWORD)
}

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut digest = Sha256::new();
    parts.iter().for_each(|part| digest.update(part));
    digest.finalize().to_vec()
}

fn sha512(parts: &[&[u8]]) -> Vec<u8> {
    let mut digest = Sha512::new();
    parts.iter().for_each(|part| digest.update(part));
    digest.finalize().to_vec()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    parts.iter().for_each(|part| mac.update(part));
    mac.finalize().into_bytes().to_vec()
}

fn chacha20(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut data = data.to_vec();
    ChaCha20::new_from_slices(key, &OUTER_IV)
        .unwrap()
        .apply_keystream(&mut data);
    data
}

/// The ciphers a file can be encrypted with as a whole.
#[derive(Clone, Copy, Debug)]
pub enum Outer {
    ChaCha20,
    Aes,
    Twofish,
}

impl Outer {
    pub const ALL: [Outer; 3] = [Outer::ChaCha20, Outer::Aes, Outer::Twofish];

    /// The fields of its number and of its initialization vector.
    fn fields(self, field: impl Fn(u8, &[u8]) -> Vec<u8>) -> Vec<u8> {
        match self {
            Outer::ChaCha20 => [field(2, &CHACHA20), field(7, &OUTER_IV)].concat(),
            Outer::Aes => [field(2, &AES), field(7, &[3; 16])].concat(),
            Outer::Twofish => [field(2, &TWOFISH), field(7, &[3; 16])].concat(),
        }
    }

    fn encrypt(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        use cipher::block_padding::Pkcs7;
        match self {
            Outer::ChaCha20 => chacha20(key, data),
            Outer::Aes => cbc::Encryptor::<Aes256>::new_from_slices(key, &[3; 16])
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(data),
            Outer::Twofish => cbc::Encryptor::<twofish::Twofish>::new_from_slices(key, &[3; 16])
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(data),
        }
    }
}

/// The ciphers a file can encrypt single values with.
#[derive(Clone, Copy, Debug)]
pub enum InnerStream {
    Salsa20,
    ChaCha20,
}

impl InnerStream {
    pub const ALL: [InnerStream; 2] = [InnerStream::Salsa20, InnerStream::ChaCha20];

    /// Its number in the header.
    fn number(self) -> [u8; 4] {
        match self {
            InnerStream::Salsa20 => 2_u32,
            InnerStream::ChaCha20 => 3,
        }
        .to_le_bytes()
    }

    /// Encrypt what stands between `{{` and `}}`, one after the other as it stands in the document.
    /// `{{base64:` stands in front of bytes in Base64.
    pub fn protect(self, xml: &str) -> String {
        let hash = sha512(&[&INNER_KEY]);
        let mut salsa20 = Salsa20::new_from_slices(
            &sha256(&[&INNER_KEY]),
            &[0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a],
        )
        .unwrap();
        let mut chacha20 = ChaCha20::new_from_slices(&hash[..32], &hash[32..44]).unwrap();

        let mut parts = xml.split("{{");
        let mut out = parts.next().unwrap().to_string();
        for part in parts {
            let (value, rest) = part.split_once("}}").unwrap();
            let mut value = match value.strip_prefix("base64:") {
                Some(bytes) => STANDARD.decode(bytes).unwrap(),
                None => value.as_bytes().to_vec(),
            };
            match self {
                InnerStream::Salsa20 => salsa20.apply_keystream(&mut value),
                InnerStream::ChaCha20 => chacha20.apply_keystream(&mut value),
            }
            out += &base64(value);
            out += rest;
        }
        out
    }
}

fn composite_key() -> Vec<u8> {
    sha256(&[&sha256(&[PASSWORD.as_bytes()])])
}

/// A key after AES-KDF with [KDF_SEED] and [KDF_ROUNDS].
fn transformed_key(composite: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new_from_slice(&KDF_SEED).unwrap();
    let mut halves = Vec::new();
    for half in composite.chunks(16) {
        let mut block = half.try_into().unwrap();
        for _ in 0..KDF_ROUNDS {
            cipher.encrypt_block(&mut block);
        }
        halves.extend_from_slice(&block);
    }
    sha256(&[&halves])
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

pub fn base64(data: impl AsRef<[u8]>) -> String {
    STANDARD.encode(data)
}

/// One value of a variant dictionary: its type, its name and its bytes.
pub fn variant(kind: u8, name: &str, value: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend((name.len() as u32).to_le_bytes());
    out.extend(name.as_bytes());
    out.extend((value.len() as u32).to_le_bytes());
    out.extend(value);
    out
}

/// One field of an inner header or of the outer header of a KDBX 4 file.
pub fn field(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend((value.len() as u32).to_le_bytes());
    out.extend(value);
    out
}

/// One field of the outer header of a KDBX 3 file.
fn short_field(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend((value.len() as u16).to_le_bytes());
    out.extend(value);
    out
}

fn replaced(bytes: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let at = bytes.windows(old.len()).position(|part| part == old).unwrap();
    [&bytes[..at], new, &bytes[at + old.len()..]].concat()
}

/// The parts of a KDBX 4 file. `new` gives a valid one.
#[derive(Clone)]
pub struct Kdbx4 {
    /// The outer header, from the signature to its end field.
    pub header: Vec<u8>,
    pub inner_header: Vec<u8>,
    pub xml: Vec<u8>,
    outer: Outer,
}

impl Kdbx4 {
    pub fn new(xml: impl AsRef<[u8]>) -> Self {
        Kdbx4 {
            header: Self::header_with(&Self::kdf_parameters()),
            inner_header: [
                field(1, &3u32.to_le_bytes()), // the inner stream is ChaCha20
                field(2, &INNER_KEY),
                field(0, &[]),
            ]
            .concat(),
            xml: xml.as_ref().to_vec(),
            outer: Outer::ChaCha20,
        }
    }

    /// A file with this document, its values in `{{` and `}}` encrypted with this cipher.
    pub fn protected(xml: &str, stream: InnerStream) -> Self {
        let mut file = Self::new(stream.protect(xml));
        file.inner_header[5..9].copy_from_slice(&stream.number());
        file
    }

    pub fn encrypted_with(mut self, outer: Outer) -> Self {
        self.header = replaced(&self.header, &self.outer.fields(field), &outer.fields(field));
        self.outer = outer;
        self
    }

    pub fn kdf_parameters() -> Vec<u8> {
        let mut out = vec![0x00, 0x01];
        out.extend(variant(0x42, "$UUID", &AES_KDF));
        out.extend(variant(0x05, "R", &KDF_ROUNDS.to_le_bytes()));
        out.extend(variant(0x42, "S", &KDF_SEED));
        out.push(0);
        out
    }

    pub fn header_with(kdf_parameters: &[u8]) -> Vec<u8> {
        [
            vec![
                0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x04, 0x00,
            ],
            Outer::ChaCha20.fields(field),
            field(3, &1u32.to_le_bytes()), // gzip
            field(4, &MASTER_SEED),
            field(11, kdf_parameters),
            field(0, b"\r\n\r\n"),
        ]
        .concat()
    }

    /// Put these files in front of the end of the inner header.
    pub fn with_binaries<'a>(mut self, binaries: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let end = self.inner_header.split_off(self.inner_header.len() - 5);
        for binary in binaries {
            self.inner_header.extend(field(3, &[&[0], binary].concat()));
        }
        self.inner_header.extend(end);
        self
    }

    pub fn seal(&self) -> Vec<u8> {
        self.seal_payload(&gzip(&[self.inner_header.as_slice(), &self.xml].concat()))
    }

    /// Seal bytes that take the place of the compressed inner header and XML.
    pub fn seal_payload(&self, compressed: &[u8]) -> Vec<u8> {
        let transformed = transformed_key(&composite_key());
        let master_key = sha256(&[&MASTER_SEED, &transformed]);
        let hmac_key = sha512(&[&MASTER_SEED, &transformed, &[1]]);
        let block_key = |index: u64| sha512(&[&index.to_le_bytes(), &hmac_key]);

        let mut file = self.header.clone();
        file.extend(sha256(&[&self.header]));
        file.extend(hmac(&block_key(u64::MAX), &[&self.header]));
        let encrypted = self.outer.encrypt(&master_key, compressed);
        for (index, &block) in [encrypted.as_slice(), &[]].iter().enumerate() {
            let index = index as u64;
            let size = (block.len() as u32).to_le_bytes();
            file.extend(hmac(&block_key(index), &[&index.to_le_bytes(), &size, block]));
            file.extend(size);
            file.extend(block);
        }
        file
    }
}

/// The parts of a KDBX 3 file. `new` gives a valid one.
#[derive(Clone)]
pub struct Kdbx3 {
    /// The outer header, from the signature to its end field.
    pub header: Vec<u8>,
    pub xml: Vec<u8>,
    outer: Outer,
}

impl Kdbx3 {
    pub fn new(xml: impl AsRef<[u8]>) -> Self {
        Kdbx3 {
            header: Self::header_with_stream_start(&STREAM_START),
            xml: xml.as_ref().to_vec(),
            outer: Outer::ChaCha20,
        }
    }

    /// A file with this document, its values in `{{` and `}}` encrypted with this cipher.
    pub fn protected(xml: &str, stream: InnerStream) -> Self {
        let mut file = Self::new(stream.protect(xml));
        // Only the end field stands after it, with four bytes of its own.
        let end = file.header.len() - 7;
        file.header[end - 4..end].copy_from_slice(&stream.number());
        file
    }

    pub fn encrypted_with(mut self, outer: Outer) -> Self {
        let (old, new) = (self.outer.fields(short_field), outer.fields(short_field));
        self.header = replaced(&self.header, &old, &new);
        self.outer = outer;
        self
    }

    pub fn header_with_stream_start(stream_start: &[u8]) -> Vec<u8> {
        let field = short_field;
        [
            vec![
                0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x03, 0x00,
            ],
            Outer::ChaCha20.fields(short_field),
            field(3, &1u32.to_le_bytes()), // gzip
            field(4, &MASTER_SEED),
            field(5, &KDF_SEED),
            field(6, &KDF_ROUNDS.to_le_bytes()),
            field(8, &INNER_KEY),
            field(9, stream_start),
            field(10, &3u32.to_le_bytes()), // the inner stream is ChaCha20
            field(0, b"\r\n\r\n"),
        ]
        .concat()
    }

    pub fn seal(&self) -> Vec<u8> {
        self.seal_packed(&gzip(&self.xml))
    }

    /// Seal bytes that take the place of the compressed XML.
    pub fn seal_packed(&self, compressed: &[u8]) -> Vec<u8> {
        let mut payload = STREAM_START.to_vec();
        for (index, &block) in [compressed, &[]].iter().enumerate() {
            payload.extend((index as u32).to_le_bytes());
            payload.extend(if block.is_empty() {
                vec![0; 32]
            } else {
                sha256(&[block])
            });
            payload.extend((block.len() as u32).to_le_bytes());
            payload.extend(block);
        }
        self.seal_payload(&payload)
    }

    /// Seal bytes that take the place of the stream start and the blocks.
    pub fn seal_payload(&self, payload: &[u8]) -> Vec<u8> {
        let master_key = sha256(&[&MASTER_SEED, &transformed_key(&composite_key())]);
        [self.header.clone(), self.outer.encrypt(&master_key, payload)].concat()
    }
}

/// A KDB file (KeePass 1) with these groups and entries, each written with [kdb_field].
pub fn kdb(groups: &[Vec<u8>], entries: &[Vec<u8>]) -> Vec<u8> {
    kdb_with_payload(
        groups.len() as u32,
        entries.len() as u32,
        &[groups.concat(), entries.concat()].concat(),
    )
}

pub fn kdb_with_payload(groups: u32, entries: u32, payload: &[u8]) -> Vec<u8> {
    let iv = [6; 16];
    let master_key = sha256(&[
        &MASTER_SEED[..16],
        &transformed_key(&sha256(&[PASSWORD.as_bytes()])),
    ]);
    let encrypted = cbc::Encryptor::<Aes256>::new_from_slices(&master_key, &iv)
        .unwrap()
        .encrypt_padded_vec::<cipher::block_padding::Pkcs7>(payload);
    [
        vec![0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5],
        2u32.to_le_bytes().to_vec(), // AES
        vec![0x04, 0x00, 0x03, 0x00],
        MASTER_SEED[..16].to_vec(),
        iv.to_vec(),
        groups.to_le_bytes().to_vec(),
        entries.to_le_bytes().to_vec(),
        sha256(&[payload]),
        KDF_SEED.to_vec(),
        (KDF_ROUNDS as u32).to_le_bytes().to_vec(),
        encrypted,
    ]
    .concat()
}

pub fn kdb_field(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut out = kind.to_le_bytes().to_vec();
    out.extend((value.len() as u32).to_le_bytes());
    out.extend(value);
    out
}

pub fn kdb_group(number: u32, level: u16) -> Vec<u8> {
    [
        kdb_field(1, &number.to_le_bytes()),
        kdb_field(2, b"Group\0"),
        kdb_field(8, &level.to_le_bytes()),
        kdb_field(0xffff, &[]),
    ]
    .concat()
}

/// A document with these children in its first group.
pub fn document(children: &str) -> String {
    document_with("", children)
}

/// A document with these children in `Meta` and in its first group.
pub fn document_with(meta: &str, children: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeePassFile><Meta><Generator>Test</Generator>{meta}</Meta>\
         <Root><Group><UUID>{}</UUID><Name>Root</Name>{children}</Group></Root></KeePassFile>",
        id(0)
    )
}

/// The Base64 form of an id made from a number.
pub fn id(number: u128) -> String {
    base64((number + (0x0a << 120)).to_be_bytes())
}
