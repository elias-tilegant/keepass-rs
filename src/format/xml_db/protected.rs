//! The values a file encrypts once more, passwords above all.
//!
//! All of them share one stream, in the order they stand in the document, and nothing says where in
//! it a value begins. If a single one is left out, every value after it comes out wrong, and nobody
//! notices. So they are decrypted here, all in one go, before anything is made of the document.
//! What it has twice, too deep or under a name nobody knows can be left out after that.

use std::{borrow::Cow, io::Write};

use base64::{engine::general_purpose::STANDARD, write::EncoderWriter, Engine as _};
use quick_xml::{
    escape::escape,
    events::{attributes::AttrError, BytesStart, Event},
    Reader, Writer, XmlVersion,
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    crypt::{ciphers::Cipher, CryptographyError},
    format::limits::{LimitError, MAX_OPEN_ELEMENTS},
};

#[derive(Debug, Error)]
pub enum UnprotectError {
    #[error("Error base64 decoding protected value: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("Error decrypting protected value: {0}")]
    Decrypt(#[from] CryptographyError),

    #[error("A protected value holds something other than text")]
    NotText,

    #[error(transparent)]
    Limit(#[from] LimitError),

    #[error(transparent)]
    Xml(#[from] quick_xml::Error),
}

impl From<AttrError> for UnprotectError {
    fn from(error: AttrError) -> Self {
        UnprotectError::Xml(error.into())
    }
}

impl From<std::io::Error> for UnprotectError {
    fn from(error: std::io::Error) -> Self {
        UnprotectError::Xml(error.into())
    }
}

/// What an element is to the values in it.
#[derive(Clone, Copy, PartialEq)]
enum Parent {
    /// `String`, which has the `Value` of a field.
    Field,
    /// `Binaries`, which has the attachments of a KDBX 3 file.
    Attachments,
    Other,
}

/// The same document with its protected values decrypted.
///
/// Those of fields and attachments stay in Base64, because they can be what XML cannot hold. Their
/// mark tells so to the code that reads them. Anything else with the mark becomes the text it
/// stands for, as in KeePass.
pub(super) fn unprotect(xml: &[u8], cipher: &mut dyn Cipher) -> Result<Zeroizing<Vec<u8>>, UnprotectError> {
    let mut out = Zeroizing::new(Vec::with_capacity(xml.len()));
    let mut reader = Reader::from_reader(xml);
    let mut writer = Writer::new(&mut *out);
    let mut open = Vec::new();
    loop {
        let event = reader.read_event()?;
        match &event {
            Event::Start(element) if is_protected(element)? => {
                let value = Zeroizing::new(cipher.decrypt(&read_value(&mut reader)?)?);
                let stays_base64 = matches!(
                    (open.last(), element.local_name().as_ref()),
                    (Some(Parent::Field), b"Value") | (Some(Parent::Attachments), b"Binary")
                );
                let end = element.to_end().into_owned();
                writer.write_event(event.borrow())?;
                if stays_base64 {
                    let mut encoder = EncoderWriter::new(writer.get_mut(), &STANDARD);
                    encoder.write_all(&value)?;
                    encoder.finish()?;
                } else {
                    let text = Zeroizing::new(String::from_utf8_lossy(&value).into_owned());
                    writer.get_mut().write_all(escape(text.as_str()).as_bytes())?;
                }
                writer.write_event(Event::End(end))?;
                continue;
            }
            Event::Start(element) => {
                open.push(match element.local_name().as_ref() {
                    b"String" => Parent::Field,
                    b"Binaries" => Parent::Attachments,
                    _ => Parent::Other,
                });
                if open.len() > MAX_OPEN_ELEMENTS {
                    return Err(LimitError::TooDeep.into());
                }
            }
            Event::End(_) => {
                open.pop();
            }
            Event::Eof => break,
            _ => {}
        }
        let is_end = matches!(event, Event::End(_));
        writer.write_event(event)?;
        // What comes after the document is not read. It can be the padding of a cipher.
        if is_end && open.is_empty() {
            break;
        }
    }
    Ok(out)
}

/// Whether an element has the mark of an encrypted value. The code that reads fields and
/// attachments takes the same for true.
fn is_protected(element: &BytesStart) -> Result<bool, UnprotectError> {
    let mut protected = false;
    for attribute in element.attributes() {
        let attribute = attribute?;
        if attribute.key.local_name().as_ref() == b"Protected" {
            let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
            protected |= value == "1" || value.eq_ignore_ascii_case("true");
        }
    }
    Ok(protected)
}

/// The encrypted bytes of a value, whose start was read already. The text can have line breaks.
fn read_value(reader: &mut Reader<&[u8]>) -> Result<Vec<u8>, UnprotectError> {
    let mut text = Cow::Borrowed(&b""[..]);
    loop {
        let part = match reader.read_event()? {
            Event::Text(part) => part.into_inner(),
            Event::CData(part) => part.into_inner(),
            Event::GeneralRef(name) => {
                let character = name.resolve_char_ref()?.ok_or(UnprotectError::NotText)?;
                Cow::Owned(character.to_string().into_bytes())
            }
            Event::Comment(_) | Event::PI(_) => continue,
            Event::End(_) => break,
            _ => return Err(UnprotectError::NotText),
        };
        // An attachment is one long text. It is not copied.
        if text.is_empty() {
            text = part;
        } else {
            text.to_mut().extend_from_slice(&part);
        }
    }
    if text.iter().any(u8::is_ascii_whitespace) {
        text.to_mut().retain(|byte| !byte.is_ascii_whitespace());
    }
    Ok(STANDARD.decode(text)?)
}
