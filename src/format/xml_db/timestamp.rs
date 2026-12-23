use base64::{engine::general_purpose as base64_engine, Engine as _};
use chrono::{DateTime, NaiveDateTime};
use serde::{Deserialize, Serialize, Serializer};

/// In KDBX4, timestamps are stored as seconds, Base64 encoded, since 0001-01-01 00:00:00.
/// This function returns the epoch baseline used by KDBX for date serialization.
pub fn get_epoch_baseline() -> chrono::NaiveDateTime {
    #[allow(clippy::unwrap_used)] // This is a known constant, so unwrap is safe here.
    chrono::NaiveDateTime::parse_from_str("0001-01-01T00:00:00", "%Y-%m-%dT%H:%M:%S").unwrap()
}

/// The last second KeePass knows. It has no year after 9999, as it has none before 1.
fn latest_time() -> chrono::NaiveDateTime {
    #[allow(clippy::unwrap_used)] // This is a known constant, so unwrap is safe here.
    chrono::NaiveDateTime::parse_from_str("9999-12-31T23:59:59", "%Y-%m-%dT%H:%M:%S").unwrap()
}

/// A time as the seconds KDBX 4 counts, or those of the nearest time KeePass knows.
fn to_seconds(time: NaiveDateTime) -> i64 {
    let time = time.clamp(get_epoch_baseline(), latest_time());
    (time - get_epoch_baseline()).num_seconds()
}

/// The reverse of [to_seconds], for any number a file can hold.
fn from_seconds(seconds: i64) -> NaiveDateTime {
    let seconds = seconds.clamp(0, to_seconds(latest_time()));
    get_epoch_baseline() + chrono::Duration::seconds(seconds)
}

#[derive(Debug, Clone, Copy)]
pub enum TimestampMode {
    Base64,
    Iso8601,
}

#[derive(Debug)]
pub struct Timestamp {
    pub mode: TimestampMode,
    pub time: NaiveDateTime,
}

impl Timestamp {
    pub fn new_base64(time: NaiveDateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Base64,
            time,
        }
    }

    pub fn new_iso8601(time: NaiveDateTime) -> Self {
        Timestamp {
            mode: TimestampMode::Iso8601,
            time,
        }
    }

    /// Read a time in either form. `None` is a text that is empty or neither of them.
    ///
    /// KeePass and KeePassXC fill up a number that is too short with zeros and leave out what is
    /// too much. A time outside the years KeePass knows becomes the nearest one inside, so that
    /// nobody who works with it later runs into the end of a calendar.
    pub fn read(text: &str) -> Option<Self> {
        if text.is_empty() {
            return None;
        }
        let iso = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%SZ")
            .or_else(|_| DateTime::parse_from_rfc3339(text).map(|time| time.naive_utc()));
        if let Ok(time) = iso {
            return Some(Timestamp::new_iso8601(
                time.clamp(get_epoch_baseline(), latest_time()),
            ));
        }

        let bytes = base64_engine::STANDARD.decode(text).ok()?;
        let mut seconds = [0; 8];
        for (to, from) in seconds.iter_mut().zip(bytes) {
            *to = from;
        }
        Some(Timestamp::new_base64(from_seconds(i64::from_le_bytes(seconds))))
    }
}

impl From<Timestamp> for NaiveDateTime {
    fn from(t: Timestamp) -> Self {
        t.time
    }
}

impl From<NaiveDateTime> for Timestamp {
    fn from(t: NaiveDateTime) -> Self {
        // KDBX 4 mandates base64-encoded i64 seconds (since 0001-01-01) for
        // every timestamp element. KeePass2 enforces this strictly and rejects
        // ISO 8601 with "Die Eingabe ist keine gültige Base-64-Zeichenfolge"
        // (it tries `Convert.FromBase64String` on the timestamp). KeePassXC is
        // more forgiving and will read either form. Defaulting to Base64 here
        // keeps cross-client interop. ISO 8601 mode is still available via
        // `Timestamp::new_iso8601` for KDBX 3 callers.
        Timestamp::new_base64(t)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        Timestamp::read(&text).ok_or_else(|| serde::de::Error::custom("not a time"))
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.mode {
            TimestampMode::Iso8601 => {
                let s = self.time.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                serializer.serialize_str(&s)
            }
            TimestampMode::Base64 => {
                let b64 = base64_engine::STANDARD.encode(to_seconds(self.time).to_le_bytes());
                serializer.serialize_str(&b64)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Test<T>(T);

    #[test]
    fn test_deserialize_timestamp_iso8601() {
        let ts_str = "2023-10-05T12:34:56Z";
        let ts: Timestamp = quick_xml::de::from_str(&format!("{}", ts_str)).unwrap();
        assert_eq!(
            ts.time,
            NaiveDateTime::parse_from_str("2023-10-05T12:34:56", "%Y-%m-%dT%H:%M:%S").unwrap()
        );
        match ts.mode {
            TimestampMode::Iso8601 => (),
            _ => panic!("Expected Iso8601 mode"),
        }
    }

    #[test]
    fn test_deserialize_timestamp_base64() {
        let ts_str = "AQAAAAAAAAA="; // Base64 for 1 second since epoch
        let ts: Timestamp = quick_xml::de::from_str(&format!("{}", ts_str)).unwrap();
        assert_eq!(ts.time, get_epoch_baseline() + chrono::Duration::seconds(1));
        match ts.mode {
            TimestampMode::Base64 => (),
            _ => panic!("Expected Base64 mode"),
        }
    }

    #[test]
    fn test_serialize_timestamp_iso8601() {
        let ts = Timestamp {
            mode: TimestampMode::Iso8601,
            time: NaiveDateTime::parse_from_str("2023-10-05T12:34:56", "%Y-%m-%dT%H:%M:%S").unwrap(),
        };
        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>2023-10-05T12:34:56Z</Test>");
    }

    #[test]
    fn test_serialize_timestamp_base64() {
        let ts = Timestamp {
            mode: TimestampMode::Base64,
            time: get_epoch_baseline() + chrono::Duration::seconds(1),
        };

        let serialized = quick_xml::se::to_string(&Test(ts)).unwrap();
        assert_eq!(serialized, "<Test>AQAAAAAAAAA=</Test>");
    }

    /// Something can add to the last time KeePass knows after the file was read.
    #[test]
    fn a_time_past_the_last_one_is_written_as_the_last_one() {
        let written = |time| quick_xml::se::to_string(&Test(Timestamp::new_base64(time))).unwrap();
        let past = latest_time() + chrono::Duration::seconds(1);
        assert_eq!(written(past), written(latest_time()));
        let before = get_epoch_baseline() - chrono::Duration::seconds(1);
        assert_eq!(written(before), "<Test>AAAAAAAAAAA=</Test>");
    }
}
