//! Keyset ("seek") pagination over `(updated_at DESC, id DESC)`.
//!
//! The cursor is an opaque, stateless token encoding the sort key of the last
//! row on the previous page. The next page is `WHERE (updated_at, id) < cursor`,
//! which is an index seek on `notes_live_recent_idx`: cost does not grow with
//! page depth (unlike OFFSET, which reads and discards every skipped row), and
//! inserts between requests cannot cause skipped or duplicated rows.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::AppError;

pub const DEFAULT_LIMIT: u32 = 20;
pub const MAX_LIMIT: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub updated_at: OffsetDateTime,
    pub id: Uuid,
}

impl Cursor {
    pub fn encode(&self) -> String {
        // Postgres timestamps have microsecond precision, so micros round-trip exactly.
        let micros = self.updated_at.unix_timestamp_nanos() / 1_000;
        URL_SAFE_NO_PAD.encode(format!("{micros}.{}", self.id))
    }

    pub fn decode(token: &str) -> Result<Self, AppError> {
        let invalid = || AppError::BadRequest("invalid cursor".into());
        let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
        let raw = std::str::from_utf8(&raw).map_err(|_| invalid())?;
        let (micros, id) = raw.split_once('.').ok_or_else(invalid)?;
        // i64 micros spans every representable date; widening before scaling
        // means the multiplication cannot overflow on hostile input.
        let micros: i64 = micros.parse().map_err(|_| invalid())?;
        Ok(Self {
            updated_at: OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000)
                .map_err(|_| invalid())?,
            id: id.parse().map_err(|_| invalid())?,
        })
    }
}

pub fn clamp_limit(requested: Option<u32>) -> Result<u32, AppError> {
    match requested {
        None => Ok(DEFAULT_LIMIT),
        Some(n @ 1..=MAX_LIMIT) => Ok(n),
        Some(_) => Err(AppError::BadRequest(format!(
            "limit must be between 1 and {MAX_LIMIT}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips() {
        let c = Cursor {
            updated_at: OffsetDateTime::from_unix_timestamp_nanos(1_766_880_000_123_456_000)
                .unwrap(),
            id: Uuid::now_v7(),
        };
        assert_eq!(Cursor::decode(&c.encode()).unwrap(), c);
    }

    #[test]
    fn garbage_cursor_is_rejected() {
        assert!(Cursor::decode("not-a-cursor").is_err());
        assert!(Cursor::decode(&URL_SAFE_NO_PAD.encode("12.nope")).is_err());
    }

    #[test]
    fn limit_bounds() {
        assert_eq!(clamp_limit(None).unwrap(), DEFAULT_LIMIT);
        assert_eq!(clamp_limit(Some(100)).unwrap(), 100);
        assert!(clamp_limit(Some(0)).is_err());
        assert!(clamp_limit(Some(101)).is_err());
    }
}

#[cfg(test)]
mod properties {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use proptest::prelude::*;
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{Cursor, MAX_LIMIT, clamp_limit};

    /// 0001-01-01 .. 9999-12-31, in microseconds: what both Postgres and `time` represent.
    const MIN_MICROS: i64 = -62_135_596_800_000_000;
    const MAX_MICROS: i64 = 253_402_300_799_999_999;

    proptest! {
        #[test]
        fn cursors_round_trip(micros in MIN_MICROS..=MAX_MICROS, id in any::<u128>()) {
            let cursor = Cursor {
                updated_at: OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000)
                    .unwrap(),
                id: Uuid::from_u128(id),
            };
            prop_assert_eq!(Cursor::decode(&cursor.encode()).unwrap(), cursor);
        }

        /// Cursors come straight from clients: no input may panic the decoder.
        #[test]
        fn decoding_arbitrary_text_never_panics(token in any::<String>()) {
            let _ = Cursor::decode(&token);
        }

        /// Well-formed base64 around junk reaches the inner parser.
        #[test]
        fn decoding_arbitrary_payloads_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
            let _ = Cursor::decode(&URL_SAFE_NO_PAD.encode(bytes));
        }

        /// Correctly shaped payloads with out-of-range numbers must be rejected, not panic.
        #[test]
        fn decoding_out_of_range_timestamps_never_panics(micros in any::<i128>(), id in any::<u128>()) {
            let token = URL_SAFE_NO_PAD.encode(format!("{micros}.{}", Uuid::from_u128(id)));
            let _ = Cursor::decode(&token);
        }

        #[test]
        fn limit_is_accepted_exactly_when_in_range(n in any::<u32>()) {
            prop_assert_eq!(clamp_limit(Some(n)).is_ok(), (1..=MAX_LIMIT).contains(&n));
        }
    }
}
