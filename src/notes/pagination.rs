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
        let micros: i128 = micros.parse().map_err(|_| invalid())?;
        Ok(Self {
            updated_at: OffsetDateTime::from_unix_timestamp_nanos(micros * 1_000)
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
