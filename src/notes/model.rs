//! Note representations: the database row, request bodies, and responses,
//! plus input validation/normalization.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;
use unicode_normalization::UnicodeNormalization;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::policy::{self, Access, NoteAcl};
use crate::{
    auth::{Principal, canonical_identifier, check_identifier},
    error::AppError,
};

pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_BODY_CHARS: usize = 100_000;
pub const MAX_TAGS: usize = 20;
pub const MAX_TAG_CHARS: usize = 40;
pub const MAX_SHARED_TEAMS: usize = 50;
/// What a stored tag consists of: letters, digits and `-_./`. The spec
/// publishes this exact pattern, and the code checks tags with it, so the
/// two cannot disagree about what a letter is (Rust's std and the regex
/// crate can be on different Unicode versions).
pub const TAG_PATTERN: &str = r"^[\p{Alphabetic}\p{N}_./-]+$";
static TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(TAG_PATTERN).expect("TAG_PATTERN is a valid regex"));
pub const EXCERPT_CHARS: i32 = 280;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NoteRow {
    pub id: Uuid,
    pub owner: String,
    pub team: Option<String>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub org_visible: bool,
    pub shared_teams: Vec<String>,
    pub version: i64,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub deleted_at: Option<OffsetDateTime>,
}

impl NoteRow {
    pub fn acl(&self) -> NoteAcl<'_> {
        NoteAcl {
            owner: &self.owner,
            team: self.team.as_deref(),
            org_visible: self.org_visible,
            shared_teams: &self.shared_teams,
        }
    }

    pub fn access_for(&self, p: &Principal) -> Access {
        policy::access(p, self.acl())
    }
}

// ---------- requests ----------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateNote {
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Owning team; omit for a private note. Caller must be a member.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = String)]
    pub team: Option<String>,
}

/// Partial update. Absent fields are left unchanged. Only `team` may be
/// `null` (it has a meaning there); elsewhere `null` would just be a second
/// way of writing "absent", so it is refused.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateNote {
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = String)]
    pub title: Option<String>,
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = String)]
    pub body: Option<String>,
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Vec<String>)]
    pub tags: Option<Vec<String>>,
    /// Absent = unchanged, `null` = make private, `"team"` = move to team (owner only).
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub team: Patch<String>,
}

impl UpdateNote {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.body.is_none()
            && self.tags.is_none()
            && self.team == Patch::Absent
    }
}

/// Full replacement of a note's read-only sharing settings.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SharingUpdate {
    /// Readable by every authenticated user.
    pub org_wide: bool,
    /// Additional teams that may read the note.
    #[serde(default)]
    pub teams: Vec<String>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// Full-text search (websearch syntax: `"exact phrase" -excluded or`).
    pub q: Option<String>,
    pub tag: Option<String>,
    pub team: Option<String>,
    pub owner: Option<String>,
    /// Page size, 1-100 (default 20).
    pub limit: Option<u32>,
    /// `next_cursor` from the previous page.
    pub cursor: Option<String>,
}

/// A PATCH field that distinguishes "not sent" from an explicit `null`.
///
/// Use with `#[serde(default)]`: a missing field never reaches the
/// deserializer and stays [`Patch::Absent`], while `null` becomes
/// [`Patch::Null`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Patch<T> {
    /// Field omitted: leave the current value unchanged.
    #[default]
    Absent,
    /// Explicit `null`: clear the value.
    Null,
    /// Set to this value.
    Value(T),
}

impl<T> Patch<T> {
    /// The new value if this patch changes the field: `None` means "clear it".
    /// Meaningless for [`Patch::Absent`], so callers check that first.
    pub fn into_option(self) -> Option<T> {
        match self {
            Self::Absent | Self::Null => None,
            Self::Value(v) => Some(v),
        }
    }
}

/// For an optional field that may be omitted but not sent as `null`: with
/// `#[serde(default)]` a missing field never reaches this and stays `None`,
/// while `null` fails as the wrong type for `T`.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Patch<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Option::<T>::deserialize(d)?.map_or(Self::Null, Self::Value))
    }
}

// ---------- responses ----------

#[derive(Debug, Serialize, ToSchema)]
pub struct Sharing {
    pub org_wide: bool,
    pub teams: Vec<String>,
}

/// What the caller may do with this note, so clients need not reimplement policy.
#[derive(Debug, Serialize, ToSchema)]
pub struct CallerAccess {
    #[schema(example = "write")]
    pub level: &'static str,
    pub can_edit: bool,
    pub can_delete: bool,
    pub can_share: bool,
}

impl CallerAccess {
    fn new(access: Access, p: &Principal) -> Self {
        Self {
            level: access.as_str(),
            can_edit: access >= Access::Write,
            can_delete: access == Access::Owner,
            can_share: access >= Access::Write && p.can_share(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct NoteResponse {
    pub id: Uuid,
    pub owner: String,
    pub team: Option<String>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub version: i64,
    pub sharing: Sharing,
    pub access: CallerAccess,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl NoteResponse {
    pub fn new(row: NoteRow, p: &Principal) -> Self {
        let access = CallerAccess::new(row.access_for(p), p);
        Self {
            id: row.id,
            owner: row.owner,
            team: row.team,
            title: row.title,
            body: row.body,
            tags: row.tags,
            version: row.version,
            sharing: Sharing {
                org_wide: row.org_visible,
                teams: row.shared_teams,
            },
            access,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// List item: like [`NoteResponse`] but with an excerpt instead of the full body.
#[derive(Debug, Serialize, ToSchema)]
pub struct NoteSummary {
    pub id: Uuid,
    pub owner: String,
    pub team: Option<String>,
    pub title: String,
    pub excerpt: String,
    pub tags: Vec<String>,
    pub version: i64,
    pub sharing: Sharing,
    pub access: CallerAccess,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl NoteSummary {
    /// `row.body` is expected to already be truncated by the list query.
    pub fn new(row: NoteRow, p: &Principal) -> Self {
        let full = NoteResponse::new(row, p);
        Self {
            id: full.id,
            owner: full.owner,
            team: full.team,
            title: full.title,
            excerpt: full.body,
            tags: full.tags,
            version: full.version,
            sharing: full.sharing,
            access: full.access,
            created_at: full.created_at,
            updated_at: full.updated_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Pass as `cursor` to fetch the next page; absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

// ---------- validation ----------

/// Postgres `text` cannot hold U+0000, and valid JSON or a query string can
/// carry it: refuse it at the edge instead of failing in the database.
pub fn reject_nul(field: &str, value: &str) -> Result<(), AppError> {
    if value.contains('\0') {
        return Err(AppError::BadRequest(format!(
            "{field} must not contain NUL characters"
        )));
    }
    Ok(())
}

impl ListParams {
    /// Canonicalize the filters with the same rules as the values they match:
    /// tags as tags, `team` and `owner` as identifiers. `limit` and `cursor`
    /// are checked by the pager.
    pub fn normalize(self) -> Result<Self, AppError> {
        let identifier = |what: &str, raw: Option<String>| {
            raw.map(|v| {
                let v = canonical_identifier(&v);
                check_identifier(what, &v).map_err(AppError::BadRequest)?;
                Ok::<_, AppError>(v)
            })
            .transpose()
        };
        if let Some(q) = &self.q {
            reject_nul("q", q)?;
        }
        Ok(Self {
            tag: self.tag.as_deref().map(normalize_tag).transpose()?,
            team: identifier("team", self.team)?,
            owner: identifier("owner", self.owner)?,
            ..self
        })
    }
}

pub fn validate_title(raw: &str) -> Result<String, AppError> {
    reject_nul("title", raw)?;
    let title = raw.trim();
    let len = title.chars().count();
    if len == 0 || len > MAX_TITLE_CHARS {
        return Err(AppError::BadRequest(format!(
            "title must be 1-{MAX_TITLE_CHARS} characters"
        )));
    }
    Ok(title.to_owned())
}

pub fn validate_body(body: String) -> Result<String, AppError> {
    reject_nul("body", &body)?;
    if body.chars().count() > MAX_BODY_CHARS {
        return Err(AppError::BadRequest(format!(
            "body must be at most {MAX_BODY_CHARS} characters"
        )));
    }
    Ok(body)
}

/// A tag is a case-insensitive label: trimmed, lowercased and in NFC.
pub fn normalize_tag(raw: &str) -> Result<String, AppError> {
    // NFC last: lowercasing can, rarely, leave a string un-normalized.
    let tag: String = raw.trim().to_lowercase().nfc().collect();
    if tag.chars().count() > MAX_TAG_CHARS || !TAG.is_match(&tag) {
        return Err(AppError::BadRequest(format!(
            "invalid tag {tag:?}: tags are 1-{MAX_TAG_CHARS} letters, digits, '-', '_', '.' or '/'"
        )));
    }
    Ok(tag)
}

/// A note's tags: each normalized, then deduplicated and sorted.
pub fn normalize_tags(raw: &[String]) -> Result<Vec<String>, AppError> {
    let mut tags = raw
        .iter()
        .map(|t| normalize_tag(t))
        .collect::<Result<Vec<_>, _>>()?;
    tags.sort();
    tags.dedup();
    if tags.len() > MAX_TAGS {
        return Err(AppError::BadRequest(format!(
            "a note can have at most {MAX_TAGS} tags"
        )));
    }
    Ok(tags)
}

/// Share targets: team identifiers as the `IdP` issues them (see
/// [`check_identifier`]), in canonical form, deduplicated and sorted.
pub fn normalize_teams(raw: &[String]) -> Result<Vec<String>, AppError> {
    let mut teams: Vec<String> = raw.iter().map(|t| canonical_identifier(t)).collect();
    for team in &teams {
        check_identifier("team names", team).map_err(AppError::BadRequest)?;
    }
    teams.sort();
    teams.dedup();
    if teams.len() > MAX_SHARED_TEAMS {
        return Err(AppError::BadRequest(format!(
            "a note can be shared with at most {MAX_SHARED_TEAMS} teams"
        )));
    }
    Ok(teams)
}

/// The caller may only place a note in a team they belong to.
pub fn validate_owning_team(
    p: &Principal,
    team: Option<String>,
) -> Result<Option<String>, AppError> {
    let Some(team) = team.map(|t| canonical_identifier(&t)) else {
        return Ok(None);
    };
    check_identifier("team", &team).map_err(AppError::BadRequest)?;
    if p.is_member(&team) {
        Ok(Some(team))
    } else {
        Err(AppError::Forbidden(format!(
            "you are not a member of team {team:?}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_normalized() {
        let tags = normalize_tags(&[" Rust ".into(), "rust".into(), "api-design".into()]).unwrap();
        assert_eq!(tags, vec!["api-design", "rust"]);
    }

    #[test]
    fn bad_tags_are_rejected() {
        assert!(normalize_tags(&[String::new()]).is_err());
        assert!(normalize_tags(&["has space".into()]).is_err());
        assert!(normalize_tags(&["x".repeat(41)]).is_err());
        assert!(normalize_tags(&(0..21).map(|i| format!("t{i}")).collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn title_is_trimmed_and_bounded() {
        assert_eq!(validate_title("  hi ").unwrap(), "hi");
        assert!(validate_title("   ").is_err());
        assert!(validate_title(&"x".repeat(201)).is_err());
    }

    #[test]
    fn patch_distinguishes_null_team_from_absent() {
        let absent: UpdateNote = serde_json::from_str(r#"{"title":"x"}"#).unwrap();
        assert_eq!(absent.team, Patch::Absent);
        let null: UpdateNote = serde_json::from_str(r#"{"team":null}"#).unwrap();
        assert_eq!(null.team, Patch::Null);
        let set: UpdateNote = serde_json::from_str(r#"{"team":"ops"}"#).unwrap();
        assert_eq!(set.team, Patch::Value("ops".into()));
    }

    /// Elsewhere `null` would only be another way to write "absent".
    #[test]
    fn null_is_refused_where_it_means_nothing() {
        for json in [r#"{"title":null}"#, r#"{"body":null}"#, r#"{"tags":null}"#] {
            let err = serde_json::from_str::<UpdateNote>(json)
                .unwrap_err()
                .to_string();
            assert!(err.contains("invalid type: null"), "{json}: {err}");
        }
        let absent: UpdateNote = serde_json::from_str(r#"{"team":"ops"}"#).unwrap();
        assert!(absent.title.is_none() && absent.body.is_none() && absent.tags.is_none());
        assert!(serde_json::from_str::<CreateNote>(r#"{"title":"x","team":null}"#).is_err());
        let private: CreateNote = serde_json::from_str(r#"{"title":"x"}"#).unwrap();
        assert!(private.team.is_none());
    }
}

#[cfg(test)]
mod properties {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{MAX_TAG_CHARS, MAX_TAGS, MAX_TITLE_CHARS, normalize_tags, validate_title};

    proptest! {
        /// Whatever arrives, accepted tags are canonical: trimmed, lowercase,
        /// bounded, sorted, unique, and normalizing again changes nothing.
        #[test]
        fn accepted_tags_are_canonical(raw in prop::collection::vec(any::<String>(), 0..25)) {
            if let Ok(tags) = normalize_tags(&raw) {
                prop_assert!(tags.len() <= MAX_TAGS);
                prop_assert!(tags.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
                for tag in &tags {
                    prop_assert_eq!(tag, &tag.trim().to_lowercase());
                    prop_assert!(unicode_normalization::is_nfc(tag));
                    prop_assert!((1..=MAX_TAG_CHARS).contains(&tag.chars().count()));
                }
                prop_assert_eq!(normalize_tags(&tags).unwrap(), tags);
            }
        }

        /// Tags made of allowed characters are accepted, as their lowercase set.
        #[test]
        fn well_formed_tags_are_accepted(raw in prop::collection::vec("[A-Za-z0-9_./-]{1,40}", 0..15)) {
            let expected: Vec<String> = raw
                .iter()
                .map(|t| t.to_lowercase())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            prop_assert_eq!(normalize_tags(&raw).unwrap(), expected);
        }

        #[test]
        fn titles_are_trimmed_and_bounded(raw in any::<String>()) {
            let trimmed = raw.trim();
            let len = trimmed.chars().count();
            match validate_title(&raw) {
                Ok(title) => {
                    prop_assert_eq!(title.as_str(), trimmed);
                    prop_assert!((1..=MAX_TITLE_CHARS).contains(&len));
                }
                Err(_) => prop_assert!(len == 0 || len > MAX_TITLE_CHARS || raw.contains('\0')),
            }
        }
    }
}
