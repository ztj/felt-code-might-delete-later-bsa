//! Authentication: verifying caller identity from a signed JWT.
//!
//! This service holds no user or team records. An external identity provider
//! (out of scope here) authenticates people and issues short-lived tokens
//! signed with its Ed25519 private key. We only hold the matching public key,
//! so we can verify tokens but never mint them. The token carries everything
//! authorization needs: who the caller is, which teams they belong to, and any
//! special permissions.
//!
//! For local development and tests, [`dev_issuer`] stands in for that provider.

use axum::{extract::FromRequestParts, http::request::Parts};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::{Deserialize, Serialize};
use unicode_normalization::{UnicodeNormalization, is_nfc};

use crate::{AppState, error::AppError};

/// Permission that allows widening a note's visibility beyond its owning team
/// (to specific other teams, or to everyone).
pub const PERM_SHARE: &str = "notes:share";

/// Longest username, team or permission name, in characters.
pub const MAX_IDENTIFIER_CHARS: usize = 100;
/// Most teams, or permissions, one token may carry.
pub const MAX_CLAIM_ENTRIES: usize = 100;

/// Check that `value` is a well-formed identifier: a username, team or
/// permission name. These are compared and stored exactly, so anything that
/// could make two spellings of one name, or smuggle in invisible state, is
/// refused: 1-[`MAX_IDENTIFIER_CHARS`] characters, no leading or trailing
/// whitespace, no control characters, and in Unicode Normalization Form C
/// (so `café` has one encoding, not a precomposed and a decomposed one).
///
/// Token claims must already satisfy this: silently normalizing them could
/// merge two subjects the identity provider keeps apart. Values from request
/// bodies and queries go through [`canonical_identifier`] first.
///
/// # Errors
///
/// A message naming `what` and the broken rule.
pub fn check_identifier(what: &str, value: &str) -> Result<(), String> {
    let len = value.chars().count();
    if len == 0 || len > MAX_IDENTIFIER_CHARS {
        Err(format!(
            "{what} must be 1-{MAX_IDENTIFIER_CHARS} characters"
        ))
    } else if value.trim() != value {
        Err(format!("{what} must not start or end with whitespace"))
    } else if value.chars().any(char::is_control) {
        Err(format!("{what} must not contain control characters"))
    } else if !is_nfc(value) {
        Err(format!("{what} must be in Unicode NFC form"))
    } else {
        Ok(())
    }
}

/// The canonical form of an identifier typed into a request: NFC, trimmed.
/// The result still has to pass [`check_identifier`].
#[must_use]
pub fn canonical_identifier(raw: &str) -> String {
    raw.nfc().collect::<String>().trim().to_owned()
}

/// The identity-bearing claims this service reads from a token.
/// Standard claims (`exp`, `iss`, `aud`, `nbf`) are checked by the verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityClaims {
    /// Username, the stable identifier we store as a note's owner.
    pub sub: String,
    #[serde(default)]
    pub teams: Vec<String>,
    #[serde(default)]
    pub perms: Vec<String>,
}

/// The authenticated caller of a request.
///
/// Built only by [`Principal::from_claims`], so every principal is canonical:
/// valid identifiers, and teams and permissions sorted without duplicates.
/// Two tokens naming the same identity always yield the same principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    username: String,
    teams: Vec<String>,
    perms: Vec<String>,
}

impl Principal {
    /// Validate and canonicalize a token's identity claims.
    ///
    /// # Errors
    ///
    /// A message naming the first malformed claim.
    pub fn from_claims(claims: IdentityClaims) -> Result<Self, String> {
        check_identifier("sub", &claims.sub)?;
        Ok(Self {
            username: claims.sub,
            teams: canonical_set("teams", claims.teams)?,
            perms: canonical_set("perms", claims.perms)?,
        })
    }

    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Sorted, without duplicates.
    #[must_use]
    pub fn teams(&self) -> &[String] {
        &self.teams
    }

    /// Sorted, without duplicates.
    #[must_use]
    pub fn perms(&self) -> &[String] {
        &self.perms
    }

    #[must_use]
    pub fn is_member(&self, team: &str) -> bool {
        self.teams.iter().any(|t| t == team)
    }

    #[must_use]
    pub fn can_share(&self) -> bool {
        self.perms.iter().any(|p| p == PERM_SHARE)
    }
}

/// Validate each entry, then sort and deduplicate: order and repetition in a
/// token carry no meaning, so they are not kept as state.
fn canonical_set(what: &str, mut entries: Vec<String>) -> Result<Vec<String>, String> {
    if entries.len() > MAX_CLAIM_ENTRIES {
        return Err(format!("{what} has more than {MAX_CLAIM_ENTRIES} entries"));
    }
    for entry in &entries {
        check_identifier(&format!("each of {what}"), entry)?;
    }
    entries.sort();
    entries.dedup();
    Ok(entries)
}

pub struct JwtVerifier {
    key: DecodingKey,
    validation: Validation,
}

impl JwtVerifier {
    /// Build a verifier that trusts tokens signed by the holder of `pem`'s
    /// private key, for the given issuer and audience.
    ///
    /// # Errors
    ///
    /// Fails if `pem` is not a PEM-encoded Ed25519 public key.
    pub fn from_public_pem(pem: &[u8], issuer: &str, audience: &str) -> anyhow::Result<Self> {
        let key = DecodingKey::from_ed_pem(pem)?;
        // Pin the algorithm: never let the token header choose it.
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.leeway = 30;
        Ok(Self { key, validation })
    }

    /// Check a token's signature and claims and return the caller it names.
    ///
    /// # Errors
    ///
    /// [`AppError::Unauthorized`] if the token is malformed, signed by another
    /// key, expired, for another issuer or audience, or carries a malformed
    /// identity (see [`Principal::from_claims`]).
    pub fn verify(&self, token: &str) -> Result<Principal, AppError> {
        let data = decode::<IdentityClaims>(token, &self.key, &self.validation).map_err(|e| {
            tracing::debug!(error = %e, "rejected token");
            AppError::Unauthorized("invalid or expired token".into())
        })?;
        Principal::from_claims(data.claims).map_err(|reason| {
            tracing::debug!(%reason, "rejected token claims");
            AppError::Unauthorized(format!("malformed token claims: {reason}"))
        })
    }
}

impl FromRequestParts<AppState> for Principal {
    type Rejection = AppError;

    // Verification is synchronous, so hand back a ready future rather than an
    // `async fn` that never awaits.
    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(principal_from_parts(parts, &state.verifier))
    }
}

fn principal_from_parts(parts: &Parts, verifier: &JwtVerifier) -> Result<Principal, AppError> {
    let header = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or_else(|| AppError::Unauthorized("missing bearer token".into()))?
        .to_str()
        .map_err(|_| AppError::Unauthorized("malformed Authorization header".into()))?;
    let (scheme, token) = header
        .split_once(' ')
        .ok_or_else(|| AppError::Unauthorized("malformed Authorization header".into()))?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(AppError::Unauthorized(
            "Authorization scheme must be Bearer".into(),
        ));
    }
    verifier.verify(token.trim())
}

/// DEVELOPMENT STUB for the external identity provider.
///
/// Used by the `mint-token` binary and by tests. Production deployments would
/// never hold a private key; tokens come from the real `IdP`.
pub mod dev_issuer {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde::Serialize;

    use super::IdentityClaims;

    #[derive(Serialize)]
    struct TokenClaims<'a> {
        #[serde(flatten)]
        identity: &'a IdentityClaims,
        iss: &'a str,
        aud: &'a str,
        iat: i64,
        exp: i64,
    }

    /// Sign a token for `identity`, valid for `ttl_secs` (negative = already expired).
    ///
    /// # Errors
    ///
    /// Fails if `private_pem` is not a PEM-encoded Ed25519 private key.
    pub fn mint(
        private_pem: &[u8],
        identity: &IdentityClaims,
        issuer: &str,
        audience: &str,
        ttl_secs: i64,
    ) -> anyhow::Result<String> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let claims = TokenClaims {
            identity,
            iss: issuer,
            aud: audience,
            iat: now,
            exp: now + ttl_secs,
        };
        let key = EncodingKey::from_ed_pem(private_pem)?;
        Ok(encode(&Header::new(Algorithm::EdDSA), &claims, &key)?)
    }
}

#[cfg(test)]
mod tests {
    use super::{canonical_identifier, check_identifier};

    const PRECOMPOSED: &str = "caf\u{e9}";
    const DECOMPOSED: &str = "cafe\u{301}";

    #[test]
    fn identifiers_must_be_nfc() {
        assert!(check_identifier("team", PRECOMPOSED).is_ok());
        let err = check_identifier("team", DECOMPOSED).unwrap_err();
        assert!(err.contains("NFC"), "{err}");
        // U+212B ANGSTROM SIGN is canonically U+00C5; only the latter is NFC.
        assert!(check_identifier("team", "\u{212b}").is_err());
        assert!(check_identifier("team", "\u{c5}").is_ok());
    }

    #[test]
    fn request_identifiers_are_canonicalized_before_checking() {
        assert_eq!(
            canonical_identifier(&format!("  {DECOMPOSED} ")),
            PRECOMPOSED
        );
        assert_eq!(canonical_identifier("\u{212b}"), "\u{c5}");
        assert!(check_identifier("team", &canonical_identifier(DECOMPOSED)).is_ok());
    }

    #[test]
    fn other_rules_still_apply() {
        for bad in ["", " ops", "ops ", "o\u{0}ps", "o\u{7}ps", &"x".repeat(101)] {
            assert!(check_identifier("team", bad).is_err(), "accepted {bad:?}");
        }
        assert!(check_identifier("team", &"\u{e9}".repeat(100)).is_ok());
    }
}
