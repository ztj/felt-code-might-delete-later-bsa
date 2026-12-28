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

use crate::{AppState, error::AppError};

/// Permission that allows widening a note's visibility beyond its owning team
/// (to specific other teams, or to everyone).
pub const PERM_SHARE: &str = "notes:share";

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub username: String,
    pub teams: Vec<String>,
    pub perms: Vec<String>,
}

impl Principal {
    #[must_use]
    pub fn is_member(&self, team: &str) -> bool {
        self.teams.iter().any(|t| t == team)
    }

    #[must_use]
    pub fn can_share(&self) -> bool {
        self.perms.iter().any(|p| p == PERM_SHARE)
    }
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
    /// key, expired, for another issuer or audience, or has an empty subject.
    pub fn verify(&self, token: &str) -> Result<Principal, AppError> {
        let data = decode::<IdentityClaims>(token, &self.key, &self.validation).map_err(|e| {
            tracing::debug!(error = %e, "rejected token");
            AppError::Unauthorized("invalid or expired token".into())
        })?;
        let claims = data.claims;
        let username = claims.sub.trim();
        if username.is_empty() {
            return Err(AppError::Unauthorized("token has an empty subject".into()));
        }
        Ok(Principal {
            username: username.to_owned(),
            teams: claims.teams,
            perms: claims.perms,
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
