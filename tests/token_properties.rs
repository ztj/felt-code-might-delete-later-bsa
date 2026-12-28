//! Property tests for token verification: the service's front door.

use notes_service::{
    auth::{IdentityClaims, JwtVerifier, dev_issuer},
    config::{DEFAULT_AUDIENCE, DEFAULT_ISSUER},
};
use proptest::{prelude::*, sample::Index};

const DEV_PRIVATE_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-private.pem");
const DEV_PUBLIC_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-public.pem");
const ROGUE_PRIVATE_KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEICuGNoap519DiHkuf5Xkyz7vn9ZWzxtkG6idGyWOK9Ta
-----END PRIVATE KEY-----
";

fn verifier() -> JwtVerifier {
    JwtVerifier::from_public_pem(DEV_PUBLIC_KEY, DEFAULT_ISSUER, DEFAULT_AUDIENCE).unwrap()
}

fn identity() -> impl Strategy<Value = IdentityClaims> {
    (
        "[a-z][a-z0-9._-]{0,20}",
        prop::collection::vec("[a-z]{1,10}", 0..4),
        prop::collection::vec("[a-z]{1,8}:[a-z]{1,8}", 0..3),
    )
        .prop_map(|(sub, teams, perms)| IdentityClaims { sub, teams, perms })
}

fn mint(key: &[u8], who: &IdentityClaims) -> String {
    dev_issuer::mint(key, who, DEFAULT_ISSUER, DEFAULT_AUDIENCE, 300).unwrap()
}

proptest! {
    /// Genuine tokens carry identity, teams and permissions through unchanged.
    #[test]
    fn genuine_tokens_round_trip(who in identity()) {
        let principal = verifier().verify(&mint(DEV_PRIVATE_KEY, &who)).unwrap();
        prop_assert_eq!(principal.username, who.sub);
        prop_assert_eq!(principal.teams, who.teams);
        prop_assert_eq!(principal.perms, who.perms);
    }

    /// Whatever it claims, a token signed by any other key is rejected.
    #[test]
    fn foreign_signatures_are_rejected(who in identity()) {
        prop_assert!(verifier().verify(&mint(ROGUE_PRIVATE_KEY, &who)).is_err());
    }

    /// Changing any single character of a genuine token invalidates it.
    #[test]
    fn any_single_character_change_is_rejected(
        who in identity(),
        at in any::<Index>(),
        replacement in prop::sample::select(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.".chars().collect::<Vec<_>>(),
        ),
    ) {
        let token = mint(DEV_PRIVATE_KEY, &who);
        let mut chars: Vec<char> = token.chars().collect();
        let i = at.index(chars.len());
        prop_assume!(chars[i] != replacement);
        chars[i] = replacement;
        let tampered: String = chars.into_iter().collect();
        prop_assert!(verifier().verify(&tampered).is_err(), "accepted {}", tampered);
    }

    #[test]
    fn arbitrary_strings_are_rejected(token in any::<String>()) {
        prop_assert!(verifier().verify(&token).is_err());
    }
}
