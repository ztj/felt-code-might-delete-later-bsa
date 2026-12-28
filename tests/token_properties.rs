//! Property tests for token verification: the service's front door.

use std::collections::BTreeSet;

use notes_service::{
    auth::{IdentityClaims, JwtVerifier, MAX_CLAIM_ENTRIES, MAX_IDENTIFIER_CHARS, dev_issuer},
    config::{DEFAULT_AUDIENCE, DEFAULT_ISSUER},
};
use proptest::{prelude::*, sample::Index};
use unicode_normalization::UnicodeNormalization;

const DEV_PRIVATE_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-private.pem");
const DEV_PUBLIC_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-public.pem");
const ROGUE_PRIVATE_KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEICuGNoap519DiHkuf5Xkyz7vn9ZWzxtkG6idGyWOK9Ta
-----END PRIVATE KEY-----
";

fn verifier() -> JwtVerifier {
    JwtVerifier::from_public_pem(DEV_PUBLIC_KEY, DEFAULT_ISSUER, DEFAULT_AUDIENCE).unwrap()
}

/// Well-formed identities, with duplicates and any order in the lists.
fn identity() -> impl Strategy<Value = IdentityClaims> {
    (
        "[a-z][a-z0-9._-]{0,20}",
        prop::collection::vec("[a-z]{1,3}", 0..6),
        prop::collection::vec("[a-z]{1,2}:[a-z]{1,2}", 0..4),
    )
        .prop_map(|(sub, teams, perms)| IdentityClaims { sub, teams, perms })
}

/// Any strings at all, biased toward the edge cases the rule cares about.
fn anything() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => "[a-z]{1,8}",
        1 => any::<String>(),
        1 => "[ \t\n]?[a-z]{0,4}[\u{0}-\u{1f}\u{7f}-\u{9f} ]?[a-z]{0,4}[ \t\n]?",
        1 => Just(String::new()),
        1 => (MAX_IDENTIFIER_CHARS - 1..=MAX_IDENTIFIER_CHARS + 1).prop_map(|n| "é".repeat(n)),
        // Canonically equivalent spellings: precomposed (NFC) and not.
        1 => "[a-z]{0,3}(\u{e9}|e\u{301}|\u{c5}|\u{212b}|a\u{30a})[a-z]{0,3}",
    ]
}

/// The identifier rule, restated independently of the implementation.
fn well_formed(s: &str) -> bool {
    (1..=MAX_IDENTIFIER_CHARS).contains(&s.chars().count())
        && !s.starts_with(char::is_whitespace)
        && !s.ends_with(char::is_whitespace)
        && !s.chars().any(char::is_control)
        && s.nfc().eq(s.chars())
}

fn canonical(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn mint(key: &[u8], who: &IdentityClaims) -> String {
    dev_issuer::mint(key, who, DEFAULT_ISSUER, DEFAULT_AUDIENCE, 300).unwrap()
}

proptest! {
    /// Genuine tokens carry identity through, as its canonical form: teams
    /// and permissions sorted, duplicates dropped.
    #[test]
    fn genuine_tokens_yield_the_canonical_identity(who in identity()) {
        let principal = verifier().verify(&mint(DEV_PRIVATE_KEY, &who)).unwrap();
        prop_assert_eq!(principal.username(), who.sub.as_str());
        prop_assert_eq!(principal.teams().to_vec(), canonical(&who.teams));
        prop_assert_eq!(principal.perms().to_vec(), canonical(&who.perms));
    }

    /// Order and repetition in the claims never change who the caller is.
    #[test]
    fn claim_order_and_duplicates_do_not_matter(who in identity(), seed in any::<u64>()) {
        let mut shuffled = who.clone();
        shuffled.teams.extend(who.teams.iter().cloned());
        let rotate = usize::try_from(seed % 7).unwrap();
        if !shuffled.teams.is_empty() {
            let len = shuffled.teams.len();
            shuffled.teams.rotate_left(rotate % len);
        }
        shuffled.perms.reverse();
        let original = verifier().verify(&mint(DEV_PRIVATE_KEY, &who)).unwrap();
        let reordered = verifier().verify(&mint(DEV_PRIVATE_KEY, &shuffled)).unwrap();
        prop_assert_eq!(original, reordered);
    }

    /// A token is accepted exactly when every identifier in it is well formed
    /// and the lists are within bounds.
    #[test]
    fn claims_are_accepted_exactly_when_well_formed(
        sub in anything(),
        teams in prop::collection::vec(anything(), 0..4),
        perms in prop::collection::vec(anything(), 0..3),
        oversized in prop::option::of(Just(MAX_CLAIM_ENTRIES + 1)),
    ) {
        let mut who = IdentityClaims { sub, teams, perms };
        if let Some(n) = oversized {
            who.teams = (0..n).map(|i| format!("t{i}")).collect();
        }
        let expected = well_formed(&who.sub)
            && who.teams.len() <= MAX_CLAIM_ENTRIES
            && who.perms.len() <= MAX_CLAIM_ENTRIES
            && who.teams.iter().chain(&who.perms).all(|e| well_formed(e));
        let verdict = verifier().verify(&mint(DEV_PRIVATE_KEY, &who));
        prop_assert_eq!(verdict.is_ok(), expected, "{:?}", who);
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
