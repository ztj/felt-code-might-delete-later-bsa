//! Access policy for a single note: the one place that decides who may do what.
//!
//! The listing query in `repo::list` encodes the same "can read" rule in SQL;
//! tests in `tests/api.rs` check that the two agree.

use crate::auth::Principal;

/// What a caller may do with a note, ordered from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    /// Not visible at all; the API answers 404 so existence is not leaked.
    None,
    /// Shared to one of the caller's teams, or to everyone: read only.
    Read,
    /// Member of the owning team: read and edit content.
    Write,
    /// The owner: everything, including delete, restore and moving teams.
    Owner,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Access::None => "none",
            Access::Read => "read",
            Access::Write => "write",
            Access::Owner => "owner",
        }
    }
}

/// The fields of a note that access decisions depend on.
#[derive(Debug, Clone, Copy)]
pub struct NoteAcl<'a> {
    pub owner: &'a str,
    pub team: Option<&'a str>,
    pub org_visible: bool,
    pub shared_teams: &'a [String],
}

pub fn access(p: &Principal, note: NoteAcl<'_>) -> Access {
    if note.owner == p.username() {
        Access::Owner
    } else if note.team.is_some_and(|t| p.is_member(t)) {
        Access::Write
    } else if note.org_visible || note.shared_teams.iter().any(|t| p.is_member(t)) {
        Access::Read
    } else {
        Access::None
    }
}

/// Whether a sharing change only narrows visibility (removes teams and/or
/// turns off org-wide visibility). Narrowing needs only edit access;
/// widening also needs the `notes:share` permission.
pub fn is_narrowing(
    old_org: bool,
    old_teams: &[String],
    new_org: bool,
    new_teams: &[String],
) -> bool {
    (!new_org || old_org) && new_teams.iter().all(|t| old_teams.contains(t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::IdentityClaims;

    fn principal(name: &str, teams: &[&str]) -> Principal {
        Principal::from_claims(IdentityClaims {
            sub: name.into(),
            teams: teams.iter().map(ToString::to_string).collect(),
            perms: vec![],
        })
        .unwrap()
    }

    fn acl<'a>(
        owner: &'a str,
        team: Option<&'a str>,
        org: bool,
        shared: &'a [String],
    ) -> NoteAcl<'a> {
        NoteAcl {
            owner,
            team,
            org_visible: org,
            shared_teams: shared,
        }
    }

    #[test]
    fn owner_always_has_owner_access() {
        let p = principal("alice", &[]);
        assert_eq!(
            access(&p, acl("alice", Some("ops"), false, &[])),
            Access::Owner
        );
    }

    #[test]
    fn private_note_is_invisible_to_others_even_teammates() {
        let p = principal("bob", &["platform"]);
        assert_eq!(access(&p, acl("alice", None, false, &[])), Access::None);
    }

    #[test]
    fn owning_team_members_can_write() {
        let p = principal("bob", &["platform", "ops"]);
        assert_eq!(
            access(&p, acl("alice", Some("ops"), false, &[])),
            Access::Write
        );
    }

    #[test]
    fn shared_and_org_visible_notes_are_read_only() {
        let shared = vec!["research".to_string()];
        let dave = principal("dave", &["research"]);
        assert_eq!(
            access(&dave, acl("alice", Some("platform"), false, &shared)),
            Access::Read
        );
        let erin = principal("erin", &["sales"]);
        assert_eq!(
            access(&erin, acl("alice", Some("platform"), true, &[])),
            Access::Read
        );
        assert_eq!(
            access(&erin, acl("alice", Some("platform"), false, &shared)),
            Access::None
        );
    }

    #[test]
    fn team_write_beats_share_read() {
        let shared = vec!["platform".to_string()];
        let p = principal("bob", &["platform"]);
        assert_eq!(
            access(&p, acl("alice", Some("platform"), true, &shared)),
            Access::Write
        );
    }

    #[test]
    fn narrowing_detection() {
        let old = vec!["a".to_string(), "b".to_string()];
        assert!(is_narrowing(true, &old, false, &["a".to_string()]));
        assert!(is_narrowing(false, &old, false, &[]));
        assert!(is_narrowing(true, &old, true, &old));
        assert!(!is_narrowing(false, &old, true, &old));
        assert!(!is_narrowing(false, &old, false, &["c".to_string()]));
    }
}

#[cfg(test)]
mod properties {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Access, NoteAcl, access, is_narrowing};
    use crate::auth::{IdentityClaims, Principal};

    const TEAMS: [&str; 4] = ["a", "b", "c", "d"];

    fn teams() -> impl Strategy<Value = Vec<String>> {
        prop::collection::vec(0..TEAMS.len(), 0..=TEAMS.len()).prop_map(|picked| {
            picked
                .into_iter()
                .map(|i| TEAMS[i].to_owned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
    }

    fn caller(teams: Vec<String>) -> Principal {
        Principal::from_claims(IdentityClaims {
            sub: "caller".into(),
            teams,
            perms: vec![],
        })
        .unwrap()
    }

    proptest! {
        /// Joining more teams can only ever add access, never remove it.
        #[test]
        fn more_memberships_never_reduce_access(
            mine in teams(),
            extra in teams(),
            team in prop::option::of(0..TEAMS.len()),
            org in any::<bool>(),
            shared in teams(),
        ) {
            let note = NoteAcl { owner: "owner", team: team.map(|t| TEAMS[t]), org_visible: org, shared_teams: &shared };
            let mut more = mine.clone();
            more.extend(extra);
            prop_assert!(access(&caller(more), note) >= access(&caller(mine), note));
        }

        /// What `is_narrowing` lets through without `notes:share` really grants
        /// nobody anything new: no caller's access goes up. (An implication,
        /// not an assumption: most random changes are not narrowings, and
        /// rejecting them would starve the run.)
        #[test]
        fn narrowing_never_grants_new_access(
            team in prop::option::of(0..TEAMS.len()),
            old_org in any::<bool>(),
            old_shared in teams(),
            new_org in any::<bool>(),
            new_shared in teams(),
            mine in teams(),
        ) {
            if is_narrowing(old_org, &old_shared, new_org, &new_shared) {
                let team = team.map(|t| TEAMS[t]);
                let before = NoteAcl { owner: "owner", team, org_visible: old_org, shared_teams: &old_shared };
                let after = NoteAcl { owner: "owner", team, org_visible: new_org, shared_teams: &new_shared };
                let who = caller(mine);
                prop_assert!(access(&who, after) <= access(&who, before));
            }
        }

        /// Conversely, any genuine narrowing (dropping teams or org-wide) is
        /// recognized, so editors never need `notes:share` to reduce exposure.
        #[test]
        fn every_reduction_is_a_narrowing(
            old_org in any::<bool>(),
            keep_org in any::<bool>(),
            old_shared in teams(),
            keep in prop::collection::vec(any::<bool>(), TEAMS.len()),
        ) {
            let new_shared: Vec<String> = old_shared
                .iter()
                .filter(|t| keep[TEAMS.iter().position(|k| k == t).unwrap()])
                .cloned()
                .collect();
            prop_assert!(is_narrowing(old_org, &old_shared, old_org && keep_org, &new_shared));
        }

        /// Sharing only ever grants read: it never makes anyone an editor.
        #[test]
        fn sharing_never_grants_write(
            team in prop::option::of(0..TEAMS.len()),
            org in any::<bool>(),
            shared in teams(),
            mine in teams(),
        ) {
            let team = team.map(|t| TEAMS[t]);
            let unshared = NoteAcl { owner: "owner", team, org_visible: false, shared_teams: &[] };
            let shared_note = NoteAcl { owner: "owner", team, org_visible: org, shared_teams: &shared };
            let who = caller(mine);
            let before = access(&who, unshared);
            let after = access(&who, shared_note);
            prop_assert!(after == before || (before == Access::None && after == Access::Read));
        }
    }
}
