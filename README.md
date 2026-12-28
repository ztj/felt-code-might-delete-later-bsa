# notes-service

A REST backend for a note-taking service shared among several small teams. It's written in Rust with axum, sqlx and PostgreSQL.

People capture notes privately or inside a team. Teammates edit team notes together without silently overwriting each other's changes, and every version is kept, with who changed what. Selected notes can be published read-only to other teams, or to everyone.

```bash
just up      # build + start Postgres and the API on http://localhost:8080 (Swagger UI at /docs)
just demo    # walk through the main flows with curl (needs jq)
just ci      # fmt + clippy + full test suite, all inside Docker
```

The only prerequisites are **Docker** and **[just](https://github.com/casey/just)**. A Rust toolchain is optional and only needed for `just run`, `just test-local` and `just token`.

---

## Contents

- [Running it](#running-it)
- [Authentication and the scope boundary](#authentication-and-the-scope-boundary)
- [Access model](#access-model)
- [API](#api)
- [Design choices I spent the most time on](#design-choices-i-spent-the-most-time-on)
- [Other tradeoffs, briefly](#other-tradeoffs-briefly)
- [What I'd change with more time](#what-id-change-with-more-time)
- [Testing](#testing)
- [Project layout](#project-layout)
- [How AI was used](#how-ai-was-used)
- [Commit history](#commit-history)

## Running it

| Recipe | What it does |
|---|---|
| `just up` / `just down` / `just nuke` | Start, stop, or stop and delete data for the compose stack (Postgres 17 + API) |
| `just demo` | Scripted tour: create, team edit, stale-ETag 412, sharing, read-only access, search |
| `just test [args]` | `cargo test` in a Rust container on the compose network, against the compose Postgres |
| `just ci` | `cargo fmt --check`, strict clippy (see below), then `cargo test`, all in Docker. This is the CI entry point. |
| `just fuzz [cases]` | Long property-test run in release mode (default 5000 cases each, about 10s; see [Testing](#testing)) |
| `just db` / `just run` / `just test-local` | Host-side development against the compose Postgres |
| `just openapi` | Regenerate the committed [`openapi.json`](openapi.json) from the code |
| `just token alice --team platform --perm notes:share` | Mint a dev token |
| `just tokens` / `just keys` | Regenerate the example tokens / the dev signing keypair |

Configuration comes from environment variables: `DATABASE_URL` and `JWT_PUBLIC_KEY_PATH` are required. These are optional: `BIND_ADDR` (default `127.0.0.1:8080`), `JWT_ISSUER` (default `notes-dev-issuer`), `JWT_AUDIENCE` (default `notes-service`), `DB_MAX_CONNECTIONS` (default 10), `RUN_MIGRATIONS` (default `true`) and `RUST_LOG`.

## Authentication and the scope boundary

**This service has no user or team database.** It assumes a separate identity provider (IdP) authenticates people and issues signed JWTs. Every request carries one as `Authorization: Bearer <token>`:

```json
{
  "sub": "alice",                 // username: stored as a note's owner
  "teams": ["platform"],          // team membership
  "perms": ["notes:share"],       // special permissions
  "iss": "notes-dev-issuer", "aud": "notes-service", "iat": 1766880000, "exp": 1766883600
}
```

The service holds only the IdP's **Ed25519 public key**. It verifies signatures, pins the algorithm to EdDSA so the token header can't choose it, and requires `exp`, `iss`, `aud` and `sub`. It can verify tokens but never issue them.

**Identity claims are validated and canonicalized at the edge, even though the IdP is trusted.** The goal isn't distrust. It's to cut the number of states the rest of the program has to consider. `sub` and every team and permission must be an *identifier*: 1-100 characters, no leading or trailing whitespace, no control characters, and in Unicode NFC (so `café` has one encoding rather than a precomposed and a decomposed one). The `teams` and `perms` lists are capped at 100 entries each, then sorted and deduplicated. A token that breaks any of these rules gets a 401 with the reason. `Principal` has private fields and is built only by `Principal::from_claims`, so every principal in the program is canonical, and two tokens for the same identity always produce the same one. Previously `" alice"` was silently trimmed to `alice`, which collapsed two distinct subjects into one. Team names the API accepts (share targets, owning team, `team`/`owner` filters) are first canonicalized (NFC, trimmed) and then must follow the same identifier rule. The `tag` filter follows the tag rule, which now also applies NFC. The asymmetry is deliberate. Claims must *already* be canonical, because normalizing them silently could merge two subjects the IdP keeps apart. Request input is normalized, because a client typing a decomposed `café` means the team that exists. NFC comes from `unicode-normalization`, which was already in the build through sqlx's Postgres driver.

**Stubbed: the identity provider itself.** [`auth::dev_issuer`](src/auth.rs) and the `mint-token` binary stand in for it, using a dev keypair committed in `dev/keys/`. The private key exists only so dev and tests can mint tokens, and it isn't copied into the Docker image. A real deployment would mount the real IdP's public key, or better, fetch its JWKS (see [What I'd change](#what-id-change-with-more-time)).

Example tokens, valid for a year, are in `dev/tokens/`:

| User | Teams | Permissions |
|---|---|---|
| `alice` | platform | `notes:share` |
| `bob` | platform, ops | — |
| `carol` | ops | — |
| `dave` | research | — |

```bash
curl -H "Authorization: Bearer $(cat dev/tokens/alice.jwt)" localhost:8080/v1/me
```

## Access model

A note has one **owner**. It may belong to one **owning team**; a note with no team is private. It can also be **shared read-only** with specific other teams, or with everyone ("org-wide").

| Caller | Access | May |
|---|---|---|
| Owner | `owner` | everything: edit, delete/restore, move between their own teams, sharing (see below) |
| Member of the owning team | `write` | read, edit title/body/tags, view history and revert, narrow sharing |
| Member of a team it's shared with, or anyone if org-wide | `read` | read |
| Anyone else | `none` | nothing. **404**, so they can't even learn the note exists |

- **Widening** visibility (adding teams, turning on org-wide) needs `write` access **and** the `notes:share` permission.
- **Narrowing** visibility needs only `write` access. Anyone who can edit a note can always pull back an over-broad share, but only trusted users can publish.
- A note can only be created in, or moved to, a team the caller belongs to.

Every note response includes the caller's own `access` (`level`, `can_edit`, `can_delete`, `can_share`), so clients don't have to reimplement the policy.

## API

The full contract is in **[`openapi.json`](openapi.json)** (OpenAPI 3.1). The running service also serves it at `/openapi.json`, with Swagger UI at **`/docs`**: paste a token from `dev/tokens/` into *Authorize* to try requests. The spec is generated from the handler annotations and the request/response types themselves. Routes are registered through `utoipa_axum::routes!`, which adds each handler to the router and to the spec in one step, so the two can't drift apart. A test fails if the committed file is stale.

All endpoints except `/healthz`, `/openapi.json` and `/docs` require a bearer token. Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) `application/problem+json`.

| Method & path | Purpose | Notes |
|---|---|---|
| `GET /healthz` | Liveness + DB check | unauthenticated |
| `GET /v1/me` | Echo the caller's identity as the service sees it | handy for debugging tokens |
| `POST /v1/notes` | Create `{title, body?, tags?, team?}`; omit `team` for a private note | `201`, `Location`, `ETag: "1"` |
| `GET /v1/notes` | List visible notes, newest-updated first | `q`, `tag`, `team`, `owner`, `limit` (1–100, default 20), `cursor` |
| `GET /v1/notes/{id}` | Fetch one note | `ETag`; `If-None-Match` → `304` |
| `PATCH /v1/notes/{id}` | Partial update `{title?, body?, tags?, team?}`, at least one field | **`If-Match` required**; `team: null` makes it private (owner only); `null` anywhere else is a `400` |
| `PUT /v1/notes/{id}/sharing` | Replace sharing `{org_wide, teams}` | **`If-Match` required** |
| `DELETE /v1/notes/{id}` | Soft delete (owner) | **`If-Match` required**; `204` with the `ETag` to restore with |
| `POST /v1/notes/{id}/restore` | Undo a delete (owner) | **`If-Match` required** (the delete's `ETag`); `409` if not deleted |
| `GET /v1/notes/{id}/revisions` | History, newest first: `version`, `action`, `editor`, `changed` | editors only; `limit`, `cursor` |
| `GET /v1/notes/{id}/revisions/{version}` | Full snapshot at that version | editors only |
| `POST /v1/notes/{id}/revisions/{version}/revert` | Restore that version's title/body/tags as a new version | **`If-Match` required**; team and sharing untouched |

List responses are `{"items": [...], "next_cursor": "..."}`. Items carry a 280-character `excerpt` instead of the full `body`. `next_cursor` is absent on the last page. `q` uses Postgres `websearch_to_tsquery` syntax (`"exact phrase"`, `-exclude`, `or`), stemmed and weighted over title and body.

Status codes worth knowing: `401` (bad or missing token), `403` (you can see it but may not do that), `404` (doesn't exist *or* you can't see it), `412` (stale `If-Match`; the response carries the current `ETag` and `current_version`), `428` (a write without `If-Match`), `413` (body over 512 KB), `415` (body not sent as `application/json`). `If-Match` has exactly one accepted spelling, the `ETag` as the server writes it (`"3"`). `*`, weak tags, lists, `"+3"` and `"03"` are all `400`. Every error, including unknown routes (`404`) and methods (`405`, with `Allow`), is `application/problem+json`.

## Design choices I spent the most time on

### 1. Identity and team membership come from JWT claims, not a local user database

Users and teams are almost certainly owned by some other system already (an IdP or directory). Duplicating them here means syncing them and having two sources of truth about who belongs to which team. So the service trusts signed claims and stores identifiers only: `owner` is the token's `sub`, while `team` and `shared_teams` are team names from the claims. The sharing right is an explicit permission claim (`notes:share`), not a role I invented.

The consequences, which I'd defend but want to be explicit about:

- **Team names aren't validated.** You can share with a team name nobody has. There's no directory to check against. That's harmless (it grants nothing to anyone), but it's a UX gap.
- **Membership changes take effect when a new token is issued.** Revocation is bounded by token lifetime, so tokens should be short-lived (minutes). The one-year example tokens are a dev convenience only.
- **There's no "list my teams' members" or "rename a team".** Those belong to the directory. A renamed team would orphan its notes unless the IdP uses stable team IDs, which is what I'd ask for.
- Ed25519 (asymmetric) rather than an HMAC shared secret, so this service *can't* forge tokens even if it's compromised.

### 2. The access model: three levels, 404 instead of 403, and "widen needs permission, narrow doesn't"

The requirement was team collaboration plus *selective* read-only sharing across teams or to everyone. I kept the model to the smallest one that does that: `owner > write (owning team) > read (shared) > none`. The rules live in one pure, unit-tested function ([`notes/policy.rs`](src/notes/policy.rs)).

- **Read-only outside the owning team.** Cross-team *write* would blur who's responsible for a note. If another team needs to edit, the owner moves the note or creates a copy.
- **404 for invisible notes**, including malformed IDs, so note IDs can't be probed. 403 is reserved for "you can see it, but you can't do that".
- **Widening is privileged, narrowing isn't.** Publishing to other teams is the risky direction, so it's gated on `notes:share`. Limiting exposure should never be blocked, so any editor can retract a share.
- **Sharing is stored as columns on the note** (`org_visible boolean`, `shared_teams text[]` with a GIN index), not a join table. The list query's visibility check is then one indexable predicate: `owner = $me OR team = ANY($teams) OR org_visible OR shared_teams && $teams`. The cost is that per-share metadata (who shared, when) has nowhere to live. If that's needed it becomes a `note_shares` table.
- **The rule exists in two places**: Rust, for single-note operations, and that SQL predicate, for listing. Rather than pretending otherwise, there's a test (`list_visibility_matches_single_note_access`) that builds a matrix of notes and users and asserts both give the same answer for every user.

### 3. Optimistic concurrency: `ETag` / `If-Match`, enforced as a compare-and-swap in SQL

Shared team notes mean two people *will* edit the same note at the same time, and last-write-wins silently throws one person's work away. Each note has a `version`, exposed as a strong `ETag`. Every write to an existing note (PATCH, sharing, DELETE, restore, revert) **must** send `If-Match`, with no exceptions. Without it the server returns **428**, so a client can't opt out of the protection by accident. A stale version gets **412**, along with the current version so the client can re-fetch and merge.

The check isn't just in application code, where two requests could both pass it before either writes. The write itself is `UPDATE ... WHERE id = $1 AND version = $2`, so Postgres guarantees exactly one of two racing writers wins. There's a test that fires real concurrent PATCHes and asserts exactly one 200 and one 412 per round, and exactly one revision per successful write. I chose this over pessimistic locks (no lock lifetime or abandoned-lock problems, and it works naturally over stateless HTTP) and over CRDT/OT merging (the right answer for real-time co-editing, but far beyond this scope).

**Revision history builds on the same version number.** Every write appends a full snapshot to `note_revisions` (who made the change, the action, which fields changed). The revision is written **in the same SQL statement as the change**, using a data-modifying CTE (`WITH n AS (UPDATE ... RETURNING ...), rev AS (INSERT INTO note_revisions SELECT ... FROM n) SELECT ... FROM n`). A note version can't exist without its revision, and that needs no explicit transaction.

- **Snapshots, not diffs.** Any version is readable from one row, at a storage cost bounded by the body size limit.
- **Reverting appends a new version** instead of rewriting history. A revert only restores title, body and tags: it deliberately leaves team and sharing alone, because rolling back content shouldn't silently change who can see the note.
- **History requires edit access.** A read-only viewer from another team sees only the current version, because earlier revisions may hold content that was removed *before* the note was shared.
- **Writes that change nothing are no-ops.** They mint no version and no empty revision.
- The migration backfills a `baseline` revision for existing notes, and I checked it against the dev database's existing data.

After a 412, a client can call `GET /revisions` to see who changed what since its version.

### Also discussed: keyset pagination rather than OFFSET

Listing uses **keyset ("seek") pagination** on `(updated_at, id)`. The cursor is an opaque, *stateless* token: just the sort key of the last row seen. No database cursor or server-side state is held between requests. The next page is `WHERE (updated_at, id) < ($ts, $id) ORDER BY updated_at DESC, id DESC LIMIT n+1`, an index seek on a matching partial index. OFFSET is simpler, but Postgres reads and discards every skipped row, so deep pages get slower in proportion to depth. Offset also repeats or skips rows when notes are created while someone is paging, which is common in a busy shared space. There's a test for exactly that. What keyset gives up: no "jump to page N" and no cheap total count. Neither matters much for a notes feed. Search results are ordered by recency too, not relevance, to keep one consistent keyset order. That's noted below as something I'd revisit.

## Other tradeoffs, briefly

- **Rust + axum + sqlx.** Strong typing at the HTTP and database boundaries with little ceremony. I used runtime-checked queries (`sqlx::query_as`) rather than the compile-time `query!` macros, so building doesn't need a live database or a checked-in `.sqlx` cache. The tests exercise every query against real Postgres instead. sqlx 0.9 rejects runtime-built SQL strings, so the shared column list is spliced in with `concat!`, and the dynamic list query uses `QueryBuilder` with binds only.
- **Postgres features over extra infrastructure:** a generated `tsvector` column + GIN for full-text search, `text[]` + GIN for tags and shares, and partial indexes `WHERE deleted_at IS NULL` everywhere. No separate search service.
- **Soft delete** with an owner-only restore: cheap protection against "I deleted the team's runbook". Deleted notes are invisible (404) to everyone, the owner included, except through restore.
- **UUIDv7 IDs.** Not guessable, and they're time-ordered, so B-tree inserts stay local.
- **Tags** are case-insensitive labels, normalized (trimmed, lowercased, deduplicated, sorted) and constrained to a small character set. Title ≤ 200 characters, body ≤ 100k characters, and the request body is capped at 512 KB. The limits are enforced both in code and as table `CHECK` constraints.
- **Migrations run at startup** (`RUN_MIGRATIONS=true`). That's convenient for a single-instance service, but see below.
- **Strict lints with no escape hatches.** `Cargo.toml` denies `clippy::pedantic`, `shadow_unrelated`, `shadow_same` and `allow_attributes_without_reason`, and the codebase has **no** `#[allow]`/`#[expect]` overrides. Getting there improved the design, not just the formatting:
  - The `notes` module became private, so the library's real public surface is `build_app`, `openapi`, `auth` and `config`, each with documented errors and panics.
  - Making it private exposed revision actions that were hard-coded as SQL literals; they now all flow through `RevisionAction`.
  - The PATCH `team` field's `Option<Option<String>>` became an explicit tri-state `Patch<T> { Absent, Null, Value }`.
  - Test responses got descriptive names (`stale`, `widened`, `reverted`, ...) instead of a rebound `r`.
- **PATCH merges in the application**, then writes the whole row under the version check. That's safe precisely *because* of the compare-and-swap.
- **One shape per input.** Request bodies must be JSON objects, sent as exactly `application/json` (axum alone also accepts any `application/*+json`). `null` is accepted only where it means something (PATCH `team`); elsewhere it would just be a second spelling of "absent". `If-Match` has a single spelling. Arrays were the subtle case: serde's derived structs also accept them positionally (`["hello"]` was a valid create, and `[null,null,null,null]` as a PATCH moved a note out of its team). `ApiJson` now refuses that encoding through a small object-only deserializer rather than a round-trip through `serde_json::Value`, which would have silently kept the last of any duplicate keys.

## What I'd change with more time

**Add**
- **Richer conflict responses**: include the revisions since the client's version (or a field-level diff) directly in the 412 body, instead of making the client fetch `/revisions`.
- **Revision retention**: a cap or compaction policy (e.g. keep every version for 30 days, then daily snapshots). History currently grows without bound.
- **Body diffs in the history view**: a server-side text diff between two versions.
- **JWKS discovery and key rotation** instead of one static PEM; key ID (`kid`) support.
- **A team/directory lookup** (or at least stable team IDs in claims) to validate share targets and survive team renames.
- Request IDs, metrics and structured JSON logs.
- **Relevance-ranked search** as a separate sort mode (`ts_rank` with a rank+id keyset), and a "trash" listing for an owner's deleted notes, with a purge job.
- Rate limiting and per-user quotas.
- **Coverage-guided fuzzing** (`cargo-fuzz`/libFuzzer) for the cursor and header parsers, as a scheduled job. It needs a nightly toolchain, so I kept it out of the main build (see [Testing](#testing)).

**Change**
- Vendor the Swagger UI assets (or pin them with subresource integrity) instead of loading them from a CDN. The CDN keeps the build free of asset downloads, but it makes `/docs`, and only `/docs`, depend on unpkg.com.
- Move migrations to a separate deploy step once there's more than one instance.
- Switch to compile-time-checked queries (`sqlx prepare` in CI) once the schema settles.
- If sharing grows richer (per-share expiry, "shared by"), move `shared_teams` to a `note_shares` table.

**Stop doing**
- Committing a dev private key and year-long tokens. That's fine for an assessment, but a real repo would generate them at setup (`just keys && just tokens`) and gitignore them.
- Returning `excerpt` by truncating in SQL with a fixed length. Clients probably want a configurable or field-selectable list shape.
- Letting Claude write all the text, I know it's painful to read but, I needed to spent my time elsewhere for this one.

## Testing

`just test` (or `just ci`) runs everything in Docker against the compose Postgres. `#[sqlx::test]` creates a fresh, migrated database **per test**, so tests are isolated and run in parallel.

- **Spec tests (3, [`tests/openapi.rs`](tests/openapi.rs), no database needed):** the committed `openapi.json` matches the code; the spec lists exactly the served operations; every authenticated operation documents 401 (with `WWW-Authenticate`) and 500, and every write to an existing note, restore included, documents `If-Match`, 400, 412 (with `ETag`) and 428.
- **Spec conformance, on every request the other tests make ([`tests/support`](tests/support/mod.rs)).** Each response the end-to-end, model and junk-input tests receive is checked against the committed spec. The status must be documented for that operation, documented headers must be present, the `Content-Type` must match, and the body must satisfy its schema. A path or method the spec doesn't have must get the problem+json 404/405. Requests are checked too, in both directions. Path parameters and query strings are checked as well as bodies:
  - Every request the end-to-end and model tests get accepted (2xx or 304) must be valid by the spec. That includes its path and query parameters, which are form-decoded and typed by their schemas, with no unknown or repeated parameters.
  - The spec must accept every body the model sends, and must accept an edit exactly when the code does.
  - The bodies and queries the end-to-end tests expect refused must be spec-invalid.
  - A junk create, or a junk bodiless request (list, get, history, revert), that the spec calls valid must not be refused with a 400. The exception is a request with a `cursor`, whose valid values (the ones the server issued) no schema can describe. The validator covers only the JSON Schema subset the spec uses, and it fails on any keyword it doesn't know. To check it can fail, I planted six mismatches, and each one failed the suite: an undocumented 415, a missing problem+json fallback, an undocumented response field, a spec `limit` maximum of 1000, versions documented as starting at 2, and the old tag pattern. The `limit` one first needed `just fuzz` strength to surface, so its seed (`limit=101`) is committed and every run now replays it. The facts this checks against come from one place: [`src/spec.rs`](src/spec.rs) writes the code's own constants into the spec (limits, the `If-Match` pattern, enums from `Access` and `RevisionAction`, and headers).
- **Unit tests (27):** the spec's identifier and tag patterns, checked against the code for every Unicode scalar value, along with the list of characters NFC expands; access policy, widening/narrowing detection, cursor encoding, limit bounds, input normalization, `If-Match`/`If-None-Match` parsing, PATCH's null-versus-absent `team`, request-body shape (arrays and scalars refused, duplicate fields still refused), the identifier rule (NFC included), `null` refused where it means nothing, and the accepted content types.
- **End-to-end tests (31, [`tests/api.rs`](tests/api.rs))** through the real router: the one `If-Match` spelling, restore requiring `If-Match` (and recovering the ETag from a 412), problem+json for unknown routes and methods, 413 and 415, rejected tokens (rogue signer, expired, wrong issuer or audience, malformed identity claims), canonical identity regardless of claim order and duplicates, non-object request bodies refused, identifier rules on request fields and filters, 404-not-403, team write versus shared read, owner-only moves and deletes, 428/412, a real concurrent-write race (with one revision per winning write), sharing widen/narrow rules, soft delete/restore, pagination stability under inserts, filters and search, the SQL-versus-Rust policy agreement check, and revision history (attribution, changed fields, pagination, editor-only access, revert, no-op writes), and that `/openapi.json` and `/docs` are served.

### Property tests (fuzzing without the tooling)

These use [`proptest`](https://crates.io/crates/proptest), a single dev-dependency with default features off. It generates random inputs, and when a property fails it shrinks the input to a minimal reproduction. Failing seeds are saved (under `proptest-regressions/`, or next to the test for files in `tests/`) and replayed first on every later run. `just test` runs a quick pass of each; `just fuzz` runs thousands of cases in release mode.

- **Model-based test of the whole API ([`tests/model.rs`](tests/model.rs)).** This is the most valuable test in the repo. It generates random sequences of up to 40 steps (create, edit, share, delete, restore, revert) by five users in overlapping teams, using current, stale or missing ETags. Each step runs against the real router and Postgres, and also against a deliberately naive in-memory model of the spec. The status code and returned note must match the model, and after every step each user's view of the touched note (whether it exists, its content, the caller's access level) must match too. After each sequence, every user's paged listing and every note's history are checked against the model. To check that the test has teeth, I planted a policy bug (org-wide sharing granting write). The test caught it and shrank it to a two-step reproduction. An earlier, weaker version of the generator missed that bug, which is why actors are now biased toward note owners.
- **Junk input ([`tests/junk_input.rs`](tests/junk_input.rs)).** This throws arbitrary JSON (with real field names mixed in), raw bytes, wrong content types, random query strings, path segments and `If-Match` values at every route. No request may get a 5xx, and every 4xx must be `problem+json` with a matching `status`. A create with any non-object JSON body must be a 400.
- **Pure properties (17, in the modules):** cursors round-trip, and no input, however hostile, panics the decoder. `If-Match` accepts exactly the canonical spelling of each version and never panics. Accepted tags are canonical and idempotent for arbitrary Unicode. More team memberships never reduce access. Anything that `is_narrowing` lets through without `notes:share` never raises anyone's access, and every genuine reduction counts as a narrowing.
- **Tokens ([`tests/token_properties.rs`](tests/token_properties.rs)):** genuine tokens yield the canonical identity, and claim order and duplicates never change the principal. A token is accepted *exactly* when every identifier in it is well formed, checked against an independent restatement of the rule over arbitrary Unicode. Foreign signatures are rejected, changing any single character of a token gets it rejected, and arbitrary strings are rejected.

**These tests found two real bugs and two false spec claims**, all fixed, with their seeds committed:
1. A crafted pagination cursor overflowed an `i128` multiplication. That is a panic in debug builds and a silently wrong timestamp in release builds.
2. A NUL character (`\u0000`) in a title, body, shared team or list filter is valid JSON or query input, but Postgres `text` can't store it, so the database error surfaced as a **500**. These fields now reject NUL with a 400.
3. Once the spec checks were in, the junk test found that the spec still called a title of `"\u0000"` valid, even though the code refuses it. The spec now states the NUL rule for titles, bodies and `q`, and the list filters (`team`, `owner`, `tag`) document the rules of the fields they match.
4. The tag rules, found while writing the query checks and pinned down by the exhaustive pattern tests. The spec's `\p{L}` was wrong both ways:
   - **Requests:** `İ` and 19 Indic nukta letters are letters, but they normalize to a letter plus a combining mark, which the code refuses.
   - **Responses:** the code accepts every Unicode *Alphabetic* character, so a stored `हिंदी` broke the spec's response pattern.
   - **NFC expansion:** 85 characters (Hebrew presentation forms, Tibetan) expand under NFC, so a spec-valid tag or identifier could normalize to longer than its limit.
   - **Unicode versions:** std (Unicode 18) and the regex crate (Unicode 16) disagree on about 17,500 letters.

   Request patterns now leave out the expanding characters. The code checks tags with the pattern the spec publishes, so the two share one Unicode table. That moved `regex` from a dev-dependency to a dependency (it was already in the build).

Why not `cargo-fuzz`? Coverage-guided fuzzing needs a nightly toolchain and libFuzzer. That's a reasonable addition as a separate scheduled job, but too heavy for this build. proptest runs on stable as an ordinary `cargo test`, and its strategies produce well-formed requests, which a byte-level fuzzer would mostly fail to do.

## Project layout

```
src/
  main.rs            startup: config, key, pool, migrations, graceful shutdown
  lib.rs             router + OpenAPI doc, AppState, /healthz, /v1/me, /docs
  config.rs          environment configuration
  auth.rs            JWT verification, Principal extractor, dev_issuer stub
  error.rs           AppError → problem+json
  spec.rs            writes the code's limits, patterns and enums into the OpenAPI document
  notes.rs           notes module root: router and OpenAPI paths
  notes/
    policy.rs        who may do what (pure, unit tested)
    model.rs         rows, request/response types, validation
    repo.rs          SQL (all writes are version compare-and-swap + revision append)
    revisions.rs     history, snapshot and revert endpoints
    pagination.rs    keyset cursor
    handlers.rs      HTTP handlers, ETag handling
  bin/mint-token.rs  dev token minting (IdP stub)
migrations/          schema
tests/api.rs         end-to-end tests
tests/model.rs       model-based property test of the whole API
tests/junk_input.rs  arbitrary-input property test (no 5xx, always problem+json)
tests/token_properties.rs  JWT verification properties
tests/openapi.rs     spec freshness and coverage checks
tests/support/       checks every test response (and request) against the spec
proptest-regressions/  saved failing seeds, replayed first (committed)
openapi.json         generated API contract (committed)
dev/                 dev keypair, example tokens, demo script
```

## How AI was used

The assessment explicitly encouraged AI. This was built in a pair-programming session with **Claude Code (Claude Opus 5.5)**, within the 3-hour limit.

- **Up front, Claude asked questions rather than starting to code:** language, storage, the sharing model, auth, feature scope, CI and repo hosting. Each came with a recommended default. I made the calls, and several changed the design:
  - **Rust** instead of the suggested Python/FastAPI.
  - **JWT claims with no user database**, instead of the proposed per-user API keys, with the IdP explicitly stubbed as a scope boundary.
  - **Selective read-only cross-team and org-wide sharing**, added to the proposed team-only model.
  - **A local, Docker-based `just ci`** instead of GitHub Actions, and no dependency on GitHub during the assessment.
  - I questioned cursor pagination as possibly resource-hungry. Claude explained that keyset cursors are stateless and cheaper than OFFSET, and we kept them, with the tradeoff written up above.
- **After the core was done, with time to spare, I chose revision history** from Claude's list of follow-ups. Claude proposed the design (atomic snapshot in the same statement as the write, editor-only history, content-only revert) before building it.
- **I then asked for a generated OpenAPI spec**, followed by a much stricter clippy configuration (`pedantic` and the shadowing lints, all denied) before my review. I asked Claude to confirm any local override with me first. It brought me the two cases where an override was plausible (`option_option` on the PATCH body, and `shadow_unrelated` across the tests), and I chose a real fix both times, so there are no overrides.
- **I asked for fuzz testing, as long as it didn't pull in heavy dependencies or sketchy tools.** I'd never set it up for a Rust project. Claude proposed `proptest` over `cargo-fuzz` (stable toolchain, one dev-dependency) and suggested starting with a model-based test of the whole API, then pure-function properties, then junk input. The run found two real bugs: a cursor overflow and a NUL-byte 500. Claude also checked the model test by mutation, and when the first version missed a planted policy bug it strengthened the generator.
- **I asked how the arrays-as-objects quirk the junk test surfaced actually behaved.** Claude tested it against the running service: an array body was a positional encoding with full validation, and the surprising case was a PATCH of four nulls moving a note out of its team. I had it close that, and also validate and canonicalize JWT claims. My reasoning was not distrust of the IdP but early elimination of program-state permutations as a general rule of defensive design. Claude noticed that a fix through `serde_json::Value` would silently accept duplicate keys and used an object-only deserializer instead. It also found that `sub` was being silently trimmed, and made `Principal` constructible only through validation.
- **I asked for NFC, and for an audit of where the OpenAPI spec's claims weren't upheld.** Claude applied NFC the same way as the whitespace rule: claims must already be NFC, and request input is normalized. It then probed every claim the spec makes against the running service and validated real responses against the schemas. It came back with 11 candidates, from restore being the one write without `If-Match` to `"+3"` being accepted as an ETag. I had it implement all of them. The last one was a conformance check on every test response, so the spec can't drift again. Claude also checked that the checker can fail, by planting mismatches. One of its commands was blocked by auto mode, correctly: it would have reverted a planted bug with `git checkout` on a file still holding uncommitted work. Claude committed first and restored from explicit backups instead.
- **Claude wrote the code, tests, tooling and this README** under that direction. It worked in small commits, verified each step against a real Postgres in Docker (the full suite plus the demo script against the built container), and fixed what that turned up. One example: sqlx 0.9 refused runtime-built SQL strings, which led to the `concat!` approach rather than suppressing the check.
- **I reviewed the design decisions, the rationale and the final code.** The design-choice sections reflect the reasoning we discussed, not after-the-fact justification.

## Commit history

See `git log` for the authoritative history. At the time of writing:

1. Scaffold Rust service: Postgres schema, compose, Dockerfile, Justfile
2. Add JWT authentication with a dev token issuer stub
3. Implement notes API with access policy and optimistic concurrency
4. Apply rustfmt
5. Add end-to-end API tests against real Postgres
6. Add example dev tokens and an end-to-end demo script
7. Add README: design choices, tradeoffs, API reference, AI usage
8. Add note revision history with revert
9. Document revision history and add it to the demo
10. Add generated OpenAPI 3.1 spec and Swagger UI
11. Enforce strict clippy (pedantic + shadowing) with no overrides
12. Add model-based property test of the whole API
13. Fix panic on hostile pagination cursors; add cursor property tests
14. Add property tests for headers, validation, policy and tokens
15. Reject NUL characters at the edge; add junk-input property test
16. Add just fuzz for long property runs; fix a starved policy property
17. Keep the junk-input failure seed (NUL in a create body)
18. Document the property tests
19. Accept only JSON objects as request bodies
20. Validate and canonicalize identity claims and request identifiers
21. Document input canonicalization
22. Require NFC identifiers; canonicalize request identifiers to NFC
23. Require If-Match on restore; one If-Match spelling; spec states the rules
24. Refuse null where it would only mean absent
25. Return problem+json for unknown routes and methods
26. Accept only application/json bodies; keep 413 and 415 statuses
27. Declare the code's input rules and output guarantees in the spec
28. Check every test response against the spec
29. Document the spec audit changes
30. Use src/notes.rs as the notes module root
31. State the NUL rule and list-filter rules in the spec
32. Check request paths and query strings against the spec; make the tag and identifier patterns exact
