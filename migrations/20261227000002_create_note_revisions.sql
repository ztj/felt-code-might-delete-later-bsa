-- Append-only history: one full snapshot of the note per version.
--
-- Rows are written in the same statement as the change they record (see
-- repo.rs), so a note version can never exist without its revision.
-- Full snapshots rather than diffs: any version is readable with one row
-- lookup, at a storage cost bounded by the body size limit.

CREATE TABLE note_revisions (
    note_id      uuid        NOT NULL REFERENCES notes (id) ON DELETE CASCADE,
    version      bigint      NOT NULL,
    action       text        NOT NULL,
    -- Username (token `sub`) of whoever made this change.
    editor       text        NOT NULL,
    -- Which fields differ from the previous revision.
    changed      text[]      NOT NULL DEFAULT '{}',
    title        text        NOT NULL,
    body         text        NOT NULL,
    tags         text[]      NOT NULL,
    team         text,
    org_visible  boolean     NOT NULL,
    shared_teams text[]      NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),

    PRIMARY KEY (note_id, version),
    CONSTRAINT note_revisions_action CHECK (
        action IN ('baseline', 'created', 'edited', 'shared', 'reverted', 'deleted', 'restored')
    )
);

-- Notes that existed before history was introduced get a single baseline
-- revision at their current version, attributed to the owner.
INSERT INTO note_revisions
    (note_id, version, action, editor, title, body, tags, team, org_visible, shared_teams, created_at)
SELECT id, version, 'baseline', owner, title, body, tags, team, org_visible, shared_teams, updated_at
FROM notes;
