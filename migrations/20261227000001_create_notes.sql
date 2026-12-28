-- Notes are the only persisted entity. Users and teams are NOT stored here:
-- identity and team membership arrive on every request as signed JWT claims,
-- so `owner`, `team` and `shared_teams` are plain identifiers from those claims.

CREATE TABLE notes (
    id           uuid        PRIMARY KEY,
    owner        text        NOT NULL,
    -- Owning team. NULL means a private note (owner only, unless shared).
    -- Members of the owning team can read and edit.
    team         text,
    title        text        NOT NULL,
    body         text        NOT NULL DEFAULT '',
    tags         text[]      NOT NULL DEFAULT '{}',
    -- Read-only visibility outside the owning team.
    org_visible  boolean     NOT NULL DEFAULT false,
    shared_teams text[]      NOT NULL DEFAULT '{}',
    -- Optimistic-concurrency token, exposed as the ETag. Bumped on every write.
    version      bigint      NOT NULL DEFAULT 1,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    deleted_at   timestamptz,
    search       tsvector GENERATED ALWAYS AS (
        setweight(to_tsvector('english', title), 'A') ||
        setweight(to_tsvector('english', body), 'B')
    ) STORED,

    CONSTRAINT notes_title_length CHECK (char_length(title) BETWEEN 1 AND 200),
    CONSTRAINT notes_body_length  CHECK (char_length(body) <= 100000),
    CONSTRAINT notes_version_positive CHECK (version > 0)
);

-- Every read path filters on deleted_at IS NULL, so all indexes are partial.

-- Default listing order + keyset pagination: (updated_at, id) DESC.
CREATE INDEX notes_live_recent_idx ON notes (updated_at DESC, id DESC) WHERE deleted_at IS NULL;

-- Visibility predicates: owner = $me OR team = ANY($my_teams) OR org_visible OR shared_teams && $my_teams
CREATE INDEX notes_owner_idx        ON notes (owner)                   WHERE deleted_at IS NULL;
CREATE INDEX notes_team_idx         ON notes (team)                    WHERE deleted_at IS NULL;
CREATE INDEX notes_org_visible_idx  ON notes (updated_at DESC, id DESC) WHERE deleted_at IS NULL AND org_visible;
CREATE INDEX notes_shared_teams_idx ON notes USING gin (shared_teams)  WHERE deleted_at IS NULL;

-- Filters.
CREATE INDEX notes_tags_idx   ON notes USING gin (tags)   WHERE deleted_at IS NULL;
CREATE INDEX notes_search_idx ON notes USING gin (search) WHERE deleted_at IS NULL;
