-- oob_url hands the agent a correlation subdomain on the engagement's
-- interactsh server and records it here, so a callback oob_interactions later
-- fetches is tied to the engagement, and optionally the finding, that planted it.
-- finding_id is only a hint the agent gave; it proves nothing. domain is the
-- interactsh domain the subdomain was minted under, so the scope gate can let a
-- command name the full minted host (subdomain.domain, or a name under it)
-- without opening the whole domain. dropped counts the callbacks to it that the
-- per-engagement cap deleted, the last at dropped_at, so that a name whose
-- callbacks were pushed out does not read as one that was never called back.
CREATE TABLE IF NOT EXISTS oob_tokens (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    subdomain      TEXT NOT NULL UNIQUE,
    domain         TEXT NOT NULL DEFAULT '',
    label          TEXT NOT NULL DEFAULT '',
    finding_id     BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    dropped        BIGINT NOT NULL DEFAULT 0,
    dropped_at     TIMESTAMPTZ,
    UNIQUE (id, task_id)
);
CREATE INDEX IF NOT EXISTS idx_oob_tokens_task ON oob_tokens(task_id, id);
CREATE INDEX IF NOT EXISTS idx_oob_tokens_finding ON oob_tokens(finding_id) WHERE finding_id IS NOT NULL;

-- Every interaction fetched for the engagement. unique_id is the
-- correlation subdomain the server matched, full_id every label before the
-- server's domain. token_id is NULL when unique_id is no subdomain oob_url
-- handed out, and otherwise names a token of the same engagement. protocol is
-- the server's; every other string, the headers and the body were written by
-- whoever sent the callback.
CREATE TABLE IF NOT EXISTS oob_interactions (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    token_id      BIGINT,
    protocol      TEXT NOT NULL,
    unique_id     TEXT NOT NULL DEFAULT '',
    full_id       TEXT NOT NULL DEFAULT '',
    source_ip     TEXT NOT NULL DEFAULT '',
    query_name    TEXT NOT NULL DEFAULT '',
    dns_qtype     TEXT NOT NULL DEFAULT '',
    http_method   TEXT NOT NULL DEFAULT '',
    http_path     TEXT NOT NULL DEFAULT '',
    headers       JSONB NOT NULL DEFAULT '[]',
    body          BYTEA NOT NULL DEFAULT '',
    body_size     BIGINT NOT NULL DEFAULT 0 CHECK (body_size >= 0),
    in_scope_src  BOOLEAN,
    received_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    recorded_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (token_id, task_id) REFERENCES oob_tokens(id, task_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_oob_interactions_task ON oob_interactions(task_id, id);
CREATE INDEX IF NOT EXISTS idx_oob_interactions_token ON oob_interactions(token_id, id);
