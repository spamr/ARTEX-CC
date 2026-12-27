-- Out-of-band callbacks bound to a finding with bind_finding_oob. One callback
-- can support several findings, as a captured exchange can. A callback says only
-- that something reached the listener, so no role here backs a scanner lead,
-- unlike in finding_traffic_bindings and finding_evidence_bindings.
-- interaction_id does not cascade: PruneOOBInteractions passes over every
-- callback named here, and the prune of an older serve still running, which does
-- not know this table, fails rather than delete one. DeleteEngagement deletes the
-- findings, and these rows with them, before the callbacks.
CREATE TABLE IF NOT EXISTS finding_oob_bindings (
    id             BIGSERIAL PRIMARY KEY,
    finding_id     BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    interaction_id BIGINT NOT NULL REFERENCES oob_interactions(id),
    role           TEXT NOT NULL CHECK (role IN ('baseline', 'proof', 'verification', 'supporting')),
    note           TEXT NOT NULL DEFAULT '',
    position       INTEGER NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, interaction_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_oob_order ON finding_oob_bindings(finding_id, position, id);
CREATE INDEX IF NOT EXISTS idx_finding_oob_interaction ON finding_oob_bindings(interaction_id);
