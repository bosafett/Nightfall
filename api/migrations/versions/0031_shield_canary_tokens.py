"""SHIELD v3 phase 4, option 1 (design docs/designs/2026-12-shield-v3-phase4-deception.md §6,
§9): canary tokens / tripwires. No decoy service is stood up; a token is a planted artifact that
calls back to JANUS when it is used.

  * shield_canary_tokens: one row per planted token. The token's value is a credential, shown
    once at creation; JANUS keeps only its sha256 (like a sensor key). Revocable; never deleted.
  * shield_canary_hits: append-only; one row per trip (someone used the bait). Source address and
    a short context are kept; raw is untrusted data, size-capped by the app and never interpreted.
  * nf_canary_authenticate(bytea): resolves a token by hash with no session context, so a trip can
    be recorded before the workspace is known (mirrors nf_sensor_authenticate). Live tokens only.
  * sentinel_sightings gains the 'canary_hit' source: a trip with a globally-routable source
    address becomes an IP indicator sighting (extraction in nightfall/sentinel/extract.py). A trip
    is an observation only: nothing here blocks, opens an incident, or changes a machine.

Revision ID: 0031
Revises: 0030
"""

from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None

UPGRADE = r"""
CREATE TABLE shield_canary_tokens (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id        uuid NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  label               text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
  kind                text NOT NULL CHECK (kind IN ('url', 'dns', 'file', 'aws_key', 'honeytable', 'custom')),
  token_prefix        text NOT NULL CHECK (length(token_prefix) BETWEEN 1 AND 16),
  token_sha256        bytea NOT NULL UNIQUE,
  placement           text NOT NULL DEFAULT '' CHECK (length(placement) <= 300),
  tripped_count       integer NOT NULL DEFAULT 0 CHECK (tripped_count >= 0),
  last_tripped_at     timestamptz,
  created_by_user_id  uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  created_at          timestamptz NOT NULL DEFAULT now(),
  revoked_at          timestamptz,
  revoked_by_user_id  uuid REFERENCES users(id) ON DELETE RESTRICT,
  revoked_reason      text NOT NULL DEFAULT '' CHECK (length(revoked_reason) <= 500),
  CHECK ((revoked_at IS NULL) = (revoked_by_user_id IS NULL)),
  CHECK (revoked_at IS NOT NULL OR revoked_reason = ''),
  UNIQUE (id, workspace_id)
);
CREATE INDEX shield_canary_tokens_ws_idx ON shield_canary_tokens (workspace_id, created_at DESC);
ALTER TABLE shield_canary_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY shield_canary_tokens_tenant ON shield_canary_tokens
  USING (workspace_id = nf_current_workspace()) WITH CHECK (workspace_id = nf_current_workspace());
GRANT SELECT, INSERT ON shield_canary_tokens TO nightfall_app;
GRANT UPDATE (tripped_count, last_tripped_at, revoked_at, revoked_by_user_id, revoked_reason)
  ON shield_canary_tokens TO nightfall_app;

CREATE TABLE shield_canary_hits (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id  uuid NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  token_id      uuid NOT NULL,
  source_ip     inet,
  context       text NOT NULL DEFAULT '' CHECK (length(context) <= 300),
  raw           jsonb NOT NULL DEFAULT '{}',
  observed_at   timestamptz NOT NULL,
  ingested_at   timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (token_id, workspace_id)
    REFERENCES shield_canary_tokens (id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX shield_canary_hits_token_idx ON shield_canary_hits (token_id, observed_at DESC);
CREATE INDEX shield_canary_hits_ws_idx ON shield_canary_hits (workspace_id, ingested_at);
ALTER TABLE shield_canary_hits ENABLE ROW LEVEL SECURITY;
CREATE POLICY shield_canary_hits_tenant ON shield_canary_hits
  USING (workspace_id = nf_current_workspace()) WITH CHECK (workspace_id = nf_current_workspace());
GRANT SELECT, INSERT ON shield_canary_hits TO nightfall_app;

CREATE FUNCTION nf_canary_authenticate(token_hash bytea)
  RETURNS TABLE (token_id uuid, workspace_id uuid)
  LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT id, workspace_id FROM shield_canary_tokens
  WHERE token_sha256 = token_hash AND revoked_at IS NULL
$$;
REVOKE ALL ON FUNCTION nf_canary_authenticate(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION nf_canary_authenticate(bytea) TO nightfall_app;

ALTER TABLE sentinel_sightings DROP CONSTRAINT sentinel_sightings_source_kind_check;
ALTER TABLE sentinel_sightings ADD CONSTRAINT sentinel_sightings_source_kind_check
  CHECK (source_kind IN ('intrusion_alert', 'block', 'host_alert', 'host_change',
                         'aegis_alert', 'incident_entry', 'canary_hit'));
"""

DOWNGRADE = r"""
DELETE FROM sentinel_sightings WHERE source_kind = 'canary_hit';
ALTER TABLE sentinel_sightings DROP CONSTRAINT sentinel_sightings_source_kind_check;
ALTER TABLE sentinel_sightings ADD CONSTRAINT sentinel_sightings_source_kind_check
  CHECK (source_kind IN ('intrusion_alert', 'block', 'host_alert', 'host_change',
                         'aegis_alert', 'incident_entry'));
DROP FUNCTION nf_canary_authenticate(bytea);
DROP TABLE shield_canary_hits;
DROP TABLE shield_canary_tokens;
"""


def upgrade() -> None:
    op.execute(UPGRADE)


def downgrade() -> None:
    op.execute(DOWNGRADE)
