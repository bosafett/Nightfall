"""SENTINEL step 3d (design docs/designs/2026-12-sentinel-3d-threat-feeds.md): ingest public,
keyless threat-intel feeds into the indicator store.

  * sentinel_feeds: per-workspace bookkeeping/provenance, one row per (workspace, feed slug), with
    a stable id that feed sightings point at. Records the last run (time, status, http status,
    entries seen, indicators recorded, error, who ran it). The catalogue of feeds lives in code
    (nightfall/sentinel/feeds.py), not here.
  * sentinel_sightings gains the 'threat_feed' source. A partial unique index lets a feed add at
    most one sighting per indicator, so re-imports refresh the indicator's last_seen/expiry without
    inflating sighting_count or bloating the table.

Feed indicators go through the existing sentinel_indicators upsert (per-type TTL) and stay
computed_confidence = low: a single community-feed listing is a suspicion, not ground truth. An
import is an observation only — nothing here blocks, opens an incident, or changes a machine.

Revision ID: 0032
Revises: 0031
"""

from alembic import op

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None

UPGRADE = r"""
CREATE TABLE sentinel_feeds (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id       uuid NOT NULL REFERENCES workspaces(id) ON DELETE RESTRICT,
  slug               text NOT NULL CHECK (slug ~ '^[a-z0-9_]{1,64}$'),
  last_run_at        timestamptz,
  last_status        text CHECK (last_status IN ('ok', 'error')),
  last_http_status   integer,
  last_entries       integer NOT NULL DEFAULT 0 CHECK (last_entries >= 0),
  last_recorded      integer NOT NULL DEFAULT 0 CHECK (last_recorded >= 0),
  last_error         text NOT NULL DEFAULT '' CHECK (length(last_error) <= 1000),
  last_run_by_user_id uuid REFERENCES users(id) ON DELETE RESTRICT,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, slug),
  UNIQUE (id, workspace_id)
);
CREATE INDEX sentinel_feeds_ws_idx ON sentinel_feeds (workspace_id, slug);
ALTER TABLE sentinel_feeds ENABLE ROW LEVEL SECURITY;
CREATE POLICY sentinel_feeds_tenant ON sentinel_feeds
  USING (workspace_id = nf_current_workspace()) WITH CHECK (workspace_id = nf_current_workspace());
GRANT SELECT ON sentinel_feeds TO nightfall_app;
GRANT INSERT (workspace_id, slug) ON sentinel_feeds TO nightfall_app;
GRANT UPDATE (last_run_at, last_status, last_http_status, last_entries, last_recorded, last_error,
              last_run_by_user_id) ON sentinel_feeds TO nightfall_app;

ALTER TABLE sentinel_sightings DROP CONSTRAINT sentinel_sightings_source_kind_check;
ALTER TABLE sentinel_sightings ADD CONSTRAINT sentinel_sightings_source_kind_check
  CHECK (source_kind IN ('intrusion_alert', 'block', 'host_alert', 'host_change',
                         'aegis_alert', 'incident_entry', 'canary_hit', 'threat_feed'));
CREATE UNIQUE INDEX sentinel_sightings_feed_uniq ON sentinel_sightings (workspace_id, indicator_id, source_id)
  WHERE source_kind = 'threat_feed';
"""

DOWNGRADE = r"""
DROP INDEX sentinel_sightings_feed_uniq;
DELETE FROM sentinel_sightings WHERE source_kind = 'threat_feed';
ALTER TABLE sentinel_sightings DROP CONSTRAINT sentinel_sightings_source_kind_check;
ALTER TABLE sentinel_sightings ADD CONSTRAINT sentinel_sightings_source_kind_check
  CHECK (source_kind IN ('intrusion_alert', 'block', 'host_alert', 'host_change',
                         'aegis_alert', 'incident_entry', 'canary_hit'));
DROP TABLE sentinel_feeds;
"""


def upgrade() -> None:
    op.execute(UPGRADE)


def downgrade() -> None:
    op.execute(DOWNGRADE)
