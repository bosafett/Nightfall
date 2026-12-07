"""SENTINEL step 3e (design docs/designs/2026-12-sentinel-3e-feed-auto-refresh.md): scheduled
auto-refresh of the public threat-intel feeds (step 3d, migration 0032).

  * sentinel_feeds gains auto_refresh: an owner opt-in, per (workspace, feed). The daily cron
    (/api/internal/worker/drain) imports every feed whose auto_refresh is on and whose last run is
    older than the throttle, in the worker (nightfall_worker).
  * The worker already writes indicators and AEGIS sightings (migration 0029). This adds exactly
    what the feed import additionally needs: read/write the feed bookkeeping row (and list due feeds
    across workspaces, like monitor_authorizations_worker), SELECT sentinel_sightings (the bulk
    upsert uses INSERT ... RETURNING, which needs SELECT), and SELECT the SHIELD allow-list (for the
    ip_value guard). The worker is NOBYPASSRLS and runs with workspace context, so tenant isolation
    is unchanged; feed indicators still enter at computed_confidence = low.

Revision ID: 0033
Revises: 0032
"""

from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None

UPGRADE = r"""
ALTER TABLE sentinel_feeds ADD COLUMN auto_refresh boolean NOT NULL DEFAULT false;
GRANT UPDATE (auto_refresh) ON sentinel_feeds TO nightfall_app;

-- The scheduled refresh runs as nightfall_worker. It lists due feeds across workspaces (one
-- cross-tenant SELECT, like monitor_authorizations_worker), then imports each with that feed's
-- workspace context set, under the existing per-tenant policy.
CREATE POLICY sentinel_feeds_worker ON sentinel_feeds TO nightfall_worker
  USING (true) WITH CHECK (true);
GRANT SELECT ON sentinel_feeds TO nightfall_worker;
GRANT INSERT (workspace_id, slug) ON sentinel_feeds TO nightfall_worker;
GRANT UPDATE (last_run_at, last_status, last_http_status, last_entries, last_recorded, last_error,
              last_run_by_user_id) ON sentinel_feeds TO nightfall_worker;

-- import_feed's bulk upsert is INSERT ... ON CONFLICT (workspace_id, indicator_id, source_id)
-- WHERE source_kind='threat_feed' DO NOTHING RETURNING indicator_id. That needs SELECT on exactly
-- the arbiter and returned columns — the conflict target, the partial-index predicate column, and
-- indicator_id. The content columns (event_time, techniques, sensor_id, ...) stay unreadable to
-- the worker. INSERT and the indicator writes were already granted in 0029. The ip_value guard
-- reads the SHIELD allow-list.
GRANT SELECT (workspace_id, indicator_id, source_id, source_kind) ON sentinel_sightings TO nightfall_worker;
GRANT SELECT ON shield_block_allowlist TO nightfall_worker;
"""

DOWNGRADE = r"""
REVOKE SELECT ON shield_block_allowlist FROM nightfall_worker;
REVOKE SELECT (workspace_id, indicator_id, source_id, source_kind) ON sentinel_sightings FROM nightfall_worker;
REVOKE UPDATE (last_run_at, last_status, last_http_status, last_entries, last_recorded, last_error,
               last_run_by_user_id) ON sentinel_feeds FROM nightfall_worker;
REVOKE INSERT (workspace_id, slug) ON sentinel_feeds FROM nightfall_worker;
REVOKE SELECT ON sentinel_feeds FROM nightfall_worker;
DROP POLICY sentinel_feeds_worker ON sentinel_feeds;
REVOKE UPDATE (auto_refresh) ON sentinel_feeds FROM nightfall_app;
ALTER TABLE sentinel_feeds DROP COLUMN auto_refresh;
"""


def upgrade() -> None:
    op.execute(UPGRADE)


def downgrade() -> None:
    op.execute(DOWNGRADE)
