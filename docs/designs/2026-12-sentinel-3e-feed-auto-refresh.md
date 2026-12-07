# SENTINEL step 3e — scheduled threat-feed auto-refresh

_Design + as-built, 2026-12-07. Follow-up to step 3d (`docs/designs/2026-12-sentinel-3d-threat-feeds.md`,
migration 0032). Built; migration 0033 (held for owner approval before it is pushed)._

## 1. Why

Step 3d imports the fixed feed catalogue (abuse.ch Feodo Tracker, C2IntelFeeds Cobalt Strike) into
`sentinel_indicators` on an **operator-triggered** "Import now" click. C2 blocklists turn over
constantly and indicators carry a 30-day TTL, so a store that is only refreshed when someone
remembers to click goes stale: correlation against known-bad infrastructure quietly degrades. 3d
deferred automatic refresh explicitly (3d §2, §8) because the only background execution path — the
daily cron — runs as `nightfall_worker`, which has **no grant on the SENTINEL tables**. This doc
scopes that follow-up: the role decision, the schedule, and the small surface it adds.

## 2. The constraint (why 3d stopped here)

- The one scheduled entry point is the Vercel cron `GET /api/internal/worker/drain` (daily, 04:17
  UTC; `vercel.json`). It authenticates with `CRON_SECRET` (`main.py:_cron_auth`) and calls
  `schedule_monitors()` then `drain()` (`serverless.py`).
- Both run as **`nightfall_worker`**. There is no app-role background path by design: on-demand jobs
  "never [connect] with the API's role" (`serverless.py` docstring).
- `nightfall_worker` is created `NOBYPASSRLS` (`cli.py`), so it is subject to row-level security —
  tenant isolation holds as long as the run sets workspace context (`set_workspace_context`), exactly
  as `schedule()` already does per authorization.
- What the worker **already** has (migration 0029, the AEGIS path): full column-scoped write of
  `sentinel_indicators` (SELECT/INSERT/UPDATE) and `INSERT` on `sentinel_sightings`, each with a
  `USING (true)` worker policy or the per-tenant policy. So the indicator half of `import_feed`
  already works in the worker.
- What it was **missing**: anything on `sentinel_feeds` (new in 0032, app-only), `SELECT` on the
  SHIELD allow-list (the `ip_value` guard reads it), and enough `SELECT` on `sentinel_sightings` for
  the feed upsert's `ON CONFLICT … RETURNING` (0029 gave the worker `INSERT` only, deliberately no
  read). `import_feed` therefore could not run in the worker as the code stood.

So the whole of 3e reduces to one decision — **how the worker gets exactly the extra reads/writes
`import_feed` needs, and nothing more** — plus a thin scheduling loop that mirrors `schedule()`.

## 3. The role decision

`import_feed` (3d, `sentinel/feeds.py`) touches four tables: SELECT `shield_block_allowlist`;
SELECT/INSERT/UPDATE `sentinel_indicators`; INSERT `sentinel_sightings`; SELECT/UPDATE run-fields on
`sentinel_feeds`. Two ways to give the worker that reach:

| Option | What | Verdict |
|---|---|---|
| **A — mirror the app grants to the worker** (new migration) | Column-scoped `GRANT`s to `nightfall_worker` matching exactly what `nightfall_app` has on the three tables, plus `SELECT` on `shield_block_allowlist`. The import logic stays the Python in `feeds.py`, run under worker RLS + workspace context. | **Recommended.** Matches the existing worker convention (it already holds e.g. `UPDATE (last_run_at, …) ON monitor_authorizations`, `SELECT, INSERT ON alerts`). The guards (`ip_value`, parsing, httpx fetch, bulk upsert) are real Python and cannot move into SQL cleanly. |
| **B — `SECURITY DEFINER` function** (like `nf_sentinel_assess`) | A privileged function owns the writes; the worker gets `EXECUTE` only. | Rejected for the whole import: the parse/guard/fetch pipeline is Python, not expressible as one SQL function. A definer wrapper around only the bulk upsert would split the logic across two trust models for no real narrowing — the worker would still drive the fetch and the guards. |

Option A widens the worker's reach to the indicator store. This is acceptable and bounded: the
worker is already `NOBYPASSRLS` and per-workspace; the grants are column-scoped (no `DELETE`, no
touching `computed_confidence` beyond what app already writes); confidence stays `low` so an
auto-imported row can never reach `malicious` without a person's assessment (still app-role,
`nf_sentinel_assess`); and the partial unique index from 0032 caps a feed at one sighting per
indicator, so a runaway refresh cannot inflate counts or bloat the table.

**Grants added (migration 0033, held) — only the gaps on top of 0029:**

```
-- sentinel_feeds: list due feeds across workspaces (one cross-tenant SELECT, like
-- monitor_authorizations_worker), then import each with that feed's workspace context set.
CREATE POLICY sentinel_feeds_worker ON sentinel_feeds TO nightfall_worker USING (true) WITH CHECK (true);
GRANT SELECT ON sentinel_feeds TO nightfall_worker;
GRANT INSERT (workspace_id, slug) ON sentinel_feeds TO nightfall_worker;  -- _feed_row_id's get-or-create
GRANT UPDATE (last_run_at, last_status, last_http_status, last_entries, last_recorded,
              last_error, last_run_by_user_id) ON sentinel_feeds TO nightfall_worker;

-- The feed upsert is INSERT … ON CONFLICT (workspace_id, indicator_id, source_id)
-- WHERE source_kind='threat_feed' DO NOTHING RETURNING indicator_id. That needs SELECT on exactly
-- the arbiter + predicate + returned columns — nothing else. Content columns (event_time,
-- techniques, sensor_id, …) stay unreadable to the worker. (INSERT was already granted in 0029.)
GRANT SELECT (workspace_id, indicator_id, source_id, source_kind) ON sentinel_sightings TO nightfall_worker;

GRANT SELECT ON shield_block_allowlist TO nightfall_worker;  -- the ip_value guard
```

The indicator writes are **not** re-granted — 0029 already covers them. The worker is **not**
granted `UPDATE (auto_refresh)`: the opt-in is set by the operator in the app role (§5). The
narrower `SELECT` on four sighting columns (rather than full `SELECT`) was confirmed by testing the
exact upsert statement: the `ON CONFLICT` partial-index inference reads the arbiter and predicate
columns, and that is all the worker can see.

## 4. Schedule model

Keep it as small as the monitor scheduler. **Opt-in per (workspace, feed), fixed daily cadence** —
no per-feed custom intervals in v1.

- New column `sentinel_feeds.auto_refresh boolean NOT NULL DEFAULT false` (migration 0033).
- A new `refresh_due_feeds(sessions, now)` in `sentinel/feeds.py` (worker role), called from the
  cron handler right after `schedule_monitors()`:

  ```
  queued = schedule_monitors()
  refreshed = refresh_due_feeds(worker_sessions, utcnow())   # new
  drained = drain()
  ```

- `refresh_due_feeds` selects rows `WHERE auto_refresh AND (last_run_at IS NULL OR last_run_at <
  now - RUN_EVERY)`, then for each runs `import_feed(...)` **in its own transaction with that
  workspace's context**, one `try/except` per feed so one bad feed can't stop the others — the exact
  shape of `scheduler.schedule()`. `RUN_EVERY = 20h` (same constant spirit as monitors: a daily cron
  with a sub-day throttle, so a manual import earlier the same day suppresses the auto one).
- **Bounded run:** a per-run cap (`MAX_FEEDS_PER_RUN`, e.g. 50 (workspace, feed) pairs) and the
  existing 20s per-fetch timeout keep the cron inside its budget; `import_feed` already records
  errors on the row instead of raising. At current scale (one operator, two feeds) this is trivial;
  the cap is there so it degrades gracefully, not as a live concern.

Auto runs reuse the existing audit action `sentinel.feed_imported` with `ActorType.SYSTEM` and
`last_run_by_user_id = NULL` (the column is already nullable; `nf_current_user()` is null for the
worker). The UI's existing per-feed status line (last run / status / recorded) already renders this.

## 5. API + UI (small additions)

- **Toggle, owner-only.** Enabling a *standing automatic* action is the same class as a SHIELD
  monitor authorization, which is `MONITORS_MANAGE` (owner-only) — not the `WORK` permission that
  guards a one-off manual import (3d §6). New endpoint `POST /feeds/{slug}/auto_refresh` with body
  `{enabled: bool}`, permission `MONITORS_MANAGE`; it upserts the `sentinel_feeds` row (creating it
  if the feed was never imported) and sets `auto_refresh`. Needs an app-role `GRANT UPDATE
  (auto_refresh) ON sentinel_feeds TO nightfall_app` and `INSERT (…, auto_refresh)`.
- **UI.** The existing Feeds panel (`web/components/shield/Feeds.tsx`) gains a per-feed "Auto-refresh
  daily" switch beside "Import now", shown only to owners; everyone keeps the read-only status line.
  `FeedOut` gains `auto_refresh: bool`.

## 6. Prerequisites / env

- Outbound HTTPS to the feed hosts must be reachable **from the worker process** (not the locked
  tool sandbox — this is a plain `httpx` GET from the API/worker runtime). `raw.githubusercontent.com`
  is normally already allowed; `feodotracker.abuse.ch` may need to be added where JANUS runs (same
  note as 3d §3). If a host is blocked the run records `status='error'` on the row and the operator
  sees it — it fails visibly, not silently.
- No new infrastructure, no new cron (reuses the daily drain), no new secret.

## 7. Out of scope (unchanged from 3d, restated)

Per-feed custom intervals; operator-supplied feed URLs or keys; key'd feeds (OTX/Shodan); new feeds
whose format isn't verified here; any attacker-facing surface. Auto-refresh adds **cadence only** —
same fixed catalogue, same guards, same low confidence, same manual path still available.

## 8. As-built

1. Migration 0033 (held): `auto_refresh` column; app `UPDATE (auto_refresh)`; the §3 worker grants
   and `sentinel_feeds_worker` policy.
2. `sentinel/feeds.py`: `REFRESH_EVERY = 20h`, `MAX_FEEDS_PER_RUN = 50`, `set_auto_refresh(...)`,
   `refresh_due_feeds(sessions, now)`. `serverless.refresh_feeds()` + the cron handler in `main.py`
   now return `feeds_refreshed`.
3. `sentinel/routes.py`: `POST /feeds/{slug}/auto_refresh` (`MONITORS_MANAGE`); `auto_refresh` on
   `FeedOut`; a `threat_feed` branch in the sighting description so feed sightings read nicely.
4. `web`: owner-only "Auto-refresh daily" toggle in `Feeds.tsx`; OpenAPI + `schema.d.ts`
   regenerated.
5. Tests (`tests/test_sentinel_feeds.py`): owner-only toggle (admin 403), unknown feed 404, a due
   feed imported by the **worker role** under its 0033 grants + RLS (null `last_run_by`), the 20h
   throttle, and feeds not opted in skipped. `tests/test_sentinel_sources.py` updated for the
   narrowed sighting read. Full API suite 581 passed; web typecheck/lint/48 vitest green.
