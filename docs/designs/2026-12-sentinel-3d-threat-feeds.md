# SENTINEL step 3d — external threat-feed ingestion

_Design + as-built, 2026-12-02. Extends the SENTINEL indicator store
(`docs/designs/2026-11-sentinel-indicator-store.md`; migrations 0028/0029). Migration 0032._

## 1. Why

SENTINEL today holds indicators from JANUS's own detectors (intrusion/host alerts, blocks,
canary hits), AEGIS alerts, and ones a person enters on an incident (step 3c). It has **no way to
pull in public threat intelligence**. A large amount of high-quality, free, keyless indicator data
is published by the community — botnet/C2 blocklists in particular. Bringing it into the same
store lets SENTINEL correlate the operator's own sightings against known-bad infrastructure.

The idea came from surveying `BigBodyCobain/Shadowbroker` (an AGPL-3.0 OSINT dashboard). **No code
was taken from it** (AGPL network-copyleft is incompatible with this repo's intent); only the
public feed endpoints — which are facts, not copyrightable — informed the catalogue below.

## 2. Scope (and what is deliberately out)

In scope: pull a fixed, reviewed catalogue of **keyless, public C2/malware IP feeds** into
`sentinel_indicators` as low-confidence observations, on an **operator-triggered import** — the
same trust model as step 3c (a person records indicators). Normalization and the existing
`ip_value` guards apply unchanged, so the operator's own / allow-listed / non-global addresses can
never become indicators.

Out of scope (deliberately, to keep the charter and the change small):

- **No new attacker-facing surface, no active scanning.** Import is an outbound GET to a fixed,
  trusted host; nothing listens.
- **No scheduled/background auto-refresh in v1.** The serverless worker connects as
  `nightfall_worker`, which has no grant on the SENTINEL tables (migration 0028 grants only
  `nightfall_app`); wiring a cron refresh would mean widening the worker's grants. Deferred to a
  follow-up that decides the role story. Import is manual, in the app role, like 3c.
- **No operator-supplied feed URLs or API keys.** The catalogue is fixed in code (like the pinned
  ATT&CK map and the recon tool list). Key'd feeds (OTX, Shodan) and CVE/KEV prioritisation are
  separate future work — KEV/CVE don't fit the IP/domain/hash indicator model anyway.
- **No feeds whose format couldn't be verified here.** ViriBack and others are candidates for a
  follow-up once their response format can be confirmed against the live source.
- **Most of ShadowBroker** (aircraft/CCTV/scanner/satellite tracking, the map UI) is outside
  JANUS's "authorized assets only / defensive" charter and is not adopted.

## 3. Feed catalogue (v1)

| slug | source | type | notes |
|---|---|---|---|
| `abuse_feodo` | abuse.ch Feodo Tracker `ipblocklist.json` | ip | Active botnet C2 (Dridex/Emotet/etc.). Stable documented JSON (`ip_address`). |
| `c2intel_cobaltstrike` | C2IntelFeeds `IPPortC2s-30day.csv` (raw.githubusercontent) | ip | Suspected Cobalt Strike C2 seen ≤30 days. `#ip,port,ioc` header; first column is the IP. |

Both are free, keyless, public, and widely used defensively. The operator's environment must allow
outbound HTTPS to the feed hosts; `raw.githubusercontent.com` is normally already reachable,
`feodotracker.abuse.ch` may need to be allowed where JANUS runs.

## 4. Data model (migration 0032, held)

- **`sentinel_feeds`** — per-workspace bookkeeping/provenance, one row per (workspace, slug), with a
  stable `id` that feed sightings point at. Columns: last run time/status/http-status, entries seen,
  indicators recorded, last error, who ran it. RLS tenant policy; `GRANT SELECT, INSERT (workspace_id,
  slug)` and column-level `GRANT UPDATE` of the run fields to `nightfall_app` (the shield_* grant
  convention).
- **`sentinel_sightings`** — `source_kind` CHECK extended with `'threat_feed'` (as canary added
  `'canary_hit'`). A **partial unique index** `(workspace_id, indicator_id, source_id) WHERE
  source_kind='threat_feed'` lets a feed contribute **at most one sighting per indicator**, so daily
  re-imports refresh `last_seen`/`expires_at` without inflating `sighting_count` or bloating the
  table.

No change to `sentinel_indicators`. Feed indicators use the existing per-type TTL
(`ip` 30d) and stay **computed_confidence = low** — a single community-feed listing is a suspicion,
not ground truth; a person's `malicious` assessment is still the only thing that makes confidence
high. (Deliberately unlike the detector path, which bumps repeats to `medium`.)

## 5. Ingestion (app role, in the request)

`sentinel/feeds.py`: fetch (httpx GET, honest UA, 20s timeout, 16 MB cap, ≤5000 entries) → parse →
normalize+guard (`ip_value` logic, allow-list loaded once, in Python) → bulk upsert indicators and
insert sightings in a few array statements (not per-row). A non-200 or fetch error is recorded on
the feed row as `status='error'` and returned to the UI; it never raises to the caller. Every import
writes an audit entry (`sentinel.feed_imported`).

## 6. API (under `/api/workspaces/{id}/sentinel`)

- `GET /feeds` — catalogue + per-workspace last-run status. `READ`.
- `POST /feeds/{slug}/import` — import now; returns the run summary. Permission `WORK` — the same as
  step 3c person-entered indicators.

## 7. UI

A Feeds panel on the Intrusion Detection page: each feed with its last-run status and an
**Import now** button, showing entries seen / indicators recorded / errors. Imported indicators
appear in the existing SENTINEL indicator list and detail, assessable as usual.

## 8. Follow-ups (not in v1)

Scheduled auto-refresh (needs the worker-role decision), key'd feeds (OTX/Shodan), ViriBack and
other formats once verified, and CISA KEV as CVE-prioritisation (a different model, not indicators).
