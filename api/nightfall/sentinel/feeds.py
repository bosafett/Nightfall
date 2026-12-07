"""SENTINEL step 3d: ingest public, keyless threat-intel feeds into the indicator store
(design docs/designs/2026-12-sentinel-3d-threat-feeds.md; migration 0032).

Operator-triggered import, in the app role, with the same trust model as step 3c (a person records
indicators). The feed catalogue is fixed in code — no operator-supplied URLs, no API keys, fixed
trusted hosts. Each feed value is normalized and passed through the same guards as the detectors
(ip_value): the operator's own, allow-listed, and non-globally-routable addresses never become
indicators. An import is an observation only; nothing here blocks, opens an incident, or changes a
machine.

Feed indicators stay computed_confidence = low (a single community-feed listing is a suspicion, not
ground truth); a person's 'malicious' assessment is still the only thing that makes confidence high.
A feed adds at most one sighting per indicator (partial unique index), so re-imports refresh
last_seen/expiry without inflating sighting_count.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

import httpx
from sqlalchemy import text
from sqlalchemy.orm import Session

from nightfall.sentinel.extract import TTL, domain_value

log = logging.getLogger("nightfall.sentinel")

USER_AGENT = "JANUS/0.1 (authorized security assessment)"
TIMEOUT = 20.0
MAX_BODY = 16 * 1024 * 1024
MAX_ENTRIES = 5000
SOURCE_KIND = "threat_feed"
REFRESH_EVERY = timedelta(
    hours=20
)  # a daily cron with a sub-day throttle: a manual run suppresses it
MAX_FEEDS_PER_RUN = (
    50  # a bound so one cron tick stays inside its budget; not a live limit at scale
)

Entry = tuple[str, str]  # (indicator type, raw value)


@dataclass(frozen=True)
class FeedDef:
    slug: str
    name: str
    url: str
    description: str
    parse: Callable[[bytes], list[Entry]]


def _parse_feodo(body: bytes) -> list[Entry]:
    """abuse.ch Feodo Tracker ipblocklist.json: a JSON array of objects with 'ip_address'."""
    data = json.loads(body)
    out: list[Entry] = []
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict):
                ip = row.get("ip_address")
                if isinstance(ip, str) and ip.strip():
                    out.append(("ip", ip.strip()))
    return out


def _parse_c2intel_csv(body: bytes) -> list[Entry]:
    """C2IntelFeeds IPPortC2s-30day.csv: '#ip,port,ioc' header, then ip,port,description."""
    out: list[Entry] = []
    for line in body.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        first = line.split(",", 1)[0].strip()
        if first:
            out.append(("ip", first))
    return out


FEEDS: dict[str, FeedDef] = {
    "abuse_feodo": FeedDef(
        slug="abuse_feodo",
        name="abuse.ch Feodo Tracker (botnet C2)",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        description="Active botnet command-and-control IPs (Dridex, Emotet and similar).",
        parse=_parse_feodo,
    ),
    "c2intel_cobaltstrike": FeedDef(
        slug="c2intel_cobaltstrike",
        name="C2IntelFeeds Cobalt Strike C2 (30-day)",
        url="https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPPortC2s-30day.csv",
        description="Suspected Cobalt Strike C2 server IPs seen in the last 30 days.",
        parse=_parse_c2intel_csv,
    ),
}


@dataclass
class ImportResult:
    status: str  # "ok" | "error"
    http_status: int
    entries: int  # candidate entries parsed (before guards)
    recorded: int  # new sightings added
    error: str


def fetch(feed: FeedDef) -> tuple[int, bytes]:
    """One GET to the feed's fixed URL. Honest UA, capped body; redirects followed by httpx."""
    with (
        httpx.Client(
            timeout=TIMEOUT,
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        ) as client,
        client.stream("GET", feed.url) as resp,
    ):
        chunks: list[bytes] = []
        size = 0
        for chunk in resp.iter_bytes():
            size += len(chunk)
            if size > MAX_BODY:
                raise ValueError("feed response exceeded the size cap")
            chunks.append(chunk)
        return resp.status_code, b"".join(chunks)


def _feed_row_id(db: Session, workspace_id: uuid.UUID, slug: str) -> uuid.UUID:
    db.execute(
        text(
            "INSERT INTO sentinel_feeds (workspace_id, slug) VALUES (:w, :s) "
            "ON CONFLICT (workspace_id, slug) DO NOTHING"
        ),
        {"w": workspace_id, "s": slug},
    )
    feed_id: uuid.UUID = db.execute(
        text("SELECT id FROM sentinel_feeds WHERE workspace_id = :w AND slug = :s"),
        {"w": workspace_id, "s": slug},
    ).scalar_one()
    return feed_id


def _allowlist_nets(
    db: Session, workspace_id: uuid.UUID
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The workspace's live SHIELD allow-list, loaded once (the per-row guard query, batched)."""
    rows = (
        db.execute(
            text(
                "SELECT cidr FROM shield_block_allowlist "
                "WHERE workspace_id = :w AND removed_at IS NULL"
            ),
            {"w": workspace_id},
        )
        .scalars()
        .all()
    )
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for c in rows:
        try:
            nets.append(ipaddress.ip_network(str(c), strict=False))
        except ValueError:
            continue
    return nets


def _ip_value(raw: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> str | None:
    """Same rule as extract.ip_value, with the allow-list checked in Python (loaded once)."""
    try:
        addr = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    if not addr.is_global or addr.is_multicast:
        return None
    if any(addr.version == n.version and addr in n for n in nets):
        return None
    return str(addr)


def _upsert(
    db: Session,
    workspace_id: uuid.UUID,
    feed_id: uuid.UUID,
    type_: str,
    values: list[str],
    now: datetime,
) -> int:
    """Bulk-upsert indicators for one type, then add one sighting each (deduped per feed).
    Returns the number of new sightings added; sighting_count is bumped only for those."""
    if not values:
        return 0
    ttl = TTL[type_]
    expires = now + ttl if ttl else None
    ids = (
        db.execute(
            text(
                "INSERT INTO sentinel_indicators "
                "  (workspace_id, type, value, first_seen, last_seen, sighting_count, "
                "   computed_confidence, expires_at) "
                "SELECT :w, :t, v, :e, :e, 0, 'low', :x FROM unnest(CAST(:vals AS text[])) AS v "
                "ON CONFLICT (workspace_id, type, value) DO UPDATE SET "
                "  first_seen = LEAST(sentinel_indicators.first_seen, EXCLUDED.first_seen), "
                "  last_seen = GREATEST(sentinel_indicators.last_seen, EXCLUDED.last_seen), "
                "  expires_at = CASE WHEN EXCLUDED.expires_at IS NULL THEN NULL "
                "    ELSE GREATEST(sentinel_indicators.expires_at, EXCLUDED.expires_at) END "
                "RETURNING id"
            ),
            {"w": workspace_id, "t": type_, "e": now, "x": expires, "vals": values},
        )
        .scalars()
        .all()
    )
    if not ids:
        return 0
    new_ids = (
        db.execute(
            text(
                "INSERT INTO sentinel_sightings "
                "  (workspace_id, indicator_id, source_kind, source_id, techniques, event_time) "
                "SELECT :w, iid, :k, :f, '{}', :e FROM unnest(CAST(:iids AS uuid[])) AS iid "
                "ON CONFLICT (workspace_id, indicator_id, source_id) "
                "  WHERE source_kind = 'threat_feed' DO NOTHING "
                "RETURNING indicator_id"
            ),
            {"w": workspace_id, "k": SOURCE_KIND, "f": feed_id, "e": now, "iids": ids},
        )
        .scalars()
        .all()
    )
    if new_ids:
        db.execute(
            text(
                "UPDATE sentinel_indicators SET sighting_count = sighting_count + 1 "
                "WHERE workspace_id = :w AND id = ANY(CAST(:ids AS uuid[]))"
            ),
            {"w": workspace_id, "ids": new_ids},
        )
    return len(new_ids)


def _finish(
    db: Session,
    feed_id: uuid.UUID,
    *,
    status: str,
    http_status: int,
    entries: int,
    recorded: int,
    error: str,
    now: datetime,
    user_id: uuid.UUID | None,
) -> None:
    db.execute(
        text(
            "UPDATE sentinel_feeds SET last_run_at = :r, last_status = :s, last_http_status = :h, "
            "  last_entries = :n, last_recorded = :c, last_error = :e, last_run_by_user_id = :u "
            "WHERE id = :id"
        ),
        {
            "r": now,
            "s": status,
            "h": http_status or None,
            "n": entries,
            "c": recorded,
            "e": error[:1000],
            "u": user_id,
            "id": feed_id,
        },  # fmt: skip
    )


def import_feed(
    db: Session,
    workspace_id: uuid.UUID,
    slug: str,
    *,
    now: datetime,
    user_id: uuid.UUID | None,
) -> ImportResult:
    """Fetch a feed, normalize + guard its entries, and record them as SENTINEL indicators.
    A fetch or HTTP error is recorded on the feed row and returned; it never raises."""
    feed = FEEDS[slug]
    feed_id = _feed_row_id(db, workspace_id, slug)
    http_status = 0
    try:
        http_status, body = fetch(feed)
        if http_status != 200:
            raise ValueError(f"feed returned HTTP {http_status}")
        entries = feed.parse(body)[:MAX_ENTRIES]
    except Exception as exc:  # network, HTTP, or parse error — surface it, don't crash the request
        msg = (str(exc) or exc.__class__.__name__)[:1000]
        _finish(
            db, feed_id, status="error", http_status=http_status, entries=0, recorded=0,
            error=msg, now=now, user_id=user_id,
        )  # fmt: skip
        log.warning("SENTINEL threat feed %s import failed: %s", slug, msg)
        return ImportResult("error", http_status, 0, 0, msg)

    nets = _allowlist_nets(db, workspace_id)
    by_type: dict[str, set[str]] = {}
    for type_, raw in entries:
        if type_ == "ip":
            value = _ip_value(raw, nets)
        elif type_ == "domain":
            value = domain_value(raw)
        else:
            value = None
        if value is not None:
            by_type.setdefault(type_, set()).add(value)

    recorded = 0
    for type_, values in by_type.items():
        recorded += _upsert(db, workspace_id, feed_id, type_, sorted(values), now)
    _finish(
        db, feed_id, status="ok", http_status=http_status, entries=len(entries),
        recorded=recorded, error="", now=now, user_id=user_id,
    )  # fmt: skip
    return ImportResult("ok", http_status, len(entries), recorded, "")


def set_auto_refresh(db: Session, workspace_id: uuid.UUID, slug: str, enabled: bool) -> None:
    """Owner opt-in for the daily scheduled refresh (app role). Creates the feed's bookkeeping row
    if the feed was never imported; does not import now."""
    _feed_row_id(db, workspace_id, slug)
    db.execute(
        text("UPDATE sentinel_feeds SET auto_refresh = :v WHERE workspace_id = :w AND slug = :s"),
        {"v": enabled, "w": workspace_id, "s": slug},
    )


def refresh_due_feeds(sessions: Callable[[], Session], now: datetime) -> int:
    """Worker role, called by the daily cron after the monitors are scheduled. Imports every feed
    whose auto_refresh is on and whose last run is older than REFRESH_EVERY, each in its own
    transaction with that feed's workspace context. import_feed records a fetch/HTTP error on the
    row instead of raising, and the per-feed guard here stops any other failure from halting the
    rest. Returns how many feeds were refreshed."""
    from nightfall.core.db.session import set_workspace_context

    with sessions() as db:
        due = db.execute(
            text(
                "SELECT workspace_id, slug FROM sentinel_feeds "
                "WHERE auto_refresh AND slug = ANY(:slugs) "
                "  AND (last_run_at IS NULL OR last_run_at < :cutoff) "
                "ORDER BY last_run_at NULLS FIRST LIMIT :cap"
            ),
            {"slugs": list(FEEDS), "cutoff": now - REFRESH_EVERY, "cap": MAX_FEEDS_PER_RUN},
        ).all()
    done = 0
    for workspace_id, slug in due:
        try:
            with sessions() as db:
                set_workspace_context(db, workspace_id)
                import_feed(db, workspace_id, slug, now=now, user_id=None)
                db.commit()
            done += 1
        except Exception:  # one feed's failure must not stop the others
            log.exception("SENTINEL scheduled refresh failed for %s / %s", workspace_id, slug)
    return done
