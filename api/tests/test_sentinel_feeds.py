"""SENTINEL step 3d: external threat-feed ingestion, through the HTTP API.

Covers: an operator-triggered import that records IP indicators (with the ip_value guards — private
and allow-listed addresses are skipped); re-import deduplication (one sighting per feed, last_seen
refreshed, no sighting_count inflation); the CSV parser; a fetch/HTTP error reported not raised;
the WORK permission; tenant isolation; an unknown feed; and the audit trail. The network is never
touched — feeds.fetch is monkeypatched.
"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from nightfall.core.clock import utcnow
from nightfall.core.db.models import Role
from nightfall.sentinel import feeds
from tests.conftest import Factory, Member, audit_actions, use
from tests.phase3_helpers import make_worker

GLOBAL_A = "1.2.3.4"
GLOBAL_B = "8.8.8.8"
PRIVATE = "10.0.0.5"
FEODO = "abuse_feodo"
C2INTEL = "c2intel_cobaltstrike"


def _feodo(*ips: str) -> bytes:
    return json.dumps([{"ip_address": ip, "port": 443} for ip in ips]).encode()


def _patch(monkeypatch: pytest.MonkeyPatch, status: int, body: bytes) -> None:
    monkeypatch.setattr(feeds, "fetch", lambda feed: (status, body))


def _owner(client: TestClient, factory: Factory) -> tuple[Member, str]:
    ws = factory.workspace()
    owner = factory.sign_in(factory.member(ws, Role.OWNER), mfa_verified=True)
    use(client, owner)
    return owner, f"/api/workspaces/{ws}/sentinel"


def _indicators(db: Session) -> dict[str, int]:
    return {
        r.value: r.sighting_count
        for r in db.execute(text("SELECT value, sighting_count FROM sentinel_indicators")).all()
    }


def test_import_records_global_ips_and_skips_private(
    client: TestClient, factory: Factory, owner_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    _patch(monkeypatch, 200, _feodo(GLOBAL_A, PRIVATE, GLOBAL_A))  # duplicate GLOBAL_A, one private
    r = client.post(f"{base}/feeds/{FEODO}/import")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ok" and body["entries"] == 3 and body["recorded"] == 1

    inds = _indicators(owner_db)
    assert set(inds) == {GLOBAL_A}  # private skipped, duplicate collapsed
    kinds = owner_db.execute(text("SELECT source_kind FROM sentinel_sightings")).scalars().all()
    assert kinds == ["threat_feed"]
    listed = {f["slug"]: f for f in client.get(f"{base}/feeds").json()}
    assert listed[FEODO]["last_status"] == "ok" and listed[FEODO]["last_recorded"] == 1


def test_reimport_dedupes_sightings_and_refreshes(
    client: TestClient, factory: Factory, owner_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    _patch(monkeypatch, 200, _feodo(GLOBAL_A))
    assert client.post(f"{base}/feeds/{FEODO}/import").json()["recorded"] == 1
    # second import of the same value: no new sighting, count stays 1
    assert client.post(f"{base}/feeds/{FEODO}/import").json()["recorded"] == 0
    assert _indicators(owner_db) == {GLOBAL_A: 1}
    n = owner_db.execute(text("SELECT count(*) FROM sentinel_sightings")).scalar_one()
    assert n == 1


def test_allowlisted_address_is_not_an_indicator(
    client: TestClient, factory: Factory, owner_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    owner, base = _owner(client, factory)
    ws = base.split("/")[3]
    owner_db.execute(
        text(
            "INSERT INTO shield_block_allowlist (workspace_id, cidr, note, added_by_user_id) "
            "VALUES (:w, CAST(:c AS cidr), 'ours', :u)"
        ),
        {"w": ws, "c": f"{GLOBAL_A}/32", "u": str(owner.user.id)},
    )
    owner_db.commit()
    _patch(monkeypatch, 200, _feodo(GLOBAL_A, GLOBAL_B))
    assert client.post(f"{base}/feeds/{FEODO}/import").json()["recorded"] == 1
    assert set(_indicators(owner_db)) == {GLOBAL_B}  # the allow-listed one was skipped


def test_csv_feed_parses_first_column(
    client: TestClient, factory: Factory, owner_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    csv = b"#ip,port,ioc\n8.8.8.8,443,Possible Cobaltstrike C2 IP\n10.0.0.1,80,x\n9.9.9.9,8080,y\n"
    _patch(monkeypatch, 200, csv)
    body = client.post(f"{base}/feeds/{C2INTEL}/import").json()
    assert body["status"] == "ok" and body["recorded"] == 2  # two globals, one private skipped
    assert set(_indicators(owner_db)) == {"8.8.8.8", "9.9.9.9"}


def test_http_error_is_reported_not_raised(
    client: TestClient, factory: Factory, owner_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    _patch(monkeypatch, 503, b"")
    r = client.post(f"{base}/feeds/{FEODO}/import")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "error" and "503" in body["error"] and body["recorded"] == 0
    assert owner_db.execute(text("SELECT count(*) FROM sentinel_indicators")).scalar_one() == 0
    listed = {f["slug"]: f for f in client.get(f"{base}/feeds").json()}
    assert listed[FEODO]["last_status"] == "error"


def test_import_requires_work_permission(client: TestClient, factory: Factory) -> None:
    ws = factory.workspace()
    viewer = factory.sign_in(factory.member(ws, Role.VIEWER))
    use(client, viewer)
    base = f"/api/workspaces/{ws}/sentinel"
    assert client.get(f"{base}/feeds").status_code == 200  # viewers may read the catalogue
    assert client.post(f"{base}/feeds/{FEODO}/import").status_code == 403


def test_unknown_feed_is_404(
    client: TestClient, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    assert client.post(f"{base}/feeds/not_a_feed/import").status_code == 404


def test_feeds_are_tenant_isolated(
    client: TestClient, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base_a = _owner(client, factory)
    _patch(monkeypatch, 200, _feodo(GLOBAL_A))
    client.post(f"{base_a}/feeds/{FEODO}/import")
    _, base_b = _owner(client, factory)  # switches the client to workspace B's owner
    assert client.get(f"{base_b}/indicators").json() == []
    listed = {f["slug"]: f for f in client.get(f"{base_b}/feeds").json()}
    assert listed[FEODO]["last_status"] is None  # B never ran it


def test_audit_trail(
    client: TestClient, factory: Factory, owner_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    _patch(monkeypatch, 200, _feodo(GLOBAL_A))
    client.post(f"{base}/feeds/{FEODO}/import")
    assert "sentinel.feed_imported" in audit_actions(owner_db)


# --- Step 3e: scheduled auto-refresh (design 2026-12-sentinel-3e; migration 0033) ---------------


def test_auto_refresh_toggle_is_owner_only(client: TestClient, factory: Factory) -> None:
    ws = factory.workspace()
    admin = factory.sign_in(factory.member(ws, Role.ADMIN), mfa_verified=True)
    use(client, admin)
    base = f"/api/workspaces/{ws}/sentinel"
    # an admin may import (WORK) but not manage the standing auto-refresh (owner only)
    assert (
        client.post(f"{base}/feeds/{FEODO}/auto_refresh", json={"enabled": True}).status_code == 403
    )
    owner = factory.sign_in(factory.member(ws, Role.OWNER), mfa_verified=True)
    use(client, owner)
    r = client.post(f"{base}/feeds/{FEODO}/auto_refresh", json={"enabled": True})
    assert r.status_code == 200, r.text
    assert r.json()["auto_refresh"] is True
    listed = {f["slug"]: f for f in client.get(f"{base}/feeds").json()}
    assert listed[FEODO]["auto_refresh"] is True and listed[C2INTEL]["auto_refresh"] is False


def test_auto_refresh_unknown_feed_is_404(client: TestClient, factory: Factory) -> None:
    _, base = _owner(client, factory)
    r = client.post(f"{base}/feeds/not_a_feed/auto_refresh", json={"enabled": True})
    assert r.status_code == 404


def test_scheduled_refresh_imports_due_feeds_as_the_worker(
    client: TestClient, factory: Factory, owner_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    assert (
        client.post(f"{base}/feeds/{FEODO}/auto_refresh", json={"enabled": True}).status_code == 200
    )
    _patch(monkeypatch, 200, _feodo(GLOBAL_A, PRIVATE))
    # the worker role (not the app) does the write, under its 0033 grants + RLS
    assert feeds.refresh_due_feeds(make_worker().sessions, utcnow()) == 1
    assert set(_indicators(owner_db)) == {GLOBAL_A}  # private still skipped by ip_value
    row = owner_db.execute(
        text(
            "SELECT last_status, last_recorded, last_run_by_user_id "
            "FROM sentinel_feeds WHERE slug = :s"
        ),
        {"s": FEODO},
    ).one()
    assert row.last_status == "ok" and row.last_recorded == 1
    assert row.last_run_by_user_id is None  # a scheduled run, no human


def test_scheduled_refresh_respects_the_throttle(
    client: TestClient, factory: Factory, owner_db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    client.post(f"{base}/feeds/{FEODO}/auto_refresh", json={"enabled": True})
    _patch(monkeypatch, 200, _feodo(GLOBAL_A))
    now = utcnow()
    assert feeds.refresh_due_feeds(make_worker().sessions, now) == 1
    assert feeds.refresh_due_feeds(make_worker().sessions, now) == 0  # within REFRESH_EVERY
    assert feeds.refresh_due_feeds(make_worker().sessions, now + timedelta(hours=21)) == 1


def test_scheduled_refresh_skips_feeds_not_opted_in(
    client: TestClient, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, base = _owner(client, factory)
    _patch(monkeypatch, 200, _feodo(GLOBAL_A))
    client.post(
        f"{base}/feeds/{FEODO}/import"
    )  # a manual import creates the row but not the opt-in
    assert feeds.refresh_due_feeds(make_worker().sessions, utcnow()) == 0


def test_parsers() -> None:
    assert feeds._parse_feodo(_feodo("1.2.3.4", "5.6.7.8")) == [
        ("ip", "1.2.3.4"),
        ("ip", "5.6.7.8"),
    ]
    assert feeds._parse_feodo(b"{}") == []
    assert feeds._parse_c2intel_csv(b"#ip,port,ioc\n1.2.3.4,443,x\n\n5.6.7.8,80,y\n") == [
        ("ip", "1.2.3.4"),
        ("ip", "5.6.7.8"),
    ]
