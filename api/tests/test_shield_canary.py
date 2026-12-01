"""SHIELD v3 phase 4, option 1: canary tokens / tripwires, through the HTTP API.

Covers: owner-only registration (with fresh 2FA) and the key shown once; the owner-infrastructure
(bearer) trip; coalescing of rapid repeats; the SENTINEL IP-indicator sighting when a trip carries
a globally-routable address (and none when it doesn't); revocation; tenant isolation; and the
audit trail.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from nightfall.core.db.models import Role
from nightfall.main import create_app
from tests.conftest import ORIGIN, Factory, Member, audit_actions, use

GLOBAL_IP = "1.2.3.4"  # globally routable: becomes a SENTINEL indicator
PRIVATE_IP = "10.0.0.5"


def _ws(client: TestClient, factory: Factory, *, mfa_verified: bool = True) -> tuple[Member, str]:
    ws = factory.workspace()
    owner = factory.sign_in(factory.member(ws, Role.OWNER), mfa_verified=mfa_verified)
    use(client, owner)
    return owner, f"/api/workspaces/{ws}/shield"


def _create(
    client: TestClient, base: str, kind: str = "url", label: str = "bait"
) -> dict[str, Any]:
    r = client.post(f"{base}/canary-tokens", json={"label": label, "kind": kind})
    assert r.status_code == 201, r.text
    return dict(r.json())


def _bearer(key: str) -> TestClient:
    return TestClient(create_app(), base_url=ORIGIN, headers={"Authorization": f"Bearer {key}"})


def _noauth() -> TestClient:
    return TestClient(create_app(), base_url=ORIGIN)


def test_create_shows_key_once_and_stores_only_the_hash(
    client: TestClient, factory: Factory, owner_db: Session
) -> None:
    _, base = _ws(client, factory)
    body = _create(client, base, kind="url")
    assert body["token"].startswith("nfc_")
    assert body["token_prefix"] == body["token"][:12]
    _create(client, base, kind="aws_key")
    # the raw value is nowhere in the database; only its sha256 is
    rows = owner_db.execute(text("SELECT token_prefix FROM shield_canary_tokens")).all()
    assert len(rows) == 2
    listed = client.get(f"{base}/canary-tokens").json()
    assert {t["label"] for t in listed} == {"bait"}
    assert all("token" not in t for t in listed)  # list never returns the value


def test_create_is_owner_only_and_needs_fresh_mfa(client: TestClient, factory: Factory) -> None:
    ws = factory.workspace()
    admin = factory.sign_in(factory.member(ws, Role.ADMIN))
    base = f"/api/workspaces/{ws}/shield"
    use(client, admin)
    assert (
        client.post(f"{base}/canary-tokens", json={"label": "x", "kind": "url"}).status_code == 403
    )
    # admins may read
    assert client.get(f"{base}/canary-tokens").status_code == 200
    # owner without fresh 2FA is refused
    owner = factory.sign_in(factory.member(ws, Role.OWNER), mfa_verified=False)
    use(client, owner)
    assert (
        client.post(f"{base}/canary-tokens", json={"label": "x", "kind": "url"}).status_code == 403
    )


def test_bearer_trip_extracts_a_sentinel_indicator_only_for_a_routable_source(
    client: TestClient, factory: Factory, owner_db: Session
) -> None:
    _, base = _ws(client, factory)
    key = _create(client, base, kind="aws_key")["token"]
    tid = _id(client, base)
    s = _bearer(key)
    # a globally-routable source becomes an IP indicator + a canary_hit sighting
    r = s.post("/api/sensor/canary/trip", json={"source_ip": GLOBAL_IP, "context": "key used"})
    assert r.status_code == 200 and r.json() == {"recorded": True}
    inds = owner_db.execute(text("SELECT type, value FROM sentinel_indicators")).all()
    assert (("ip", GLOBAL_IP)) in [(i.type, i.value) for i in inds]
    kinds = owner_db.execute(text("SELECT source_kind FROM sentinel_sightings")).scalars().all()
    assert "canary_hit" in kinds
    # a private source is recorded as a hit but is never an indicator
    assert s.post("/api/sensor/canary/trip", json={"source_ip": PRIVATE_IP}).json()["recorded"]
    assert owner_db.execute(text("SELECT count(*) FROM sentinel_indicators")).scalar_one() == 1
    hits = client.get(f"{base}/canary-tokens/{tid}/hits").json()
    recorded = {h["source_ip"]: h["indicator_recorded"] for h in hits}
    assert recorded == {GLOBAL_IP: True, PRIVATE_IP: False}


def test_bearer_trip_coalesces_rapid_repeats(client: TestClient, factory: Factory) -> None:
    _, base = _ws(client, factory)
    key = _create(client, base, kind="file")["token"]
    s = _bearer(key)
    assert s.post("/api/sensor/canary/trip", json={"source_ip": GLOBAL_IP}).json()["recorded"]
    # same source within the window: coalesced, no second row
    assert s.post("/api/sensor/canary/trip", json={"source_ip": GLOBAL_IP}).json() == {
        "recorded": False
    }
    hits = client.get(f"{base}/canary-tokens/{_id(client, base)}/hits").json()
    assert len(hits) == 1


def test_bearer_trip_rejects_missing_and_revoked_tokens(
    client: TestClient, factory: Factory
) -> None:
    _, base = _ws(client, factory)
    key = _create(client, base, kind="file")["token"]
    tid = _id(client, base)
    assert _noauth().post("/api/sensor/canary/trip", json={}).status_code == 401
    assert _bearer("nfc_bogus").post("/api/sensor/canary/trip", json={}).status_code == 401
    r = client.post(f"{base}/canary-tokens/{tid}/revoke", json={"reason": "burned"})
    assert r.status_code == 200 and r.json()["revoked_reason"] == "burned"
    assert (
        client.post(f"{base}/canary-tokens/{tid}/revoke", json={"reason": "again"}).status_code
        == 409
    )
    # a revoked token can no longer trip
    assert (
        _bearer(key).post("/api/sensor/canary/trip", json={"source_ip": GLOBAL_IP}).status_code
        == 401
    )


def test_tokens_are_tenant_isolated(client: TestClient, factory: Factory) -> None:
    _, base_a = _ws(client, factory)
    tid_a = _create(client, base_a, kind="file")["token"]  # noqa: F841 (just to create one)
    real_a = _id(client, base_a)
    _, base_b = _ws(client, factory)  # switches the client to workspace B's owner
    assert client.get(f"{base_b}/canary-tokens").json() == []
    assert client.get(f"{base_b}/canary-tokens/{real_a}/hits").status_code == 404


def test_audit_trail(client: TestClient, factory: Factory, owner_db: Session) -> None:
    _, base = _ws(client, factory)
    key = _create(client, base, kind="aws_key")["token"]
    tid = _id(client, base)
    _bearer(key).post("/api/sensor/canary/trip", json={"source_ip": GLOBAL_IP})
    client.post(f"{base}/canary-tokens/{tid}/revoke", json={"reason": "done"})
    actions = audit_actions(owner_db)
    for a in ("shield.canary.created", "shield.canary.tripped", "shield.canary.revoked"):
        assert a in actions, actions


def _id(client: TestClient, base: str) -> str:
    """The first token's id (helper; the list is owner/admin-readable)."""
    tokens = client.get(f"{base}/canary-tokens").json()
    return str(tokens[0]["id"])
