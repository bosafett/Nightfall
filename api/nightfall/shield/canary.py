"""SHIELD v3 phase 4, option 1: canary tokens / tripwires (design
docs/designs/2026-12-shield-v3-phase4-deception.md; migration 0031).

A canary token is a planted artifact (a bait URL, a fake credential, a decoy file, a honeytable
row) with no legitimate use, so any touch is hostile by definition. Its value is a credential,
shown once at creation; JANUS keeps only its sha256. A trip is recorded as a `shield_canary_hits`
row and, when it carried a globally-routable source address, as a SENTINEL IP-indicator sighting.

This stands up no decoy service and runs no attacker-supplied code; a trip is data, never a
command. It has no path to block — blocking still runs only through GUARD with its own
authorization and safeguards.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import Field, StringConstraints, field_validator
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from nightfall.core.audit.writer import record
from nightfall.core.clock import utcnow
from nightfall.core.db.models import (
    ActorType,
    SentinelSighting,
    ShieldCanaryHit,
    ShieldCanaryToken,
    User,
)
from nightfall.core.db.session import DB, set_workspace_context
from nightfall.core.errors import api_error, not_found
from nightfall.core.identity.security import hash_token, new_token
from nightfall.core.request_info import client_ip
from nightfall.core.schemas import Model
from nightfall.core.tenancy.deps import WorkspaceContext, ws_permission
from nightfall.core.tenancy.permissions import Permission
from nightfall.sentinel import extract as sentinel

KEY_PREFIX = "nfc_"
MAX_RAW_BYTES = 8192
# Coalesce rapid repeats from the same source on the same token into one row, so an attacker who
# has the token value can't inflate the hit log without bound.
DEDUP_WINDOW = timedelta(seconds=60)

OWNER = Permission.MONITORS_MANAGE  # owner only
ADMIN = Permission.INCIDENTS_MANAGE  # owner and admins

CanaryKind = Literal["url", "dns", "file", "aws_key", "honeytable", "custom"]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
Placement = Annotated[str, StringConstraints(strip_whitespace=True, max_length=300)]
Context = Annotated[str, StringConstraints(strip_whitespace=True, max_length=300)]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


# --- schemas ----------------------------------------------------------------------------------


class CanaryTokenOut(Model):
    id: uuid.UUID
    label: str
    kind: str
    token_prefix: str
    placement: str
    tripped_count: int
    last_tripped_at: datetime | None
    created_by: str
    created_at: datetime
    revoked_at: datetime | None
    revoked_reason: str


class CanaryCreatedOut(CanaryTokenOut):
    token: str  # shown once; JANUS keeps only its hash


class CanaryTokenIn(Model):
    label: Label
    kind: CanaryKind
    placement: Placement = ""


class RevokeIn(Model):
    reason: Reason


class CanaryHitOut(Model):
    id: uuid.UUID
    token_id: uuid.UUID
    source_ip: str | None
    context: str
    observed_at: datetime
    ingested_at: datetime
    indicator_recorded: bool  # a SENTINEL IP-indicator sighting was created from this trip


class TripIn(Model):
    """A trip reported by the owner's own infrastructure (e.g. a fake credential was used).
    source_ip is the address that infrastructure observed, if any; it is not read from the
    reporter's connection, so the reporter is never marked as the attacker."""

    context: Context = ""
    source_ip: str | None = None
    observed_at: datetime | None = None
    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_ip")
    @classmethod
    def _source_ip(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError as exc:
            raise ValueError("source_ip must be a single IP address.") from exc

    @field_validator("raw")
    @classmethod
    def _raw(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(v, default=str)) > MAX_RAW_BYTES:
            raise ValueError(f"raw is limited to {MAX_RAW_BYTES} bytes.")
        return v


class TripOut(Model):
    recorded: bool  # a new hit row was recorded (false when coalesced into a recent one)


# --- shared helpers ---------------------------------------------------------------------------


def _email(db: Session, uid: uuid.UUID | None) -> str:
    if uid is None:
        return "?"
    return db.scalar(select(User.email).where(User.id == uid)) or "?"


def _token_out(t: ShieldCanaryToken, db: Session) -> CanaryTokenOut:
    return CanaryTokenOut(
        id=t.id,
        label=t.label,
        kind=t.kind,
        token_prefix=t.token_prefix,
        placement=t.placement,
        tripped_count=t.tripped_count,
        last_tripped_at=t.last_tripped_at,
        created_by=_email(db, t.created_by_user_id),
        created_at=t.created_at,
        revoked_at=t.revoked_at,
        revoked_reason=t.revoked_reason,
    )


def _token(db: Session, ctx: WorkspaceContext, token_id: uuid.UUID) -> ShieldCanaryToken:
    t = db.get(ShieldCanaryToken, token_id)
    if t is None or t.workspace_id != ctx.workspace_id:
        raise not_found("Canary token not found.")
    return t


def _resolve(db: Session, raw_value: str) -> tuple[uuid.UUID, uuid.UUID] | None:
    """The token's value, looked up by hash through nf_canary_authenticate (live tokens only).
    Sets the workspace context so the hit and sighting land in the right tenant."""
    if not raw_value.startswith(KEY_PREFIX):
        return None
    row = db.execute(
        text("SELECT token_id, workspace_id FROM nf_canary_authenticate(:h)"),
        {"h": hash_token(raw_value.strip())},
    ).one_or_none()
    if row is None:
        return None
    set_workspace_context(db, row.workspace_id)
    return row.token_id, row.workspace_id


def _record_trip(
    db: Session,
    token_id: uuid.UUID,
    workspace_id: uuid.UUID,
    *,
    source_ip: str | None,
    context: str,
    raw: dict[str, Any],
    observed_at: datetime,
    ip: str,
) -> bool:
    now = utcnow()
    observed = min(observed_at, now)  # never record a trip in the future
    if source_ip is not None:
        recent = db.scalar(
            select(ShieldCanaryHit.id)
            .where(
                ShieldCanaryHit.token_id == token_id,
                ShieldCanaryHit.source_ip == source_ip,
                ShieldCanaryHit.observed_at > now - DEDUP_WINDOW,
            )
            .limit(1)
        )
        if recent is not None:
            return False  # coalesced into a very recent identical trip
    hit = ShieldCanaryHit(
        workspace_id=workspace_id,
        token_id=token_id,
        source_ip=source_ip,
        context=context,
        raw=raw,
        observed_at=observed,
    )
    db.add(hit)
    db.flush()
    db.refresh(hit)
    token = db.get(ShieldCanaryToken, token_id)
    if token is not None:
        token.tripped_count += 1
        token.last_tripped_at = observed
    sentinel.from_canary_hit(db, hit)
    record(
        db,
        "shield.canary.tripped",
        actor_type=ActorType.SYSTEM,
        workspace_id=workspace_id,
        entity_type="shield_canary_token",
        entity_id=token_id,
        data={"source_ip": source_ip, "context": context},
        ip=ip,
    )
    return True


# --- trip endpoint (/api/sensor/canary: key-auth family, CSRF-exempt) --------------------------
#
# A trip is reported by the owner's own infrastructure (a reverse-proxy rule for a bait URL, a
# honeytable trigger, the janus-sensor seeing a fake credential used), authenticated by the token
# value as a bearer credential. JANUS stands up no public, attacker-facing endpoint for this
# (design option 1: no new attack surface) — the owner's own systems detect the touch and report.

sensor_router = APIRouter(prefix="/api/sensor/canary", tags=["shield-canary"])


@dataclass
class CanaryContext:
    token_id: uuid.UUID
    workspace_id: uuid.UUID
    ip: str


def canary_auth(request: Request, db: DB) -> CanaryContext:
    """The token's value as a bearer credential, resolved by hash through nf_canary_authenticate
    (live tokens only). Every failure is the same 401, so a caller learns nothing about which
    tokens exist."""
    header = request.headers.get("authorization", "")
    scheme, _, key = header.partition(" ")
    if not hmac.compare_digest(scheme.lower().encode(), b"bearer") or not key.startswith(
        KEY_PREFIX
    ):
        raise api_error(401, "canary_unauthorized", "Canary token missing or not valid.")
    resolved = _resolve(db, key.strip())
    if resolved is None:
        raise api_error(401, "canary_unauthorized", "Canary token missing or not valid.")
    token_id, workspace_id = resolved
    return CanaryContext(token_id=token_id, workspace_id=workspace_id, ip=client_ip(request))


canary_auth._nf_authz = True  # type: ignore[attr-defined]  # marker checked by tests
CanaryAuth = Annotated[CanaryContext, Depends(canary_auth, scope="function")]


@sensor_router.post("/trip", response_model=TripOut)
def trip(body: TripIn, c: CanaryAuth, db: DB) -> TripOut:
    recorded = _record_trip(
        db,
        c.token_id,
        c.workspace_id,
        source_ip=body.source_ip,
        context=body.context,
        raw=body.raw,
        observed_at=body.observed_at or utcnow(),
        ip=c.ip,
    )
    return TripOut(recorded=recorded)


# --- admin API (owner registers/revokes; admins read) -----------------------------------------

router = APIRouter(prefix="/api/workspaces/{workspace_id}/shield", tags=["shield-canary"])


def _audit(db: Session, ctx: WorkspaceContext, action: str, eid: uuid.UUID, **data: Any) -> None:
    record(
        db,
        action,
        entity_type="shield_canary_token",
        entity_id=eid,
        data=data,
        **ctx.audit_kwargs(),
    )


@router.post("/canary-tokens", response_model=CanaryCreatedOut, status_code=201)
def create_token(
    body: CanaryTokenIn, db: DB, ctx: WorkspaceContext = ws_permission(OWNER, fresh_mfa=True)
) -> CanaryCreatedOut:
    """The token value is returned once; JANUS keeps only its hash. For a 'url' token, trip_path is
    the path to append to your JANUS origin to get the bait URL."""
    raw, _ = new_token()
    value = KEY_PREFIX + raw
    t = ShieldCanaryToken(
        workspace_id=ctx.workspace_id,
        label=body.label,
        kind=body.kind,
        token_prefix=value[:12],
        token_sha256=hash_token(value),
        placement=body.placement,
        created_by_user_id=ctx.user_id,
    )
    db.add(t)
    db.flush()
    db.refresh(t)
    _audit(db, ctx, "shield.canary.created", t.id, label=t.label, kind=t.kind)
    out = _token_out(t, db)
    return CanaryCreatedOut(**out.model_dump(), token=value)


@router.get("/canary-tokens", response_model=list[CanaryTokenOut])
def list_tokens(db: DB, ctx: WorkspaceContext = ws_permission(ADMIN)) -> list[CanaryTokenOut]:
    rows = db.scalars(
        select(ShieldCanaryToken)
        .where(ShieldCanaryToken.workspace_id == ctx.workspace_id)
        .order_by(ShieldCanaryToken.created_at.desc())
    ).all()
    return [_token_out(t, db) for t in rows]


@router.post("/canary-tokens/{token_id}/revoke", response_model=CanaryTokenOut)
def revoke_token(
    token_id: uuid.UUID,
    body: RevokeIn,
    db: DB,
    ctx: WorkspaceContext = ws_permission(OWNER, fresh_mfa=True),
) -> CanaryTokenOut:
    t = _token(db, ctx, token_id)
    if t.revoked_at is not None:
        raise api_error(409, "revoked", "This canary token is already revoked.")
    t.revoked_at, t.revoked_by_user_id, t.revoked_reason = utcnow(), ctx.user_id, body.reason
    db.flush()
    _audit(db, ctx, "shield.canary.revoked", t.id, reason=body.reason)
    return _token_out(t, db)


@router.get("/canary-tokens/{token_id}/hits", response_model=list[CanaryHitOut])
def list_hits(
    token_id: uuid.UUID, db: DB, ctx: WorkspaceContext = ws_permission(ADMIN)
) -> list[CanaryHitOut]:
    t = _token(db, ctx, token_id)
    rows = db.scalars(
        select(ShieldCanaryHit)
        .where(ShieldCanaryHit.token_id == t.id)
        .order_by(ShieldCanaryHit.observed_at.desc())
        .limit(500)
    ).all()
    with_indicator = set(
        db.scalars(
            select(SentinelSighting.source_id).where(
                SentinelSighting.source_kind == "canary_hit",
                SentinelSighting.source_id.in_([h.id for h in rows]),
            )
        ).all()
    )
    return [
        CanaryHitOut(
            id=h.id,
            token_id=h.token_id,
            source_ip=str(h.source_ip) if h.source_ip is not None else None,
            context=h.context,
            observed_at=h.observed_at,
            ingested_at=h.ingested_at,
            indicator_recorded=h.id in with_indicator,
        )
        for h in rows
    ]
