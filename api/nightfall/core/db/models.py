"""ORM mappings. The schema itself is defined by the Alembic migrations (raw SQL);
these classes mirror it for queries. Server-side defaults are authoritative."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Enum, ForeignKey, Identity, Integer, LargeBinary, Text, text
from sqlalchemy.dialects.postgresql import ARRAY, CIDR, INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True)}


class Role(enum.StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    OPERATOR = "operator"
    ANALYST = "analyst"
    VIEWER = "viewer"


class TokenPurpose(enum.StrEnum):
    INVITE = "invite"
    PASSWORD_RESET = "password_reset"  # noqa: S105


class ActorType(enum.StrEnum):
    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"


class AssessmentType(enum.StrEnum):
    RECONNAISSANCE = "reconnaissance"
    SECURITY_ASSESSMENT = "security_assessment"
    AI_SYSTEM_ASSESSMENT = "ai_system_assessment"
    ADVERSARIAL_SIMULATION = "adversarial_simulation"


class ProjectStatus(enum.StrEnum):
    PLANNING = "planning"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    ARCHIVED = "archived"


def _pg_enum(cls: type[enum.Enum], name: str) -> Enum:
    return Enum(cls, name=name, create_type=False, values_callable=lambda e: [m.value for m in e])


def _uuid_pk_col() -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )


def _created() -> Mapped[datetime]:
    return mapped_column(server_default=text("now()"))


def _updated() -> Mapped[datetime]:
    # Maintained by a database trigger; fetched back after UPDATE.
    return mapped_column(server_default=text("now()"), server_onupdate=text("now()"))


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    email: Mapped[str]
    display_name: Mapped[str]
    password_hash: Mapped[str]
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    mfa_enabled: Mapped[bool] = mapped_column(server_default=text("false"))
    totp_last_step: Mapped[int | None]
    is_disabled: Mapped[bool] = mapped_column(server_default=text("false"))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class Session(Base):
    __tablename__ = "sessions"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    token_sha256: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    mfa_verified_at: Mapped[datetime | None]
    ip: Mapped[str | None]
    user_agent: Mapped[str | None]


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    name: Mapped[str]
    slug: Mapped[str]
    # 'single_operator' (default, D1) or 'two_person' (migration 0013).
    approval_policy: Mapped[str] = mapped_column(server_default=text("'single_operator'"))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class WorkspaceMember(Base):
    __tablename__ = "workspace_members"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    role: Mapped[Role] = mapped_column(_pg_enum(Role, "workspace_role"))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class AuthToken(Base):
    __tablename__ = "auth_tokens"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    purpose: Mapped[TokenPurpose] = mapped_column(_pg_enum(TokenPurpose, "auth_token_purpose"))
    token_sha256: Mapped[bytes] = mapped_column(LargeBinary)
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("workspaces.id"))
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    email: Mapped[str | None]
    role: Mapped[Role | None] = mapped_column(_pg_enum(Role, "workspace_role"))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _created()


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    name: Mapped[str]
    notes: Mapped[str] = mapped_column(server_default=text("''"))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    name: Mapped[str]
    description: Mapped[str] = mapped_column(server_default=text("''"))
    assessment_type: Mapped[AssessmentType] = mapped_column(
        _pg_enum(AssessmentType, "assessment_type")
    )
    status: Mapped[ProjectStatus] = mapped_column(
        _pg_enum(ProjectStatus, "project_status"), server_default=text("'planning'")
    )
    started_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class AuditEvent(Base):
    __tablename__ = "audit_events"
    # No RETURNING on insert: the app role can't read back events outside its workspace
    # context (e.g. sign-in events), and Postgres requires SELECT rights for RETURNING.
    __table_args__ = {"implicit_returning": False}
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("workspaces.id"))
    actor_type: Mapped[ActorType] = mapped_column(_pg_enum(ActorType, "actor_type"))
    actor_id: Mapped[uuid.UUID | None]
    action: Mapped[str]
    entity_type: Mapped[str | None]
    entity_id: Mapped[uuid.UUID | None]
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    ip: Mapped[str | None]
    user_agent: Mapped[str | None]
    occurred_at: Mapped[datetime] = _created()


# --- Phase 3: assets, scopes, operations, evidence --------------------------------


class AssetKind(enum.StrEnum):
    DOMAIN = "domain"
    HOSTNAME = "hostname"
    IP_ADDRESS = "ip_address"
    IP_RANGE = "ip_range"
    APPLICATION = "application"
    API = "api"
    CLOUD_RESOURCE = "cloud_resource"
    OTHER = "other"


class AssetOwnership(enum.StrEnum):
    ORGANIZATION = "organization"
    THIRD_PARTY = "third_party"
    UNKNOWN = "unknown"


class AssetStatus(enum.StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    RETIRED = "retired"


class ScopeStatus(enum.StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    SUPERSEDED = "superseded"


class ScopeEntryKind(enum.StrEnum):
    HOST = "host"  # exactly this hostname
    DOMAIN_TREE = "domain_tree"  # this domain and every subdomain
    IP = "ip"
    CIDR = "cidr"


class RiskClass(enum.StrEnum):
    PASSIVE = "passive"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"


class OperationStatus(enum.StrEnum):
    AWAITING_APPROVAL = "awaiting_approval"
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    DENIED = "denied"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


class EvidenceKind(enum.StrEnum):
    OBSERVATION = "observation"
    TOOL_OUTPUT = "tool_output"
    DOCUMENT = "document"
    SCREENSHOT = "screenshot"
    AGENT_NOTE = "agent_note"


class Confidence(enum.StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RelationshipType(enum.StrEnum):
    SUBDOMAIN_OF = "subdomain_of"
    RESOLVES_TO = "resolves_to"
    CNAME_TO = "cname_to"


class RelationshipStatus(enum.StrEnum):
    OBSERVED = "observed"
    HYPOTHESIS = "hypothesis"


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id"))
    kind: Mapped[AssetKind] = mapped_column(_pg_enum(AssetKind, "asset_kind"))
    value: Mapped[str]
    ownership: Mapped[AssetOwnership] = mapped_column(
        _pg_enum(AssetOwnership, "asset_ownership"), server_default=text("'unknown'")
    )
    source: Mapped[str]
    notes: Mapped[str] = mapped_column(server_default=text("''"))
    status: Mapped[AssetStatus] = mapped_column(
        _pg_enum(AssetStatus, "asset_status"), server_default=text("'unverified'")
    )
    first_seen_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class AssetHistory(Base):
    """Written only by the database trigger (migration 0016); read-only to every role."""

    __tablename__ = "asset_history"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"))
    change: Mapped[str]
    old_value: Mapped[str | None]
    new_value: Mapped[str | None]
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    recorded_by: Mapped[str]
    occurred_at: Mapped[datetime] = _created()


class OwnershipMethod(enum.StrEnum):
    DNS = "dns"  # TXT record _janus-verify.<name>: covers the name and every name under it
    FILE = "file"  # https://<name>/.well-known/janus-verify.txt: covers that host only


class OwnershipClaim(Base):
    """Migration 0017. The token is never stored, only its SHA-256."""

    __tablename__ = "ownership_claims"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    name: Mapped[str]
    method: Mapped[OwnershipMethod] = mapped_column(_pg_enum(OwnershipMethod, "ownership_method"))
    token_sha256: Mapped[bytes] = mapped_column(LargeBinary)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created()
    retired_at: Mapped[datetime | None]
    retired_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


class OwnershipCheck(Base):
    """Insert-only (migration 0017)."""

    __tablename__ = "ownership_checks"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    claim_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ownership_claims.id"))
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id"))
    ok: Mapped[bool]
    detail: Mapped[str]
    observation: Mapped[dict[str, Any]] = mapped_column(JSONB)
    observation_sha256: Mapped[bytes] = mapped_column(LargeBinary)
    checked_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    checked_at: Mapped[datetime] = _created()


class Scope(Base):
    __tablename__ = "scopes"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    version: Mapped[int]
    status: Mapped[ScopeStatus] = mapped_column(
        _pg_enum(ScopeStatus, "scope_status"), server_default=text("'draft'")
    )
    authorization_reference: Mapped[str] = mapped_column(server_default=text("''"))
    valid_from: Mapped[datetime | None]
    valid_until: Mapped[datetime | None]
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    authorized_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    authorized_at: Mapped[datetime | None]
    superseded_at: Mapped[datetime | None]
    is_lab: Mapped[bool] = mapped_column(server_default=text("false"))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class ScopeTarget(Base):
    __tablename__ = "scope_targets"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID]
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id"))
    kind: Mapped[ScopeEntryKind] = mapped_column(_pg_enum(ScopeEntryKind, "scope_entry_kind"))
    value: Mapped[str]
    note: Mapped[str] = mapped_column(server_default=text("''"))
    # Probe bounds (migration 0014), fixed with the scope version once authorized.
    allowed_ports: Mapped[list[int]] = mapped_column(
        ARRAY(Integer), server_default=text("'{80,443}'")
    )
    max_rps: Mapped[int] = mapped_column(server_default=text("1"))
    daily_budget: Mapped[int] = mapped_column(server_default=text("200"))
    created_at: Mapped[datetime] = _created()


class ScopeExclusion(Base):
    __tablename__ = "scope_exclusions"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID]
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id"))
    kind: Mapped[ScopeEntryKind] = mapped_column(_pg_enum(ScopeEntryKind, "scope_entry_kind"))
    value: Mapped[str]
    reason: Mapped[str] = mapped_column(server_default=text("''"))
    created_at: Mapped[datetime] = _created()


class Operation(Base):
    __tablename__ = "operations"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id"))
    tool: Mapped[str]
    risk_class: Mapped[RiskClass] = mapped_column(_pg_enum(RiskClass, "risk_class"))
    target_value: Mapped[str]
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    status: Mapped[OperationStatus] = mapped_column(
        _pg_enum(OperationStatus, "operation_status"), server_default=text("'queued'")
    )
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    proposed_by_task_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_tasks.id"))
    is_lab: Mapped[bool] = mapped_column(server_default=text("false"))
    playbook_run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("playbook_runs.id"))
    # SHIELD (migration 0021): a scheduled check under a standing authorization.
    monitor_authorization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("monitor_authorizations.id")
    )
    # SHIELD v2 (migration 0023): a verification run requested from an incident.
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("incidents.id"))
    playbook_step: Mapped[int | None]
    denial_reason: Mapped[str | None]
    error: Mapped[str | None]
    result_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb")
    )
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    queued_at: Mapped[datetime] = _created()
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class TestIdentity(Base):
    """Profile B (migration 0019). The sealed credential column is deliberately not mapped:
    the app role can't select it. Only the worker reads it (profile_b.load_secret)."""

    __tablename__ = "test_identities"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    origin: Mapped[str]
    label: Mapped[str]
    role_description: Mapped[str] = mapped_column(server_default=text("''"))
    login_method: Mapped[str]
    login_path: Mapped[str] = mapped_column(server_default=text("'/'"))
    attestation: Mapped[str]
    attested_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    attested_at: Mapped[datetime] = _created()
    lockout_test_allowed: Mapped[bool] = mapped_column(server_default=text("false"))
    retired_at: Mapped[datetime | None]
    retired_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created()


class PlaybookRun(Base):
    """BLACK OPS (migration 0012): one run of a versioned playbook. Insert-only."""

    __tablename__ = "playbook_runs"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id"))
    playbook_id: Mapped[str]
    playbook_version: Mapped[str]
    definition_sha256: Mapped[str]
    profile: Mapped[str]
    target_value: Mapped[str]
    requested_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created()
    # Profile B (migration 0019): ids only; credentials stay in test_identities.
    identity_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), server_default=text("'{}'")
    )
    ownership_check_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), server_default=text("'{}'")
    )


class PlaybookSetting(Base):
    __tablename__ = "playbook_settings"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    playbook_id: Mapped[str] = mapped_column(primary_key=True)
    enabled: Mapped[bool]
    updated_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    updated_at: Mapped[datetime] = _created()


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id"))
    operation_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("operations.id"))
    kind: Mapped[EvidenceKind] = mapped_column(_pg_enum(EvidenceKind, "evidence_kind"))
    source: Mapped[str]
    collection_method: Mapped[str]
    collected_at: Mapped[datetime]
    confidence: Mapped[Confidence] = mapped_column(_pg_enum(Confidence, "confidence_level"))
    tool_name: Mapped[str]
    tool_version: Mapped[str]
    input_params: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    content_sha256: Mapped[bytes] = mapped_column(LargeBinary)
    content_type: Mapped[str]
    size_bytes: Mapped[int]
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    is_simulation: Mapped[bool] = mapped_column(server_default=text("false"))
    created_at: Mapped[datetime] = _created()


class AssetRelationship(Base):
    __tablename__ = "asset_relationships"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    from_asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"))
    to_asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"))
    rel_type: Mapped[RelationshipType] = mapped_column(
        _pg_enum(RelationshipType, "relationship_type")
    )
    status: Mapped[RelationshipStatus] = mapped_column(
        _pg_enum(RelationshipStatus, "relationship_status"), server_default=text("'observed'")
    )
    confidence: Mapped[Confidence] = mapped_column(_pg_enum(Confidence, "confidence_level"))
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("evidence.id"))
    rule_id: Mapped[str]
    proposed_by_task_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_tasks.id"))
    first_seen_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()


class WorkerHeartbeat(Base):
    __tablename__ = "worker_heartbeats"
    worker_id: Mapped[str] = mapped_column(primary_key=True)
    version: Mapped[str]
    last_seen_at: Mapped[datetime] = _created()


class ApprovalDecision(enum.StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


class Approval(Base):
    __tablename__ = "approvals"
    # Decisions are insert-only for every role; no RETURNING needed beyond the PK.
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    operation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("operations.id"))
    approver_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    decision: Mapped[ApprovalDecision] = mapped_column(
        _pg_enum(ApprovalDecision, "approval_decision")
    )
    reason: Mapped[str] = mapped_column(server_default=text("''"))
    scope_id_at_decision: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id"))
    decided_at: Mapped[datetime] = _created()


# --- Phase 4a: findings, attack paths, snapshots -------------------------------------


class Severity(enum.StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ValidationStatus(enum.StrEnum):
    HYPOTHESIS = "hypothesis"
    UNVERIFIED = "unverified"
    VALIDATED = "validated"
    FALSE_POSITIVE = "false_positive"
    REMEDIATED = "remediated"


OPEN_STATUSES = (
    ValidationStatus.HYPOTHESIS,
    ValidationStatus.UNVERIFIED,
    ValidationStatus.VALIDATED,
)
HUMAN_STATUSES = (
    ValidationStatus.VALIDATED,
    ValidationStatus.FALSE_POSITIVE,
    ValidationStatus.REMEDIATED,
)


class FindingOrigin(enum.StrEnum):
    HUMAN = "human"
    DETERMINISTIC_CHECK = "deterministic_check"
    AGENT = "agent"


class AttackPathStatus(enum.StrEnum):
    HYPOTHESIS = "hypothesis"
    VALIDATED = "validated"
    REJECTED = "rejected"


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    number: Mapped[int] = mapped_column(server_default=text("0"))  # set by trigger
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id"))
    title: Mapped[str]
    description: Mapped[str] = mapped_column(server_default=text("''"))
    severity: Mapped[Severity] = mapped_column(_pg_enum(Severity, "severity"))
    confidence: Mapped[Confidence] = mapped_column(_pg_enum(Confidence, "confidence_level"))
    validation_status: Mapped[ValidationStatus] = mapped_column(
        _pg_enum(ValidationStatus, "validation_status")
    )
    origin: Mapped[FindingOrigin] = mapped_column(_pg_enum(FindingOrigin, "finding_origin"))
    check_id: Mapped[str | None]
    rule_id: Mapped[str | None]
    discovery_source: Mapped[str] = mapped_column(server_default=text("''"))
    impact: Mapped[str] = mapped_column(server_default=text("''"))
    remediation: Mapped[str] = mapped_column(server_default=text("''"))
    first_observed_at: Mapped[datetime] = _created()
    last_observed_at: Mapped[datetime] = _created()
    validated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    validated_at: Mapped[datetime | None]
    status_note: Mapped[str] = mapped_column(server_default=text("''"))
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    proposed_by_task_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_tasks.id"))
    guardian_review: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), primary_key=True)
    evidence_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("evidence.id"), primary_key=True)
    note: Mapped[str] = mapped_column(server_default=text("''"))
    linked_by: Mapped[str]
    created_at: Mapped[datetime] = _created()


class AttackPath(Base):
    __tablename__ = "attack_paths"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    title: Mapped[str]
    narrative: Mapped[str] = mapped_column(server_default=text("''"))
    status: Mapped[AttackPathStatus] = mapped_column(
        _pg_enum(AttackPathStatus, "attack_path_status"), server_default=text("'hypothesis'")
    )
    confidence: Mapped[Confidence] = mapped_column(
        _pg_enum(Confidence, "confidence_level"), server_default=text("'low'")
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reviewed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reviewed_at: Mapped[datetime | None]
    review_note: Mapped[str] = mapped_column(server_default=text("''"))
    proposed_by_task_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_tasks.id"))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class AttackPathStep(Base):
    __tablename__ = "attack_path_steps"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    attack_path_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("attack_paths.id"))
    ordinal: Mapped[int]
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id"))
    finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("findings.id"))
    description: Mapped[str]


class AssessmentSnapshot(Base):
    __tablename__ = "assessment_snapshots"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    taken_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    taken_at: Mapped[datetime] = _created()
    ruleset_version: Mapped[str]
    content: Mapped[dict[str, Any]] = mapped_column(JSONB)
    content_sha256: Mapped[bytes] = mapped_column(LargeBinary)


class AgentTaskStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AgentTask(Base):
    __tablename__ = "agent_tasks"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    agent: Mapped[str]
    parent_task_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_tasks.id"))
    subject_finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("findings.id"))
    subject_asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id"))
    objective: Mapped[str]
    context: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    status: Mapped[AgentTaskStatus] = mapped_column(
        _pg_enum(AgentTaskStatus, "agent_task_status"), server_default=text("'queued'")
    )
    result: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    error: Mapped[str | None]
    provider: Mapped[str | None]
    model: Mapped[str | None]
    prompt_version: Mapped[str | None]
    input_tokens: Mapped[int | None]
    output_tokens: Mapped[int | None]
    latency_ms: Mapped[int | None]
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    queued_at: Mapped[datetime] = _created()
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _updated()


class WorkflowRunState(enum.StrEnum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


class WorkflowStepState(enum.StrEnum):
    PENDING = "pending"
    READY = "ready"
    BLOCKED = "blocked"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


class WorkflowRun(Base):
    """NEXUS (migration 0018)."""

    __tablename__ = "workflow_runs"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    definition_id: Mapped[str]
    definition_version: Mapped[str]
    definition_sha256: Mapped[str]
    inputs: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    state: Mapped[WorkflowRunState] = mapped_column(
        _pg_enum(WorkflowRunState, "workflow_run_state"), server_default=text("'running'")
    )
    started_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[datetime] = _created()
    deadline: Mapped[datetime]
    finished_at: Mapped[datetime | None]
    cancelled_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    cancel_reason: Mapped[str] = mapped_column(server_default=text("''"))


class WorkflowStep(Base):
    """State changes only along the allowed transitions (trigger, migration 0018)."""

    __tablename__ = "workflow_steps"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workflow_runs.id"))
    key: Mapped[str]
    kind: Mapped[str]
    position: Mapped[int]
    depends_on: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    state: Mapped[WorkflowStepState] = mapped_column(
        _pg_enum(WorkflowStepState, "workflow_step_state"), server_default=text("'pending'")
    )
    attempt: Mapped[int] = mapped_column(server_default=text("0"))
    started_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    started_at: Mapped[datetime | None]
    deadline: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    detail: Mapped[str] = mapped_column(server_default=text("''"))
    outputs: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))


class WorkflowStepEvent(Base):
    """Insert-only, written by trigger (migration 0018)."""

    __tablename__ = "workflow_step_events"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    run_id: Mapped[uuid.UUID]
    step_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workflow_steps.id"))
    step_key: Mapped[str]
    from_state: Mapped[WorkflowStepState | None] = mapped_column(
        _pg_enum(WorkflowStepState, "workflow_step_state")
    )
    to_state: Mapped[WorkflowStepState] = mapped_column(
        _pg_enum(WorkflowStepState, "workflow_step_state")
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    detail: Mapped[str]
    occurred_at: Mapped[datetime] = _created()


class MonitorAuthorization(Base):
    """SHIELD (migration 0021): the owner's standing authorization for daily passive and
    low-risk checks of one pinned scope version, for at most 30 days."""

    __tablename__ = "monitor_authorizations"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scopes.id"))
    targets: Mapped[list[str]] = mapped_column(ARRAY(Text))
    checks: Mapped[list[str]] = mapped_column(ARRAY(Text))
    cadence: Mapped[str] = mapped_column(server_default=text("'daily'"))
    authorized_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    authorized_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]
    renews_id: Mapped[uuid.UUID | None]
    last_run_at: Mapped[datetime | None]
    ended_at: Mapped[datetime | None]
    ended_reason: Mapped[str | None]
    ended_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    end_note: Mapped[str] = mapped_column(server_default=text("''"))


class SignInAlert(Base):
    """SHIELD v3 (migration 0024): attacks on one account, written by nf_record_sign_in_alert."""

    __tablename__ = "sign_in_alerts"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    kind: Mapped[str]
    severity: Mapped[Severity] = mapped_column(_pg_enum(Severity, "severity"))
    count: Mapped[int]
    addresses: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    first_seen_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()
    state: Mapped[str] = mapped_column(server_default=text("'open'"))
    acknowledged_at: Mapped[datetime | None]


class Alert(Base):
    """SHIELD (migration 0021): raised by the worker; people acknowledge and resolve."""

    __tablename__ = "alerts"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    authorization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("monitor_authorizations.id")
    )
    kind: Mapped[str]
    severity: Mapped[Severity] = mapped_column(_pg_enum(Severity, "severity"))
    title: Mapped[str]
    detail: Mapped[str] = mapped_column(server_default=text("''"))
    target: Mapped[str] = mapped_column(server_default=text("''"))
    dedupe_key: Mapped[str]
    evidence_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), server_default=text("'{}'")
    )
    finding_id: Mapped[uuid.UUID | None]
    rules: Mapped[str]
    first_seen_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()
    state: Mapped[str] = mapped_column(server_default=text("'open'"))
    acknowledged_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    acknowledged_at: Mapped[datetime | None]
    resolved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    resolved_at: Mapped[datetime | None]
    note: Mapped[str] = mapped_column(server_default=text("''"))
    # Migration 0023: the facts the alert was raised on, for later verification.
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))


class Incident(Base):
    """SHIELD v2 (migration 0023): a tracked incident. The database enforces the lifecycle."""

    __tablename__ = "incidents"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    title: Mapped[str]
    summary: Mapped[str] = mapped_column(server_default=text("''"))
    severity: Mapped[Severity] = mapped_column(_pg_enum(Severity, "severity"))
    severity_reason: Mapped[str] = mapped_column(server_default=text("''"))
    lead_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    state: Mapped[str] = mapped_column(server_default=text("'open'"))
    opened_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    opened_at: Mapped[datetime] = _created()
    closed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    closed_at: Mapped[datetime | None]
    override_reason: Mapped[str] = mapped_column(server_default=text("''"))
    review: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    cancel_reason: Mapped[str] = mapped_column(server_default=text("''"))


class IncidentItem(Base):
    """An alert, finding or asset linked to an incident; removed at most once."""

    __tablename__ = "incident_items"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"))
    kind: Mapped[str]
    item_id: Mapped[uuid.UUID]
    added_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    added_at: Mapped[datetime] = _created()
    removed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    removed_at: Mapped[datetime | None]


class IncidentEntry(Base):
    """One line of an incident's timeline. Insert-only."""

    __tablename__ = "incident_entries"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    seq: Mapped[int] = mapped_column(Identity(always=True))
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id"))
    kind: Mapped[str]
    body: Mapped[str] = mapped_column(server_default=text("''"))
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created()


class WarpathExercise(Base):
    """WARPATH (migration 0022): a purple-team exercise plan; frozen once approved."""

    __tablename__ = "warpath_exercises"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    name: Mapped[str]
    objective: Mapped[str] = mapped_column(server_default=text("''"))
    source_path_id: Mapped[uuid.UUID | None]
    plan: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    plan_sha256: Mapped[str]
    state: Mapped[str] = mapped_column(server_default=text("'draft'"))
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created()
    approved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    approved_at: Mapped[datetime | None]
    workflow_run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("workflow_runs.id"))


class WarpathScore(Base):
    """Insert-only (migration 0022): the latest row per step counts."""

    __tablename__ = "warpath_scores"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    exercise_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("warpath_exercises.id"))
    step: Mapped[int]
    technique_id: Mapped[str]
    attack_result: Mapped[str]
    detection: Mapped[str]
    minutes_to_detect: Mapped[int | None]
    note: Mapped[str] = mapped_column(server_default=text("''"))
    scored_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    scored_at: Mapped[datetime] = _created()


class ShieldSensor(Base):
    """SHIELD v3 phase 2 (migration 0025): a CrowdSec sensor on an owner's machine.

    Authenticated by its own key (only the sha256 is stored). Outbound-only: JANUS never
    connects to it. Revocable; never deleted."""

    __tablename__ = "shield_sensors"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    name: Mapped[str]
    key_prefix: Mapped[str]
    key_sha256: Mapped[bytes] = mapped_column(LargeBinary)
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime | None]
    agent_version: Mapped[str] = mapped_column(server_default=text("''"))
    revoked_at: Mapped[datetime | None]
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    revoked_reason: Mapped[str] = mapped_column(server_default=text("''"))


class ShieldResponseAuthorization(Base):
    """SHIELD v3 phase 2 (migration 0025): the owner's standing authorization for the automatic
    block tier. Insert-only apart from ending it; at most one live row per workspace."""

    __tablename__ = "shield_response_authorizations"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    sensor_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(UUID(as_uuid=True)))
    actions: Mapped[list[str]] = mapped_column(ARRAY(Text))
    max_block_seconds: Mapped[int]
    default_block_seconds: Mapped[int]
    per_hour_cap: Mapped[int]
    trial_days: Mapped[int] = mapped_column(server_default=text("0"))  # migration 0030
    authorized_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    authorized_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]
    ended_at: Mapped[datetime | None]
    ended_reason: Mapped[str | None]


class ShieldResponseSettings(Base):
    """SHIELD v3 phase 2 (migration 0025): the kill switch. automatic_paused stops every
    automatic block at once; sensors fall back to alert-only."""

    __tablename__ = "shield_response_settings"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"), primary_key=True)
    automatic_paused: Mapped[bool] = mapped_column(server_default=text("false"))
    paused_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    paused_at: Mapped[datetime | None]
    pause_reason: Mapped[str] = mapped_column(server_default=text("''"))
    updated_at: Mapped[datetime] = _created()


class ShieldBlockAllowlistEntry(Base):
    """SHIELD v3 phase 2 (migration 0025): an address that must never be blocked. A block that
    would cover a live entry is refused by the database and an alert is raised instead."""

    __tablename__ = "shield_block_allowlist"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    cidr: Mapped[str] = mapped_column(CIDR)
    note: Mapped[str] = mapped_column(server_default=text("''"))
    added_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    added_at: Mapped[datetime] = _created()
    removed_at: Mapped[datetime | None]
    removed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))


class ShieldIntrusionAlert(Base):
    """SHIELD v3 phase 2 (migration 0025): an alert a sensor sends (a CrowdSec scenario on a
    source address). Event time is kept apart from ingestion time; raw is untrusted data."""

    __tablename__ = "shield_intrusion_alerts"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    sensor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("shield_sensors.id"))
    scenario: Mapped[str]
    category: Mapped[str] = mapped_column(server_default=text("'other'"))
    severity: Mapped[Severity] = mapped_column(_pg_enum(Severity, "severity"))
    source: Mapped[str] = mapped_column(INET)
    count: Mapped[int]
    event_time: Mapped[datetime]
    last_event_time: Mapped[datetime]
    ingested_at: Mapped[datetime] = _created()
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    state: Mapped[str] = mapped_column(server_default=text("'open'"))
    acknowledged_at: Mapped[datetime | None]
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("incidents.id"))


class ShieldBlock(Base):
    """SHIELD v3 phase 2 (migration 0025): a time-limited block, automatic (under a live
    authorization) or approved (by a person). Every block expires and is liftable. The database
    enforces the allow list and, for the automatic tier, the authorization's limits."""

    __tablename__ = "shield_blocks"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    sensor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("shield_sensors.id"))
    target: Mapped[str] = mapped_column(CIDR)
    tier: Mapped[str]
    action: Mapped[str] = mapped_column(server_default=text("'block_ip'"))
    reason: Mapped[str] = mapped_column(server_default=text("''"))
    authorization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("shield_response_authorizations.id")
    )
    approved_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("shield_intrusion_alerts.id"))
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("incidents.id"))
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime]
    applied_at: Mapped[datetime | None]
    removed_at: Mapped[datetime | None]
    lifted_at: Mapped[datetime | None]
    lifted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    lifted_reason: Mapped[str] = mapped_column(server_default=text("''"))


class ShieldCanaryToken(Base):
    """SHIELD v3 phase 4, option 1 (migration 0031): a planted canary token / tripwire. Its value
    is a credential (only the sha256 is stored); any use of it is hostile by definition.
    Revocable; never deleted."""

    __tablename__ = "shield_canary_tokens"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    label: Mapped[str]
    kind: Mapped[str]
    token_prefix: Mapped[str]
    token_sha256: Mapped[bytes] = mapped_column(LargeBinary)
    placement: Mapped[str] = mapped_column(server_default=text("''"))
    tripped_count: Mapped[int] = mapped_column(server_default=text("0"))
    last_tripped_at: Mapped[datetime | None]
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created()
    revoked_at: Mapped[datetime | None]
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    revoked_reason: Mapped[str] = mapped_column(server_default=text("''"))


class ShieldCanaryHit(Base):
    """SHIELD v3 phase 4, option 1 (migration 0031): one trip of a canary token. Source address
    and a short context are kept; raw is untrusted data, size-capped and never interpreted."""

    __tablename__ = "shield_canary_hits"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    token_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("shield_canary_tokens.id"))
    source_ip: Mapped[str | None] = mapped_column(INET)
    context: Mapped[str] = mapped_column(server_default=text("''"))
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    observed_at: Mapped[datetime]
    ingested_at: Mapped[datetime] = _created()


class ShieldHostState(Base):
    """SHIELD v4 step 4a (migration 0026): the latest items a machine's osquery module reported
    for one group. Untrusted data, size-capped, limited to the fixed pack's columns."""

    __tablename__ = "shield_host_state"
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    sensor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("shield_sensors.id"), primary_key=True)
    grp: Mapped[str] = mapped_column(primary_key=True)
    items: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, server_default=text("'[]'"))
    item_count: Mapped[int] = mapped_column(server_default=text("0"))
    observed_at: Mapped[datetime]
    ingested_at: Mapped[datetime] = _created()
    snapshot_at: Mapped[datetime | None]


class ShieldHostChange(Base):
    """SHIELD v4 step 4a (migration 0026): append-only log of host items added or removed. Kept
    90 days (nf_purge_host_changes)."""

    __tablename__ = "shield_host_changes"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    sensor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("shield_sensors.id"))
    grp: Mapped[str]
    action: Mapped[str]
    item_key: Mapped[str]
    item: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'"))
    previous: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True)
    )  # 'changed' only (0027)
    observed_at: Mapped[datetime]
    ingested_at: Mapped[datetime] = _created()


class ShieldHostAlert(Base):
    """SHIELD v4 step 4b (migration 0027): an alert raised by a security-relevant host change.
    correlated_alert_id is a hypothesis (possible compromise), never a finding."""

    __tablename__ = "shield_host_alerts"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    sensor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("shield_sensors.id"))
    category: Mapped[str]
    severity: Mapped[Severity] = mapped_column(_pg_enum(Severity, "severity"))
    title: Mapped[str]
    change_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("shield_host_changes.id"))
    correlated_alert_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("shield_intrusion_alerts.id")
    )
    observed_at: Mapped[datetime]
    created_at: Mapped[datetime] = _created()
    state: Mapped[str] = mapped_column(server_default=text("'open'"))
    acknowledged_at: Mapped[datetime | None]


class SentinelIndicator(Base):
    """SENTINEL step 3a (migration 0028): an observable (address, domain, URL, hash, certificate
    fingerprint, user agent) with what JANUS observed (computed_confidence, never high) kept apart
    from a person's assessment (written only through nf_sentinel_assess)."""

    __tablename__ = "sentinel_indicators"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    type: Mapped[str]
    value: Mapped[str]
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    sighting_count: Mapped[int]
    computed_confidence: Mapped[Confidence] = mapped_column(
        _pg_enum(Confidence, "confidence_level")
    )
    assessment: Mapped[str] = mapped_column(server_default=text("'unreviewed'"))
    assessment_reason: Mapped[str] = mapped_column(server_default=text("''"))
    assessed_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    assessed_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _created()


class SentinelAssessment(Base):
    """SENTINEL (migration 0028): append-only history of a person's assessments."""

    __tablename__ = "sentinel_assessments"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    indicator_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sentinel_indicators.id"))
    from_assessment: Mapped[str]
    to_assessment: Mapped[str]
    reason: Mapped[str]
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    at: Mapped[datetime] = _created()


class SentinelSighting(Base):
    """SENTINEL (migration 0028): one observation, pointing at its source row. indicator_id is
    null for technique-only sightings."""

    __tablename__ = "sentinel_sightings"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    indicator_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("sentinel_indicators.id"))
    source_kind: Mapped[str]
    source_id: Mapped[uuid.UUID]
    sensor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("shield_sensors.id"))
    techniques: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    event_time: Mapped[datetime]
    ingested_at: Mapped[datetime] = _created()


class SentinelFeed(Base):
    """SENTINEL step 3d (migration 0032): per-workspace bookkeeping for a public threat-intel feed.
    One row per (workspace, feed slug); its id is the source_id that feed sightings point at. The
    feed catalogue itself lives in nightfall/sentinel/feeds.py."""

    __tablename__ = "sentinel_feeds"
    id: Mapped[uuid.UUID] = _uuid_pk_col()
    workspace_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("workspaces.id"))
    slug: Mapped[str]
    last_run_at: Mapped[datetime | None]
    last_status: Mapped[str | None]
    last_http_status: Mapped[int | None]
    last_entries: Mapped[int] = mapped_column(server_default=text("0"))
    last_recorded: Mapped[int] = mapped_column(server_default=text("0"))
    last_error: Mapped[str] = mapped_column(server_default=text("''"))
    last_run_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    auto_refresh: Mapped[bool] = mapped_column(server_default=text("false"))
    created_at: Mapped[datetime] = _created()
