"""Strict Pydantic v2 schemas for KB Shield telemetry, incidents, policy, and reporting."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field


Severity = Literal["low", "medium", "high", "critical"]
ActionType = Literal[
    "block_ip",
    "route_to_tarpit",
    "rate_limit",
    "draft_abuse_report",
    "block_subnet",
    "isolate_host",
    "lock_account",
    "monitor_only",
]
ActionDecision = Literal["auto_execute", "pending_approval", "denied", "no_op"]
BlockStatus = Literal["active", "expired", "revoked", "simulated"]
ApprovalStatus = Literal["pending", "approved", "rejected", "executed"]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:12]}"


class TelemetryEventIn(BaseModel):
    """Inbound security event from an agent, tarpit, honeypot, or syslog receiver."""

    source_ip: str = Field(min_length=1, max_length=64)
    target_host: str = Field(min_length=1, max_length=128)
    target_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str = Field(default="tcp", max_length=16)
    event_type: str = Field(min_length=1, max_length=64)
    sensor: str = Field(default="agent", max_length=64)
    username: str | None = Field(default=None, max_length=128)
    payload: str = Field(default="", max_length=16384)
    host_tags: list[str] = Field(default_factory=list, max_length=16)
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    raw_meta: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class TelemetryEventRecord(TelemetryEventIn):
    id: str = Field(default_factory=lambda: new_id("evt"))
    incident_id: str | None = None
    mitre_techniques: list[str] = Field(default_factory=list)
    signal_score: int = 0


class SanitizedTelemetry(BaseModel):
    """PII- and secret-redacted representation safe to send to Gemini."""

    incident_id: str
    source_ip_ref: str
    is_external_source: bool
    target_host_pseudonym: str
    host_tags: list[str]
    event_count: int
    event_types: list[str]
    target_ports: list[int]
    deobfuscated_indicators: list[str]
    sanitized_samples: list[str]
    redactions_applied: list[str]
    injection_flags: list[str]
    pseudonym_map: dict[str, str] = Field(default_factory=dict)


class GeminiActionRecommendation(BaseModel):
    """Structured action proposed by Gemini or local fallback (never trusted blindly)."""

    action: ActionType
    target: str = Field(description="Pseudonym or external IP / indicator target.")
    duration_seconds: int = Field(default=3600, ge=60, le=2592000)
    rationale: str


class GeminiIncidentAnalysis(BaseModel):
    """Strict JSON schema enforced for Gemini Interactions API responses."""

    summary_de: str = Field(
        description="Concise technical summary of the attack in German."
    )
    attack_category: str = Field(
        description="Category such as Brute-Force, Web-Exploit, Reconnaissance, Lateral-Movement, Deception-Tripwire."
    )
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    prompt_injection_detected: bool = False
    nis2_relevant: bool = False
    recommended_actions: list[GeminiActionRecommendation] = Field(default_factory=list)
    analyst_notes_de: str = Field(
        description="Concrete defensive guidance for the municipal utility sysadmin in German."
    )


class AnalysisExecutionMetadata(BaseModel):
    provider: Literal["hermes_deterministic", "local_heuristic", "gemini"]
    model: str
    stored_on_server: bool = False
    sanitization: SanitizedTelemetry
    analysis: GeminiIncidentAnalysis
    analyzed_at: datetime = Field(default_factory=utc_now)


class IncidentRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("inc"))
    source_ip: str
    target_host: str
    host_tags: list[str] = Field(default_factory=list)
    title: str
    status: Literal["open", "contained", "mitigated", "closed"] = "open"
    severity: Severity = "medium"
    threat_score: int = Field(default=0, ge=0, le=100)
    event_count: int = 1
    event_types: list[str] = Field(default_factory=list)
    target_ports: list[int] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    matched_skills: list[str] = Field(default_factory=list)
    hermes_hit_count: int = 1
    vector_similar: list[dict[str, Any]] = Field(default_factory=list)
    graph_peer_ips: list[str] = Field(default_factory=list)
    first_seen: datetime = Field(default_factory=utc_now)
    last_seen: datetime = Field(default_factory=utc_now)
    analysis: AnalysisExecutionMetadata | None = None


class CountermeasureProposal(BaseModel):
    action: ActionType
    target_ip: str | None = None
    target_host: str | None = None
    target_account: str | None = None
    host_tags: list[str] = Field(default_factory=list)
    duration_seconds: int = Field(default=3600, ge=60, le=2592000)
    reason: str
    requested_by: str = "correlator"
    incident_id: str | None = None


class PolicyDecision(BaseModel):
    decision: ActionDecision
    reason: str
    enforced_duration_seconds: int = 0
    requires_human_approval: bool = False
    blocked_by_guardrail: str | None = None


class BlockEntry(BaseModel):
    id: str = Field(default_factory=lambda: new_id("blk"))
    target: str
    scope: Literal["ip", "subnet", "tarpit_route"] = "ip"
    reason: str
    incident_id: str | None = None
    status: BlockStatus = "active"
    mode: Literal["simulation", "enforce"] = "simulation"
    enforcer_command: str = ""
    created_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None


class ApprovalRequest(BaseModel):
    id: str = Field(default_factory=lambda: new_id("apr"))
    incident_id: str | None = None
    action: ActionType
    target: str
    reason: str
    requested_by: str
    host_tags: list[str] = Field(default_factory=list)
    duration_seconds: int = 3600
    status: ApprovalStatus = "pending"
    decided_by: str | None = None
    decision_note: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    decided_at: datetime | None = None


class AllowlistEntry(BaseModel):
    cidr: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=128)
    locked: bool = False
    created_at: datetime = Field(default_factory=utc_now)


class AdminIpEntry(BaseModel):
    cidr: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=128)
    locked: bool = False
    is_loopback: bool = False
    created_at: datetime = Field(default_factory=utc_now)


class AgentHeartbeatIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=64)
    hostname: str = Field(min_length=1, max_length=128)
    os_type: Literal["kbos", "linux", "windows", "k3s-node", "firewall"]
    ip_address: str = Field(min_length=1, max_length=64)
    tags: list[str] = Field(default_factory=list)
    enforcement_mode: Literal["simulation", "enforce"] = "simulation"
    active_local_bans: int = Field(default=0, ge=0)
    cpu_percent: float = Field(default=0.0, ge=0.0, le=100.0)
    memory_percent: float = Field(default=0.0, ge=0.0, le=100.0)
    version: str = "1.0.0"


class AgentRecord(AgentHeartbeatIn):
    last_seen: datetime = Field(default_factory=utc_now)
    status: Literal["online", "stale"] = "online"


class AuditLogEntry(BaseModel):
    id: str = Field(default_factory=lambda: new_id("aud"))
    actor: str
    action: str
    target: str
    outcome: str
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class ManualBlockIn(BaseModel):
    target: str = Field(min_length=1, max_length=64)
    duration_seconds: int = Field(default=3600, ge=60, le=2592000)
    reason: str = Field(default="Manuelle Sperre durch Operator", max_length=256)
    scope: Literal["ip", "subnet"] = "ip"


class ApprovalDecisionIn(BaseModel):
    approved: bool
    decided_by: str = Field(default="admin", max_length=64)
    note: str = Field(default="", max_length=256)


class Nis2Report(BaseModel):
    incident_id: str
    organization: str
    generated_at: datetime = Field(default_factory=utc_now)
    classification: str
    nis2_notification_recommended: bool
    severity: Severity
    mitre_techniques: list[str]
    markdown: str
    json_payload: dict[str, Any]


class AbuseReport(BaseModel):
    incident_id: str
    attacker_ip: str
    generated_at: datetime = Field(default_factory=utc_now)
    subject: str
    body_text: str
    indicators: list[str]


class IngestResult(BaseModel):
    event: TelemetryEventRecord
    incident: IncidentRecord
    policy_decisions: list[PolicyDecision]
    blocks_created: list[BlockEntry]
    approvals_created: list[ApprovalRequest]
    analysis_triggered: bool = False
