"""Thread-safe SQLite WAL storage layer for KB Shield OS."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from .graph_store import ThreatGraphStore
from .models import (
    AdminIpEntry,
    AgentHeartbeatIn,
    AgentRecord,
    AllowlistEntry,
    AnalysisExecutionMetadata,
    ApprovalRequest,
    AuditLogEntry,
    BlockEntry,
    IncidentRecord,
    TelemetryEventRecord,
    new_id,
    utc_now,
)
from .vector_store import LocalVectorStore


def _dt_to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _iso_to_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class KBDatabase:
    """Persistent SQLite storage with WAL mode and audit trail."""

    def __init__(self, db_path: Path, protected_cidrs: Iterable[str] = ()) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self.vectors = LocalVectorStore(self._conn, self._lock)
        self.graph = ThreatGraphStore(self._conn, self._lock)
        self._seed_default_allowlist(protected_cidrs)

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    source_ip TEXT NOT NULL,
                    target_host TEXT NOT NULL,
                    host_tags_json TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    threat_score INTEGER NOT NULL,
                    event_count INTEGER NOT NULL,
                    event_types_json TEXT NOT NULL,
                    target_ports_json TEXT NOT NULL,
                    mitre_techniques_json TEXT NOT NULL,
                    matched_skills_json TEXT NOT NULL DEFAULT '[]',
                    hermes_hit_count INTEGER NOT NULL DEFAULT 1,
                    vector_similar_json TEXT NOT NULL DEFAULT '[]',
                    graph_peer_ips_json TEXT NOT NULL DEFAULT '[]',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    analysis_json TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_source_status
                    ON incidents(source_ip, status, last_seen);

                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT,
                    source_ip TEXT NOT NULL,
                    target_host TEXT NOT NULL,
                    target_port INTEGER,
                    protocol TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    sensor TEXT NOT NULL,
                    username TEXT,
                    payload TEXT NOT NULL,
                    host_tags_json TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    raw_meta_json TEXT NOT NULL,
                    mitre_techniques_json TEXT NOT NULL,
                    signal_score INTEGER NOT NULL,
                    timestamp TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_timestamp
                    ON events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_incident
                    ON events(incident_id);

                CREATE TABLE IF NOT EXISTS blocks (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    incident_id TEXT,
                    status TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    enforcer_command TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_blocks_target_status
                    ON blocks(target, status);

                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    host_tags_json TEXT NOT NULL,
                    duration_seconds INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    decided_by TEXT,
                    decision_note TEXT,
                    created_at TEXT NOT NULL,
                    decided_at TEXT
                );

                CREATE TABLE IF NOT EXISTS allowlist (
                    cidr TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    locked INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    os_type TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    enforcement_mode TEXT NOT NULL,
                    active_local_bans INTEGER NOT NULL,
                    cpu_percent REAL NOT NULL,
                    memory_percent REAL NOT NULL,
                    version TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS admin_ips (
                    cidr TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    locked INTEGER NOT NULL,
                    is_loopback INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _seed_default_allowlist(self, protected_cidrs: Iterable[str]) -> None:
        defaults = [
            ("127.0.0.0/8", "IPv4 Loopback (Unantastbar)", True),
            ("::1/128", "IPv6 Loopback (Unantastbar)", True),
            ("169.254.0.0/16", "Link-Local", True),
            ("224.0.0.0/4", "IPv4 Multicast", True),
            ("255.255.255.255/32", "Broadcast", True),
        ]
        for cidr in protected_cidrs:
            if cidr not in {d[0] for d in defaults}:
                defaults.append((cidr, "Configured Protected Network", True))

        now_iso = _dt_to_iso(utc_now())
        with self._lock:
            for cidr, label, locked in defaults:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO allowlist (cidr, label, locked, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (cidr, label, 1 if locked else 0, now_iso),
                )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def record_audit(
        self, actor: str, action: str, target: str, outcome: str, details: dict | None = None
    ) -> AuditLogEntry:
        entry = AuditLogEntry(
            actor=actor,
            action=action,
            target=target,
            outcome=outcome,
            details=details or {},
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_log (id, actor, action, target, outcome, details_json, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.id,
                    entry.actor,
                    entry.action,
                    entry.target,
                    entry.outcome,
                    json.dumps(entry.details, ensure_ascii=False),
                    _dt_to_iso(entry.timestamp),
                ),
            )
        return entry

    def list_audit_log(self, limit: int = 100) -> list[AuditLogEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            AuditLogEntry(
                id=r["id"],
                actor=r["actor"],
                action=r["action"],
                target=r["target"],
                outcome=r["outcome"],
                details=json.loads(r["details_json"]),
                timestamp=_iso_to_dt(r["timestamp"]) or utc_now(),
            )
            for r in rows
        ]

    def insert_event(self, event: TelemetryEventRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO events (
                    id, incident_id, source_ip, target_host, target_port, protocol,
                    event_type, sensor, username, payload, host_tags_json, confidence,
                    raw_meta_json, mitre_techniques_json, signal_score, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.incident_id,
                    event.source_ip,
                    event.target_host,
                    event.target_port,
                    event.protocol,
                    event.event_type,
                    event.sensor,
                    event.username,
                    event.payload,
                    json.dumps(event.host_tags),
                    event.confidence,
                    json.dumps(event.raw_meta, default=str),
                    json.dumps(event.mitre_techniques),
                    event.signal_score,
                    _dt_to_iso(event.timestamp),
                ),
            )

    def _row_to_event(self, r: sqlite3.Row) -> TelemetryEventRecord:
        return TelemetryEventRecord(
            id=r["id"],
            incident_id=r["incident_id"],
            source_ip=r["source_ip"],
            target_host=r["target_host"],
            target_port=r["target_port"],
            protocol=r["protocol"],
            event_type=r["event_type"],
            sensor=r["sensor"],
            username=r["username"],
            payload=r["payload"],
            host_tags=json.loads(r["host_tags_json"]),
            confidence=r["confidence"],
            raw_meta=json.loads(r["raw_meta_json"]),
            mitre_techniques=json.loads(r["mitre_techniques_json"]),
            signal_score=r["signal_score"],
            timestamp=_iso_to_dt(r["timestamp"]) or utc_now(),
        )

    def list_events(self, limit: int = 100, incident_id: str | None = None) -> list[TelemetryEventRecord]:
        with self._lock:
            if incident_id:
                rows = self._conn.execute(
                    "SELECT * FROM events WHERE incident_id = ? ORDER BY timestamp DESC LIMIT ?",
                    (incident_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def find_active_incident_for_source(
        self, source_ip: str, since: datetime
    ) -> IncidentRecord | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM incidents
                WHERE source_ip = ? AND status IN ('open', 'contained') AND last_seen >= ?
                ORDER BY last_seen DESC LIMIT 1
                """,
                (source_ip, _dt_to_iso(since)),
            ).fetchone()
        return self._row_to_incident(row) if row else None

    def upsert_incident(self, incident: IncidentRecord) -> None:
        analysis_json = (
            incident.analysis.model_dump_json() if incident.analysis is not None else None
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO incidents (
                    id, source_ip, target_host, host_tags_json, title, status,
                    severity, threat_score, event_count, event_types_json,
                    target_ports_json, mitre_techniques_json,
                    matched_skills_json, hermes_hit_count,
                    vector_similar_json, graph_peer_ips_json,
                    first_seen, last_seen, analysis_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    target_host = excluded.target_host,
                    host_tags_json = excluded.host_tags_json,
                    title = excluded.title,
                    status = excluded.status,
                    severity = excluded.severity,
                    threat_score = excluded.threat_score,
                    event_count = excluded.event_count,
                    event_types_json = excluded.event_types_json,
                    target_ports_json = excluded.target_ports_json,
                    mitre_techniques_json = excluded.mitre_techniques_json,
                    matched_skills_json = excluded.matched_skills_json,
                    hermes_hit_count = excluded.hermes_hit_count,
                    vector_similar_json = excluded.vector_similar_json,
                    graph_peer_ips_json = excluded.graph_peer_ips_json,
                    last_seen = excluded.last_seen,
                    analysis_json = COALESCE(excluded.analysis_json, incidents.analysis_json)
                """,
                (
                    incident.id,
                    incident.source_ip,
                    incident.target_host,
                    json.dumps(incident.host_tags),
                    incident.title,
                    incident.status,
                    incident.severity,
                    incident.threat_score,
                    incident.event_count,
                    json.dumps(incident.event_types),
                    json.dumps(incident.target_ports),
                    json.dumps(incident.mitre_techniques),
                    json.dumps(incident.matched_skills),
                    incident.hermes_hit_count,
                    json.dumps(incident.vector_similar),
                    json.dumps(incident.graph_peer_ips),
                    _dt_to_iso(incident.first_seen),
                    _dt_to_iso(incident.last_seen),
                    analysis_json,
                ),
            )

    def save_incident_analysis(
        self, incident_id: str, analysis: AnalysisExecutionMetadata
    ) -> IncidentRecord | None:
        with self._lock:
            self._conn.execute(
                "UPDATE incidents SET analysis_json = ? WHERE id = ?",
                (analysis.model_dump_json(), incident_id),
            )
        return self.get_incident(incident_id)

    def _row_to_incident(self, r: sqlite3.Row) -> IncidentRecord:
        analysis = (
            AnalysisExecutionMetadata.model_validate_json(r["analysis_json"])
            if r["analysis_json"]
            else None
        )
        return IncidentRecord(
            id=r["id"],
            source_ip=r["source_ip"],
            target_host=r["target_host"],
            host_tags=json.loads(r["host_tags_json"]),
            title=r["title"],
            status=r["status"],
            severity=r["severity"],
            threat_score=r["threat_score"],
            event_count=r["event_count"],
            event_types=json.loads(r["event_types_json"]),
            target_ports=json.loads(r["target_ports_json"]),
            mitre_techniques=json.loads(r["mitre_techniques_json"]),
            matched_skills=json.loads(r["matched_skills_json"]),
            hermes_hit_count=int(r["hermes_hit_count"]),
            vector_similar=json.loads(r["vector_similar_json"]),
            graph_peer_ips=json.loads(r["graph_peer_ips_json"]),
            first_seen=_iso_to_dt(r["first_seen"]) or utc_now(),
            last_seen=_iso_to_dt(r["last_seen"]) or utc_now(),
            analysis=analysis,
        )

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
        return self._row_to_incident(row) if row else None

    def list_incidents(self, limit: int = 50) -> list[IncidentRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents ORDER BY last_seen DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    def get_active_block_for_target(self, target: str) -> BlockEntry | None:
        now_iso = _dt_to_iso(utc_now())
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM blocks
                WHERE target = ? AND status IN ('active', 'simulated')
                  AND (expires_at IS NULL OR expires_at > ?)
                ORDER BY created_at DESC LIMIT 1
                """,
                (target, now_iso),
            ).fetchone()
        return self._row_to_block(row) if row else None

    def insert_block(self, block: BlockEntry) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO blocks (
                    id, target, scope, reason, incident_id, status, mode,
                    enforcer_command, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    block.id,
                    block.target,
                    block.scope,
                    block.reason,
                    block.incident_id,
                    block.status,
                    block.mode,
                    block.enforcer_command,
                    _dt_to_iso(block.created_at),
                    _dt_to_iso(block.expires_at),
                ),
            )

    def revoke_block(self, target: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE blocks SET status = 'revoked'
                WHERE target = ? AND status IN ('active', 'simulated')
                """,
                (target,),
            )
            return cur.rowcount

    def expire_stale_blocks(self) -> list[BlockEntry]:
        now_iso = _dt_to_iso(utc_now())
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM blocks
                WHERE status IN ('active', 'simulated')
                  AND expires_at IS NOT NULL AND expires_at <= ?
                """,
                (now_iso,),
            ).fetchall()
            expired = [self._row_to_block(r) for r in rows]
            if expired:
                self._conn.execute(
                    """
                    UPDATE blocks SET status = 'expired'
                    WHERE status IN ('active', 'simulated')
                      AND expires_at IS NOT NULL AND expires_at <= ?
                    """,
                    (now_iso,),
                )
        return expired

    def _row_to_block(self, r: sqlite3.Row) -> BlockEntry:
        return BlockEntry(
            id=r["id"],
            target=r["target"],
            scope=r["scope"],
            reason=r["reason"],
            incident_id=r["incident_id"],
            status=r["status"],
            mode=r["mode"],
            enforcer_command=r["enforcer_command"],
            created_at=_iso_to_dt(r["created_at"]) or utc_now(),
            expires_at=_iso_to_dt(r["expires_at"]),
        )

    def list_blocks(self, active_only: bool = False, limit: int = 200) -> list[BlockEntry]:
        with self._lock:
            if active_only:
                now_iso = _dt_to_iso(utc_now())
                rows = self._conn.execute(
                    """
                    SELECT * FROM blocks
                    WHERE status IN ('active', 'simulated')
                      AND (expires_at IS NULL OR expires_at > ?)
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (now_iso, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM blocks ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_block(r) for r in rows]

    def insert_approval(self, approval: ApprovalRequest) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO approvals (
                    id, incident_id, action, target, reason, requested_by,
                    host_tags_json, duration_seconds, status, decided_by,
                    decision_note, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval.id,
                    approval.incident_id,
                    approval.action,
                    approval.target,
                    approval.reason,
                    approval.requested_by,
                    json.dumps(approval.host_tags),
                    approval.duration_seconds,
                    approval.status,
                    approval.decided_by,
                    approval.decision_note,
                    _dt_to_iso(approval.created_at),
                    _dt_to_iso(approval.decided_at),
                ),
            )

    def find_pending_approval(self, action: str, target: str) -> ApprovalRequest | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM approvals
                WHERE action = ? AND target = ? AND status = 'pending'
                ORDER BY created_at DESC LIMIT 1
                """,
                (action, target),
            ).fetchone()
        return self._row_to_approval(row) if row else None

    def get_approval(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        return self._row_to_approval(row) if row else None

    def update_approval_status(
        self,
        approval_id: str,
        status: str,
        decided_by: str,
        note: str,
    ) -> ApprovalRequest | None:
        now_iso = _dt_to_iso(utc_now())
        with self._lock:
            self._conn.execute(
                """
                UPDATE approvals
                SET status = ?, decided_by = ?, decision_note = ?, decided_at = ?
                WHERE id = ?
                """,
                (status, decided_by, note, now_iso, approval_id),
            )
        return self.get_approval(approval_id)

    def _row_to_approval(self, r: sqlite3.Row) -> ApprovalRequest:
        return ApprovalRequest(
            id=r["id"],
            incident_id=r["incident_id"],
            action=r["action"],
            target=r["target"],
            reason=r["reason"],
            requested_by=r["requested_by"],
            host_tags=json.loads(r["host_tags_json"]),
            duration_seconds=r["duration_seconds"],
            status=r["status"],
            decided_by=r["decided_by"],
            decision_note=r["decision_note"],
            created_at=_iso_to_dt(r["created_at"]) or utc_now(),
            decided_at=_iso_to_dt(r["decided_at"]),
        )

    def list_approvals(self, status: str | None = None, limit: int = 100) -> list[ApprovalRequest]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_approval(r) for r in rows]

    def list_allowlist(self) -> list[AllowlistEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM allowlist ORDER BY locked DESC, cidr ASC"
            ).fetchall()
        return [
            AllowlistEntry(
                cidr=r["cidr"],
                label=r["label"],
                locked=bool(r["locked"]),
                created_at=_iso_to_dt(r["created_at"]) or utc_now(),
            )
            for r in rows
        ]

    def add_allowlist(self, cidr: str, label: str, locked: bool = False) -> AllowlistEntry:
        entry = AllowlistEntry(cidr=cidr, label=label, locked=locked)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO allowlist (cidr, label, locked, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cidr) DO UPDATE SET label = excluded.label
                """,
                (entry.cidr, entry.label, 1 if locked else 0, _dt_to_iso(entry.created_at)),
            )
        return entry

    def remove_allowlist(self, cidr: str) -> tuple[bool, str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT locked FROM allowlist WHERE cidr = ?", (cidr,)
            ).fetchone()
            if not row:
                return False, "Not found"
            if row["locked"]:
                return False, "Locked system allowlist entry cannot be removed"
            self._conn.execute("DELETE FROM allowlist WHERE cidr = ?", (cidr,))
        return True, "Removed"

    def upsert_agent(self, heartbeat: AgentHeartbeatIn) -> AgentRecord:
        now = utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agents (
                    agent_id, hostname, os_type, ip_address, tags_json,
                    enforcement_mode, active_local_bans, cpu_percent,
                    memory_percent, version, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    os_type = excluded.os_type,
                    ip_address = excluded.ip_address,
                    tags_json = excluded.tags_json,
                    enforcement_mode = excluded.enforcement_mode,
                    active_local_bans = excluded.active_local_bans,
                    cpu_percent = excluded.cpu_percent,
                    memory_percent = excluded.memory_percent,
                    version = excluded.version,
                    last_seen = excluded.last_seen
                """,
                (
                    heartbeat.agent_id,
                    heartbeat.hostname,
                    heartbeat.os_type,
                    heartbeat.ip_address,
                    json.dumps(heartbeat.tags),
                    heartbeat.enforcement_mode,
                    heartbeat.active_local_bans,
                    heartbeat.cpu_percent,
                    heartbeat.memory_percent,
                    heartbeat.version,
                    _dt_to_iso(now),
                ),
            )
        return AgentRecord(**heartbeat.model_dump(), last_seen=now, status="online")

    def list_agents(self) -> list[AgentRecord]:
        cutoff = utc_now() - timedelta(seconds=60)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM agents ORDER BY last_seen DESC"
            ).fetchall()
        agents: list[AgentRecord] = []
        for r in rows:
            last_seen = _iso_to_dt(r["last_seen"]) or utc_now()
            agents.append(
                AgentRecord(
                    agent_id=r["agent_id"],
                    hostname=r["hostname"],
                    os_type=r["os_type"],
                    ip_address=r["ip_address"],
                    tags=json.loads(r["tags_json"]),
                    enforcement_mode=r["enforcement_mode"],
                    active_local_bans=r["active_local_bans"],
                    cpu_percent=r["cpu_percent"],
                    memory_percent=r["memory_percent"],
                    version=r["version"],
                    last_seen=last_seen,
                    status="online" if last_seen >= cutoff else "stale",
                )
            )
        return agents

    def get_metrics(self) -> dict:
        with self._lock:
            total_events = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            open_incidents = self._conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'contained')"
            ).fetchone()[0]
            critical_incidents = self._conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE severity IN ('high', 'critical') AND status != 'closed'"
            ).fetchone()[0]
            now_iso = _dt_to_iso(utc_now())
            active_blocks = self._conn.execute(
                """
                SELECT COUNT(*) FROM blocks
                WHERE status IN ('active', 'simulated')
                  AND (expires_at IS NULL OR expires_at > ?)
                """,
                (now_iso,),
            ).fetchone()[0]
            pending_approvals = self._conn.execute(
                "SELECT COUNT(*) FROM approvals WHERE status = 'pending'"
            ).fetchone()[0]
            tarpit_events = self._conn.execute(
                "SELECT COUNT(*) FROM events WHERE event_type LIKE '%tarpit%' OR sensor LIKE '%tarpit%'"
            ).fetchone()[0]
            honeypot_events = self._conn.execute(
                "SELECT COUNT(*) FROM events WHERE event_type LIKE 'honeypot_%'"
            ).fetchone()[0]
            vector_entries = self._conn.execute("SELECT COUNT(*) FROM vector_entries").fetchone()[0]
            graph_nodes = self._conn.execute("SELECT COUNT(*) FROM graph_nodes").fetchone()[0]
            graph_edges = self._conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0]
        agents = self.list_agents()
        return {
            "total_events": total_events,
            "open_incidents": open_incidents,
            "high_critical_incidents": critical_incidents,
            "active_blocks": active_blocks,
            "pending_approvals": pending_approvals,
            "tarpit_hits": tarpit_events,
            "honeypot_hits": honeypot_events,
            "vector_entries": vector_entries,
            "graph_nodes": graph_nodes,
            "graph_edges": graph_edges,
            "agents_online": sum(1 for a in agents if a.status == "online"),
            "agents_total": len(agents),
        }

    def upsert_admin_ip(self, entry: AdminIpEntry) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO admin_ips (cidr, label, locked, is_loopback, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cidr) DO UPDATE SET
                    label = excluded.label,
                    locked = excluded.locked,
                    is_loopback = excluded.is_loopback
                """,
                (
                    entry.cidr,
                    entry.label,
                    1 if entry.locked else 0,
                    1 if entry.is_loopback else 0,
                    _dt_to_iso(entry.created_at),
                ),
            )

    def _row_to_admin_ip(self, r: sqlite3.Row) -> AdminIpEntry:
        return AdminIpEntry(
            cidr=r["cidr"],
            label=r["label"],
            locked=bool(r["locked"]),
            is_loopback=bool(r["is_loopback"]),
            created_at=_iso_to_dt(r["created_at"]) or utc_now(),
        )

    def list_admin_ips(self) -> list[AdminIpEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM admin_ips ORDER BY is_loopback ASC, created_at ASC"
            ).fetchall()
        return [self._row_to_admin_ip(r) for r in rows]

    def get_admin_ip(self, cidr: str) -> AdminIpEntry | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM admin_ips WHERE cidr = ?", (cidr,)
            ).fetchone()
        return self._row_to_admin_ip(row) if row else None

    def delete_admin_ip(self, cidr: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM admin_ips WHERE cidr = ?", (cidr,))
            return cur.rowcount > 0
