"""Real-time multi-signal attack correlation and threat scoring engine."""

from __future__ import annotations

import re
from datetime import timedelta

from .database import KBDatabase
from .models import (
    CountermeasureProposal,
    IncidentRecord,
    Severity,
    TelemetryEventIn,
    TelemetryEventRecord,
)


_EVENT_RULES: dict[str, tuple[int, list[str], str]] = {
    "honeypot_ssh_tarpit": (92, ["T1595", "T1110"], "Deception SSH-Tarpit Kontakt"),
    "honeypot_http_probe": (88, ["T1190", "T1595.002"], "Deception HTTP-Honeypot Treffer"),
    "honeypot_port_decoy": (90, ["T1046", "T1595.001"], "Deception Port-Köder Kontakt"),
    "honeypot_ics_decoy": (98, ["T0846", "T1046"], "KRITIS OT/Modbus Köder-Alarm"),
    "ssh_failed_login": (22, ["T1110.001"], "SSH Brute-Force Verdacht"),
    "rdp_failed_login": (25, ["T1110.001", "T1021.001"], "RDP Brute-Force Verdacht"),
    "win_failed_logon_4625": (24, ["T1110.001"], "Windows Failed Logon (4625)"),
    "win_explicit_creds_4648": (35, ["T1078", "T1550"], "Windows Explicit Credentials (4648)"),
    "suspicious_powershell": (78, ["T1059.001", "T1027"], "Verdächtige PowerShell-Ausführung"),
    "web_sqli": (80, ["T1190"], "Web SQL-Injection Versuch"),
    "web_path_traversal": (75, ["T1190", "T1083"], "Web Path-Traversal Probe"),
    "web_rce_probe": (86, ["T1190", "T1059"], "Web Command-Injection / RCE Probe"),
    "web_secret_scan": (65, ["T1595.003", "T1552"], "Web Secret / .env Scan"),
    "port_scan": (55, ["T1046"], "Netzwerk Port-Scan"),
    "netflow_port_sweep": (72, ["T1046", "T1595.001"], "44G NetFlow Port-Sweep"),
    "suricata_alert": (74, ["T1190", "T1046"], "SPAN/Mirror Suricata-Protokoll-Alarm"),
    "lateral_movement_smb": (82, ["T1021.002"], "Verdacht auf Lateral Movement (SMB)"),
}

_PAYLOAD_SIGNATURES: list[tuple[re.Pattern[str], int, list[str], str]] = [
    (
        re.compile(r"(?i)(?:union\s+select|or\s+1\s*=\s*1|sleep\s*\(|information_schema)"),
        30,
        ["T1190"],
        "SQLi Signatur",
    ),
    (
        re.compile(r"(?i)(?:\.\./\.\./|/etc/passwd|/etc/shadow|win\.ini)"),
        25,
        ["T1083"],
        "Path Traversal",
    ),
    (
        re.compile(r"(?i)(?:\$\{jndi:|cmd\.exe|/bin/sh|bash\s+-i|curl\s+http|wget\s+http)"),
        35,
        ["T1059", "T1190"],
        "RCE/Dropper Signatur",
    ),
    (
        re.compile(r"(?i)(?:-enc\s+[a-z0-9+/=]{16,}|-encodedcommand\s+[a-z0-9+/=]{16,}|invoke-expression|iex\s*\()"),
        35,
        ["T1059.001", "T1027"],
        "Obfuskierte PowerShell",
    ),
    (
        re.compile(r"(?i)(?:/\.env|/wp-login\.php|/phpmyadmin|/actuator/env|/scada)"),
        20,
        ["T1595.003"],
        "Sensitiver Endpunkt-Scan",
    ),
]


def _score_to_severity(score: int) -> Severity:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


class ThreatCorrelator:
    """Correlates inbound security events into incidents and proposes defenses."""

    def __init__(self, db: KBDatabase, correlation_window_seconds: int = 300) -> None:
        self.db = db
        self.window = timedelta(seconds=correlation_window_seconds)

    def ingest(
        self, event_in: TelemetryEventIn
    ) -> tuple[TelemetryEventRecord, IncidentRecord, list[CountermeasureProposal]]:
        base_score, base_mitre, base_label = _EVENT_RULES.get(
            event_in.event_type,
            (25, ["T1595"], event_in.event_type.replace("_", " ").title()),
        )

        mitre = list(base_mitre)
        signal_score = int(base_score * max(0.35, event_in.confidence))

        for pattern, bonus, extra_mitre, _ in _PAYLOAD_SIGNATURES:
            if event_in.payload and pattern.search(event_in.payload):
                signal_score += bonus
                for tech in extra_mitre:
                    if tech not in mitre:
                        mitre.append(tech)

        signal_score = min(100, signal_score)
        since = event_in.timestamp - self.window
        existing = self.db.find_active_incident_for_source(event_in.source_ip, since)

        if existing is None:
            ports = [event_in.target_port] if event_in.target_port is not None else []
            incident = IncidentRecord(
                source_ip=event_in.source_ip,
                target_host=event_in.target_host,
                host_tags=list(dict.fromkeys(event_in.host_tags)),
                title=f"{base_label} von {event_in.source_ip} -> {event_in.target_host}",
                status="open",
                severity=_score_to_severity(signal_score),
                threat_score=signal_score,
                event_count=1,
                event_types=[event_in.event_type],
                target_ports=ports,
                mitre_techniques=mitre,
                first_seen=event_in.timestamp,
                last_seen=event_in.timestamp,
            )
        else:
            event_types = list(dict.fromkeys([*existing.event_types, event_in.event_type]))
            ports = list(existing.target_ports)
            if event_in.target_port is not None and event_in.target_port not in ports:
                ports.append(event_in.target_port)
            merged_tags = list(dict.fromkeys([*existing.host_tags, *event_in.host_tags]))
            merged_mitre = list(dict.fromkeys([*existing.mitre_techniques, *mitre]))

            # Multi-event escalation: repeated failures + multi-port probing ramp score rapidly.
            escalation_bonus = 14 if event_in.event_type in {
                "ssh_failed_login",
                "rdp_failed_login",
                "win_failed_logon_4625",
                "port_scan",
            } else 18
            if len(ports) >= 4:
                escalation_bonus += 15
                if "T1046" not in merged_mitre:
                    merged_mitre.append("T1046")

            new_score = min(100, max(existing.threat_score + escalation_bonus, signal_score))
            new_count = existing.event_count + 1
            title = (
                f"Multi-Stage Angriff ({', '.join(event_types[:3])}) von {existing.source_ip}"
                if len(event_types) > 1
                else f"{base_label} ({new_count}x) von {existing.source_ip} -> {event_in.target_host}"
            )
            incident = existing.model_copy(
                update={
                    "target_host": event_in.target_host,
                    "host_tags": merged_tags,
                    "title": title,
                    "severity": _score_to_severity(new_score),
                    "threat_score": new_score,
                    "event_count": new_count,
                    "event_types": event_types,
                    "target_ports": ports,
                    "mitre_techniques": merged_mitre,
                    "last_seen": event_in.timestamp,
                }
            )

        record = TelemetryEventRecord(
            **event_in.model_dump(),
            incident_id=incident.id,
            mitre_techniques=mitre,
            signal_score=signal_score,
        )
        self.db.upsert_incident(incident)
        self.db.insert_event(record)

        proposals = self._propose_countermeasures(incident, record)
        return record, incident, proposals

    def _propose_countermeasures(
        self, incident: IncidentRecord, latest_event: TelemetryEventRecord
    ) -> list[CountermeasureProposal]:
        proposals: list[CountermeasureProposal] = []
        is_honeypot = latest_event.event_type.startswith("honeypot_")

        if is_honeypot or incident.threat_score >= 70 or (
            incident.event_count >= 5 and incident.threat_score >= 55
        ):
            proposals.append(
                CountermeasureProposal(
                    action="block_ip",
                    target_ip=incident.source_ip,
                    target_host=incident.target_host,
                    host_tags=incident.host_tags,
                    duration_seconds=7200 if is_honeypot else 3600,
                    reason=f"Automatisierte Perimeter-Abwehr ({incident.title}, Score={incident.threat_score})",
                    requested_by="correlator",
                    incident_id=incident.id,
                )
            )

        if latest_event.event_type == "honeypot_ssh_tarpit":
            proposals.append(
                CountermeasureProposal(
                    action="route_to_tarpit",
                    target_ip=incident.source_ip,
                    target_host=incident.target_host,
                    host_tags=incident.host_tags,
                    duration_seconds=3600,
                    reason="SSH-Bot im Deception-Tarpit gebunden",
                    requested_by="correlator",
                    incident_id=incident.id,
                )
            )

        if incident.threat_score >= 85 and latest_event.event_type in {
            "suspicious_powershell",
            "lateral_movement_smb",
            "win_explicit_creds_4648",
        }:
            proposals.append(
                CountermeasureProposal(
                    action="isolate_host",
                    target_ip=incident.source_ip,
                    target_host=incident.target_host,
                    host_tags=incident.host_tags,
                    duration_seconds=3600,
                    reason=f"Verdacht auf aktive Kompromittierung / Lateral Movement auf {incident.target_host}",
                    requested_by="correlator",
                    incident_id=incident.id,
                )
            )

        if latest_event.username and incident.event_count >= 5 and latest_event.event_type in {
            "win_failed_logon_4625",
            "rdp_failed_login",
        }:
            proposals.append(
                CountermeasureProposal(
                    action="lock_account",
                    target_ip=incident.source_ip,
                    target_host=incident.target_host,
                    target_account=latest_event.username,
                    host_tags=incident.host_tags,
                    duration_seconds=1800,
                    reason=f"Brute-Force gegen Benutzerkonto '{latest_event.username}'",
                    requested_by="correlator",
                    incident_id=incident.id,
                )
            )

        return proposals
