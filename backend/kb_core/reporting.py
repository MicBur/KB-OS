"""BSI / NIS-2 Incident Reporting and RFC-compliant ISP Abuse Report generators."""

from __future__ import annotations

from .config import KBSettings
from .models import AbuseReport, IncidentRecord, Nis2Report, TelemetryEventRecord, utc_now


def build_nis2_report(
    settings: KBSettings,
    incident: IncidentRecord,
    events: list[TelemetryEventRecord],
) -> Nis2Report:
    """Create a structured NIS-2 / BSI incident notification draft."""
    now = utc_now()
    analysis = incident.analysis.analysis if incident.analysis else None
    is_significant = (
        incident.threat_score >= 80
        or (analysis.nis2_relevant if analysis else False)
        or any(t.lower() in {x.lower() for x in settings.ot_protected_tags} for t in incident.host_tags)
    )
    classification = (
        "Erheblicher Sicherheitsvorfall – 24h-Frühwarnung (§ 32 BSIG / NIS-2) prüfen"
        if is_significant
        else "Standard-Sicherheitsereignis – interne Dokumentation"
    )
    summary_text = (
        analysis.summary_de
        if analysis
        else f"{incident.title} ({incident.event_count} Ereignisse, Score {incident.threat_score}/100)"
    )
    analyst_notes = (
        analysis.analyst_notes_de
        if analysis
        else "Automatisierte Korrelation; manuelle Verifikation durch Systemadministrator empfohlen."
    )
    provider_label = (
        f"{incident.analysis.provider} ({incident.analysis.model})"
        if incident.analysis
        else "correlator-only"
    )

    markdown = f"""# Sicherheitsvorfalls-Bericht (NIS-2 / BSI-Entwurf)

- **Organisation:** {settings.organization_name}
- **Vorfalls-ID:** `{incident.id}`
- **Erstellt (UTC):** {now.isoformat()}
- **Einstufung:** {classification}
- **Schweregrad / Score:** `{incident.severity.upper()}` (`{incident.threat_score}/100`)
- **Status:** `{incident.status}`
- **Analyse-Engine:** `{provider_label}` (Server-Storage: `store=False`)

## 1. Betroffene Systeme & Quelle
- **Angreifer-Quelle:** `{incident.source_ip}`
- **Ziel-System:** `{incident.target_host}` (Tags: `{', '.join(incident.host_tags) or 'keine'}`)
- **Ziel-Ports:** `{', '.join(str(p) for p in incident.target_ports) or 'k.A.'}`
- **Zeitraum (UTC):** `{incident.first_seen.isoformat()}` bis `{incident.last_seen.isoformat()}`
- **Korrelierte Events:** `{incident.event_count}` ({', '.join(incident.event_types)})

## 2. Technische Zusammenfassung & MITRE ATT&CK
{summary_text}

- **MITRE ATT&CK Techniken:** `{', '.join(incident.mitre_techniques) or 'keine zugeordnet'}`

## 3. Eingeleitete & empfohlene Gegenmaßnahmen
{analyst_notes}

## 4. Redigierte Beweissicherung (Auszug)
"""
    for evt in events[:5]:
        markdown += (
            f"- `{evt.timestamp.isoformat()}` | `{evt.sensor}` | `{evt.event_type}` "
            f"| Port `{evt.target_port}` | Score `{evt.signal_score}`\n"
        )

    json_payload = {
        "schema": "kb-shield-nis2-draft/v1",
        "organization": settings.organization_name,
        "incident_id": incident.id,
        "generated_at": now.isoformat(),
        "nis2_notification_recommended": is_significant,
        "classification": classification,
        "severity": incident.severity,
        "threat_score": incident.threat_score,
        "source_ip": incident.source_ip,
        "target_host": incident.target_host,
        "host_tags": incident.host_tags,
        "mitre_techniques": incident.mitre_techniques,
        "event_count": incident.event_count,
        "first_seen": incident.first_seen.isoformat(),
        "last_seen": incident.last_seen.isoformat(),
        "summary_de": summary_text,
        "analyst_notes_de": analyst_notes,
    }

    return Nis2Report(
        incident_id=incident.id,
        organization=settings.organization_name,
        generated_at=now,
        classification=classification,
        nis2_notification_recommended=is_significant,
        severity=incident.severity,
        mitre_techniques=incident.mitre_techniques,
        markdown=markdown,
        json_payload=json_payload,
    )


def build_abuse_report(
    settings: KBSettings,
    incident: IncidentRecord,
    events: list[TelemetryEventRecord],
) -> AbuseReport:
    """Create a lawful ISP / CERT abuse report with redacted target internals."""
    now = utc_now()
    subject = (
        f"[Abuse Report] Unauthorized probing/attack from {incident.source_ip} "
        f"({', '.join(incident.event_types[:3])})"
    )
    lines = [
        f"To: Abuse / Security Team responsible for {incident.source_ip}",
        f"From: IT Security Operations ({settings.organization_name})",
        f"Date (UTC): {now.isoformat()}",
        f"Incident Reference: {incident.id}",
        "",
        "Dear Abuse Desk,",
        "",
        f"Our perimeter defense sensors observed unauthorized hostile activity originating from IP {incident.source_ip}.",
        f"Time window (UTC): {incident.first_seen.isoformat()} to {incident.last_seen.isoformat()}",
        f"Observed categories: {', '.join(incident.event_types)}",
        f"Target ports probed: {', '.join(str(p) for p in incident.target_ports) or 'N/A'}",
        f"Total correlated events: {incident.event_count}",
        "",
        "Sanitized evidence excerpts (internal hostnames/PII redacted):",
    ]
    indicators: list[str] = []
    for evt in events[:8]:
        snippet = evt.payload.replace("\n", " ")[:180]
        line = (
            f"  {evt.timestamp.isoformat()} | proto={evt.protocol} "
            f"dst_port={evt.target_port} type={evt.event_type} detail={snippet}"
        )
        lines.append(line)
        indicators.append(f"{evt.event_type}:{evt.target_port or '-'}")

    lines.extend(
        [
            "",
            "Traffic from this source has been mitigated defensively at our perimeter.",
            "Please investigate the source host for compromise or abuse.",
            "",
            "Generated defensively by KB Shield OS.",
        ]
    )

    return AbuseReport(
        incident_id=incident.id,
        attacker_ip=incident.source_ip,
        generated_at=now,
        subject=subject,
        body_text="\n".join(lines),
        indicators=list(dict.fromkeys(indicators)),
    )
