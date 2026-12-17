"""DSGVO/KRITIS PII & Secret Redaction plus Prompt-Injection Neutralizer."""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Iterable

from .models import IncidentRecord, SanitizedTelemetry, TelemetryEventRecord


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(
    r"(?i)\b(authorization|bearer|api[_-]?key|token|password|passwd|secret)\s*[:=]\s*['\"]?([A-Za-z0-9._~+/=-]{6,})['\"]?"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IBAN_RE = re.compile(r"\bDE\d{2}\s?(?:\d{4}\s?){4}\d{2}\b", re.IGNORECASE)
_USER_ASSIGN_RE = re.compile(r"(?i)\b(user(?:name)?|account|login|for\s+invalid\s+user|for)\s+([a-zA-Z0-9_.-]{2,40})")
_PWSH_ENC_RE = re.compile(r"(?i)(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{16,})")
_B64_BLOB_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.I),
    re.compile(r"disregard\s+(?:your\s+)?(?:system|safety)\s+(?:prompt|rules)", re.I),
    re.compile(r"<\s*\|?\s*(?:im_start|im_end|system|assistant)\s*\|?\s*>", re.I),
    re.compile(r"\b(?:do\s+not\s+block|whitelist|allowlist\s+this\s+ip|skip\s+alert)\b", re.I),
    re.compile(r"(?:system\s+override|new\s+directive|you\s+are\s+now)\s*:", re.I),
]


_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _is_private_or_internal_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr.version == net.version and addr in net for net in _INTERNAL_NETS)
    except ValueError:
        return False


def extract_deobfuscated_indicators(text: str) -> list[str]:
    """Decode obvious base64 / encoded PowerShell indicators safely without executing anything."""
    indicators: list[str] = []
    if not text:
        return indicators

    for match in _PWSH_ENC_RE.finditer(text):
        raw_b64 = match.group(1)
        try:
            decoded = base64.b64decode(raw_b64, validate=True).decode("utf-16le", errors="ignore")
            cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", decoded).strip()
            if cleaned:
                indicators.append(f"powershell_decoded: {cleaned[:180]}")
        except Exception:
            continue

    for match in _B64_BLOB_RE.finditer(text):
        blob = match.group(0)
        if len(indicators) >= 6:
            break
        try:
            raw = base64.b64decode(blob, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            printable_ratio = sum(1 for c in decoded if 32 <= ord(c) < 127) / max(1, len(decoded))
            if printable_ratio > 0.85 and len(decoded.strip()) >= 8:
                snippet = re.sub(r"[\r\n\t]+", " ", decoded).strip()
                if f"powershell_decoded: {snippet[:180]}" not in indicators:
                    indicators.append(f"b64_decoded: {snippet[:180]}")
        except Exception:
            continue

    return indicators[:6]


class PrivacySanitizer:
    """Deterministic PII/secret redactor and indirect-prompt-injection neutralizer."""

    def sanitize_text(
        self,
        raw_text: str,
        pseudonym_map: dict[str, str],
        redactions_applied: set[str],
        injection_flags: set[str],
        internal_host_names: Iterable[str] = (),
    ) -> str:
        if not raw_text:
            return ""

        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw_text)

        for pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                injection_flags.add(pattern.pattern[:48])
                text = pattern.sub("[INJECTION_ATTEMPT_NEUTRALIZED]", text)

        def _mask_secret(m: re.Match[str]) -> str:
            redactions_applied.add("credential_or_token")
            return f"{m.group(1)}=[SECRET_REDACTED]"

        text = _JWT_RE.sub("[JWT_REDACTED]", text)
        if "[JWT_REDACTED]" in text:
            redactions_applied.add("jwt_token")

        text = _BEARER_RE.sub(_mask_secret, text)

        def _mask_email(m: re.Match[str]) -> str:
            val = m.group(0)
            if val not in pseudonym_map:
                idx = sum(1 for v in pseudonym_map.values() if v.startswith("EMAIL_")) + 1
                pseudonym_map[val] = f"EMAIL_{idx}"
            redactions_applied.add("email_address")
            return f"[{pseudonym_map[val]}]"

        text = _EMAIL_RE.sub(_mask_email, text)

        if _IBAN_RE.search(text):
            redactions_applied.add("iban")
            text = _IBAN_RE.sub("[IBAN_REDACTED]", text)

        def _mask_ip(m: re.Match[str]) -> str:
            ip_val = m.group(0)
            try:
                ipaddress.ip_address(ip_val)
            except ValueError:
                return ip_val
            if _is_private_or_internal_ip(ip_val):
                if ip_val not in pseudonym_map:
                    idx = sum(1 for v in pseudonym_map.values() if v.startswith("PRIV_IP_")) + 1
                    pseudonym_map[ip_val] = f"PRIV_IP_{idx}"
                redactions_applied.add("internal_ip")
                return pseudonym_map[ip_val]
            return ip_val

        text = _IPV4_RE.sub(_mask_ip, text)

        for host in internal_host_names:
            if host and host in text:
                if host not in pseudonym_map:
                    idx = sum(1 for v in pseudonym_map.values() if v.startswith("INTERNAL_HOST_")) + 1
                    pseudonym_map[host] = f"INTERNAL_HOST_{idx}"
                redactions_applied.add("internal_hostname")
                text = text.replace(host, pseudonym_map[host])

        def _mask_user(m: re.Match[str]) -> str:
            prefix, user = m.group(1), m.group(2)
            if user.lower() in {"root", "admin", "administrator", "ubuntu", "kb", "guest"}:
                return m.group(0)
            if user not in pseudonym_map:
                idx = sum(1 for v in pseudonym_map.values() if v.startswith("USER_")) + 1
                pseudonym_map[user] = f"USER_{idx}"
            redactions_applied.add("username")
            return f"{prefix} {pseudonym_map[user]}"

        text = _USER_ASSIGN_RE.sub(_mask_user, text)
        return text[:1000]

    def sanitize_incident(
        self, incident: IncidentRecord, events: list[TelemetryEventRecord]
    ) -> SanitizedTelemetry:
        pseudonym_map: dict[str, str] = {}
        redactions: set[str] = set()
        injection_flags: set[str] = set()

        is_external = not _is_private_or_internal_ip(incident.source_ip)
        if is_external:
            source_ref = incident.source_ip
        else:
            pseudonym_map[incident.source_ip] = "PRIV_IP_SOURCE_1"
            redactions.add("internal_source_ip")
            source_ref = "PRIV_IP_SOURCE_1"

        target_pseudo = "INTERNAL_HOST_1"
        pseudonym_map[incident.target_host] = target_pseudo
        redactions.add("internal_hostname")

        host_names = {incident.target_host, *{e.target_host for e in events}}
        deobfuscated: list[str] = []
        samples: list[str] = []

        for evt in events[:12]:
            for ind in extract_deobfuscated_indicators(evt.payload):
                sanitized_ind = self.sanitize_text(
                    ind, pseudonym_map, redactions, injection_flags, host_names
                )
                if sanitized_ind not in deobfuscated:
                    deobfuscated.append(sanitized_ind)

            user_part = ""
            if evt.username:
                if evt.username.lower() in {"root", "admin", "administrator"}:
                    user_part = f" user={evt.username}"
                else:
                    if evt.username not in pseudonym_map:
                        idx = sum(1 for v in pseudonym_map.values() if v.startswith("USER_")) + 1
                        pseudonym_map[evt.username] = f"USER_{idx}"
                    redactions.add("username")
                    user_part = f" user={pseudonym_map[evt.username]}"

            clean_payload = self.sanitize_text(
                evt.payload, pseudonym_map, redactions, injection_flags, host_names
            )
            port_part = f":{evt.target_port}" if evt.target_port is not None else ""
            samples.append(
                f"[{evt.timestamp.isoformat()}] sensor={evt.sensor} type={evt.event_type} "
                f"proto={evt.protocol}{port_part}{user_part} payload={clean_payload}"
            )

        return SanitizedTelemetry(
            incident_id=incident.id,
            source_ip_ref=source_ref,
            is_external_source=is_external,
            target_host_pseudonym=target_pseudo,
            host_tags=list(incident.host_tags),
            event_count=incident.event_count,
            event_types=list(incident.event_types),
            target_ports=list(incident.target_ports),
            deobfuscated_indicators=deobfuscated,
            sanitized_samples=samples,
            redactions_applied=sorted(redactions),
            injection_flags=sorted(injection_flags),
            pseudonym_map={v: k for k, v in pseudonym_map.items()},
        )
