"""Deterministic security policy gate preventing lockouts, OT disruption, and unsafe AI actions."""

from __future__ import annotations

import ipaddress

from .config import KBSettings
from .database import KBDatabase
from .models import CountermeasureProposal, PolicyDecision


class PolicyEngine:
    """Hard deterministic guardrail evaluating every proposed countermeasure."""

    def __init__(self, settings: KBSettings, db: KBDatabase) -> None:
        self.settings = settings
        self.db = db

    def is_ip_allowlisted(self, ip_or_cidr: str) -> tuple[bool, str | None]:
        try:
            if "/" in ip_or_cidr:
                target_net = ipaddress.ip_network(ip_or_cidr, strict=False)
                for entry in self.db.list_allowlist():
                    allow_net = ipaddress.ip_network(entry.cidr, strict=False)
                    if target_net.version == allow_net.version and (
                        target_net.subnet_of(allow_net) or allow_net.subnet_of(target_net)
                    ):
                        return True, f"Allowlist overlap: {entry.cidr} ({entry.label})"
            else:
                addr = ipaddress.ip_address(ip_or_cidr)
                if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
                    return True, "Built-in loopback/multicast/unspecified guard"
                for entry in self.db.list_allowlist():
                    allow_net = ipaddress.ip_network(entry.cidr, strict=False)
                    if addr.version == allow_net.version and addr in allow_net:
                        return True, f"Allowlist match: {entry.cidr} ({entry.label})"
        except ValueError:
            return False, None
        return False, None

    def is_ot_protected(self, host_tags: list[str]) -> bool:
        protected = {t.lower() for t in self.settings.ot_protected_tags}
        return any(tag.lower() in protected for tag in host_tags)

    def evaluate(self, proposal: CountermeasureProposal) -> PolicyDecision:
        if proposal.action == "monitor_only":
            return PolicyDecision(
                decision="no_op",
                reason="Reines Monitoring ohne aktiven Eingriff",
            )

        # Guardrail 1: OT / SCADA / Leittechnik systems must never receive automated changes.
        if self.is_ot_protected(proposal.host_tags) and proposal.action in {
            "isolate_host",
            "lock_account",
            "block_subnet",
        }:
            return PolicyDecision(
                decision="denied",
                reason="OT-/SCADA-Schutzregel: Automatische Isolation oder Kontosperre in kritischer Leittechnik untersagt.",
                blocked_by_guardrail="OT_CRITICAL_PROTECTION",
            )

        # Guardrail 2: Allowlist anti-lockout check for IP/subnet actions.
        if proposal.action in {"block_ip", "block_subnet", "route_to_tarpit", "rate_limit"}:
            target = proposal.target_ip or ""
            if not target:
                return PolicyDecision(
                    decision="denied",
                    reason="Fehlende Ziel-IP für Netzwerk-Gegenmaßnahme",
                    blocked_by_guardrail="INVALID_TARGET",
                )
            try:
                if proposal.action == "block_subnet":
                    ipaddress.ip_network(target, strict=False)
                else:
                    ipaddress.ip_address(target)
            except ValueError:
                return PolicyDecision(
                    decision="denied",
                    reason=f"Ungültige IP/CIDR-Angabe: {target}",
                    blocked_by_guardrail="INVALID_TARGET",
                )

            protected, match_reason = self.is_ip_allowlisted(target)
            if protected:
                return PolicyDecision(
                    decision="denied",
                    reason=f"Anti-Lockout-Schutz: {match_reason}",
                    blocked_by_guardrail="ALLOWLIST_LOCKOUT_GUARD",
                )

        # Guardrail 3: Low-risk perimeter actions auto-execute if auto_contain is enabled.
        if proposal.action in {"block_ip", "route_to_tarpit", "rate_limit", "draft_abuse_report"}:
            bounded_ttl = min(
                max(60, proposal.duration_seconds),
                self.settings.max_auto_block_ttl_seconds,
            )
            if self.settings.auto_contain:
                return PolicyDecision(
                    decision="auto_execute",
                    reason="Verifizierte Perimeter-Gegenmaßnahme mit TTL-Begrenzung freigegeben",
                    enforced_duration_seconds=bounded_ttl,
                    requires_human_approval=False,
                )
            return PolicyDecision(
                decision="pending_approval",
                reason="Shadow-Modus aktiv (auto_contain=false): Admin-Freigabe erforderlich",
                enforced_duration_seconds=bounded_ttl,
                requires_human_approval=True,
            )

        # Guardrail 4: High-impact countermeasures ALWAYS require Human-in-the-Loop approval.
        return PolicyDecision(
            decision="pending_approval",
            reason=f"High-Impact Maßnahme '{proposal.action}' erfordert zwingend menschliche Freigabe",
            enforced_duration_seconds=proposal.duration_seconds,
            requires_human_approval=True,
        )
