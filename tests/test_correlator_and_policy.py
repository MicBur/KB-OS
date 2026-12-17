"""Unit tests for ThreatCorrelator and deterministic PolicyEngine guardrails."""

from pathlib import Path

from kb_core.config import KBSettings
from kb_core.correlator import ThreatCorrelator
from kb_core.database import KBDatabase
from kb_core.models import CountermeasureProposal, TelemetryEventIn
from kb_core.policy import PolicyEngine


def _make_setup(tmp_path: Path, auto_contain: bool = True):
    cfg = KBSettings(db_path=tmp_path / "test.db", auto_contain=auto_contain)
    db = KBDatabase(cfg.db_path, protected_cidrs=cfg.protected_cidrs)
    correlator = ThreatCorrelator(db, correlation_window_seconds=300)
    policy = PolicyEngine(cfg, db)
    return cfg, db, correlator, policy


def test_policy_blocks_loopback_and_allowlist_lockout(tmp_path: Path):
    _, db, _, policy = _make_setup(tmp_path)
    try:
        db.add_allowlist("192.168.178.1/32", "Gateway")
        for bad_target in ("127.0.0.1", "::1", "192.168.178.1"):
            dec = policy.evaluate(
                CountermeasureProposal(
                    action="block_ip",
                    target_ip=bad_target,
                    reason="test",
                )
            )
            assert dec.decision == "denied"
            assert dec.blocked_by_guardrail == "ALLOWLIST_LOCKOUT_GUARD"
    finally:
        db.close()


def test_policy_protects_ot_scada_hosts(tmp_path: Path):
    _, db, _, policy = _make_setup(tmp_path)
    try:
        dec = policy.evaluate(
            CountermeasureProposal(
                action="isolate_host",
                target_host="scada-plc-01",
                host_tags=["ot-critical", "scada"],
                reason="test",
            )
        )
        assert dec.decision == "denied"
        assert dec.blocked_by_guardrail == "OT_CRITICAL_PROTECTION"
    finally:
        db.close()


def test_high_impact_requires_human_approval_and_shadow_mode(tmp_path: Path):
    _, db, _, policy_auto = _make_setup(tmp_path, auto_contain=True)
    try:
        iso = policy_auto.evaluate(
            CountermeasureProposal(
                action="isolate_host",
                target_host="win-pc-01",
                host_tags=["windows-workstation"],
                reason="Suspicious powershell",
            )
        )
        assert iso.decision == "pending_approval"
        assert iso.requires_human_approval is True

        ext = policy_auto.evaluate(
            CountermeasureProposal(
                action="block_ip",
                target_ip="203.0.113.55",
                duration_seconds=999999,
                reason="SSH brute force",
            )
        )
        assert ext.decision == "auto_execute"
        assert ext.enforced_duration_seconds == 604800  # capped to max_auto_block_ttl_seconds
    finally:
        db.close()

    _, db2, _, policy_shadow = _make_setup(tmp_path / "shadow", auto_contain=False)
    try:
        ext_shadow = policy_shadow.evaluate(
            CountermeasureProposal(
                action="block_ip",
                target_ip="203.0.113.55",
                reason="SSH brute force",
            )
        )
        assert ext_shadow.decision == "pending_approval"
    finally:
        db2.close()


def test_correlator_escalates_multistage_attacks(tmp_path: Path):
    _, db, correlator, _ = _make_setup(tmp_path)
    try:
        for port in (22, 80, 443, 3389):
            _, inc, _ = correlator.ingest(
                TelemetryEventIn(
                    source_ip="203.0.113.10",
                    target_host="linux-k3s-node1",
                    target_port=port,
                    event_type="ssh_failed_login" if port == 22 else "port_scan",
                    payload="Failed password for root",
                )
            )
        assert inc.event_count == 4
        assert inc.threat_score >= 65
        assert inc.severity in {"high", "critical"}
        assert "T1046" in inc.mitre_techniques
        assert len(inc.target_ports) == 4
    finally:
        db.close()
