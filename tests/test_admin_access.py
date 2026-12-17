"""Unit tests for strict fixed Admin-IP management (SSH Port 22 & Cockpit Port 8443)."""

import json
from pathlib import Path

from kb_core.admin_access import AdminAccessManager, normalize_cidr
from kb_core.config import KBSettings
from kb_core.database import KBDatabase


def test_normalize_cidr_ipv4_and_ipv6():
    assert normalize_cidr("192.168.0.24") == "192.168.0.24/32"
    assert normalize_cidr("10.10.20.5/24") == "10.10.20.0/24"
    assert normalize_cidr("fd00::1") == "fd00::1/128"


def test_fixed_admin_ip_enforcement_and_anti_lockout(tmp_path: Path):
    cfg = KBSettings(
        db_path=tmp_path / "admin.db",
        hermes_dir=tmp_path / "hermes",
        enforcement_mode="simulation",
        admin_allowed_cidrs=["127.0.0.1/32", "::1/128", "192.168.0.24/32"],
    )
    db = KBDatabase(cfg.db_path)
    cache_file = tmp_path / "admin_allowed.json"
    try:
        mgr = AdminAccessManager(cfg, db, cache_path=cache_file, nftables_conf_path=tmp_path / "nftables.conf")
        mgr.sync_enforcement()

        # Pre-configured Windows PC IP & Loopback allowed
        assert mgr.check_ip_access("127.0.0.1").authorized is True
        assert mgr.check_ip_access("192.168.0.24").authorized is True

        # Any other LAN or external IP strictly denied
        assert mgr.check_ip_access("192.168.0.99").authorized is False
        assert mgr.check_ip_access("10.20.30.40").authorized is False
        assert mgr.check_ip_access("198.51.100.88").authorized is False

        # Cannot remove locked loopback or last remaining non-loopback admin IP
        ok_lo, _ = mgr.remove_admin_ip("127.0.0.1/32")
        assert ok_lo is False
        ok_last, _ = mgr.remove_admin_ip("192.168.0.24/32")
        assert ok_last is False

        # Add secondary admin workstation IP (e.g. during brother's setup)
        added = mgr.add_admin_ip("10.20.30.40", "Bruder Arbeitsplatz")
        assert added.cidr == "10.20.30.40/32"
        mgr.sync_enforcement()
        assert mgr.check_ip_access("10.20.30.40").authorized is True

        # Added Admin-IP is also protected against attacker blocks in allowlist
        assert any(a.cidr == "10.20.30.40/32" for a in db.list_allowlist())

        # Cache file written cleanly for kb-ssh-gate fallback
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        assert "10.20.30.40/32" in cached["v4"]
        assert "192.168.0.24/32" in cached["v4"]

        # Self-lockout guard prevents deleting the caller's own active IP
        ok_self, msg_self = mgr.remove_admin_ip("10.20.30.40/32", requester_ip="10.20.30.40")
        assert ok_self is False
        assert "Selbst-Aussperrung" in msg_self

        # Removing from a different workstation succeeds once another admin IP remains
        ok_rm, _ = mgr.remove_admin_ip("10.20.30.40/32", requester_ip="192.168.0.24")
        assert ok_rm is True
        assert mgr.check_ip_access("10.20.30.40").authorized is False
    finally:
        db.close()
