"""Strict fixed-IP management access control (SSH Port 22 & Cockpit Port 8443)."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import shutil
import subprocess
from pathlib import Path

from pydantic import BaseModel, Field

from .config import KBSettings
from .models import AdminIpEntry, utc_now

logger = logging.getLogger("kb.admin_access")


class AdminIpCreateIn(BaseModel):
    cidr: str = Field(min_length=1, max_length=64)
    label: str = Field(default="Admin-Workstation", min_length=1, max_length=128)


class AdminIpCheckResponse(BaseModel):
    ip: str
    authorized: bool
    reason: str
    matched_cidr: str | None = None


def normalize_cidr(raw: str) -> str:
    val = raw.strip()
    if not val:
        raise ValueError("Leere IP/CIDR-Angabe")
    if "/" in val:
        net = ipaddress.ip_network(val, strict=False)
        return str(net)
    addr = ipaddress.ip_address(val)
    return f"{addr}/32" if addr.version == 4 else f"{addr}/128"


def _ip_matches_cidr(ip_str: str, cidr: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return addr.version == net.version and addr in net


class AdminAccessManager:
    """Manages fixed management IPs, Kernel nftables sets (admin_v4/admin_v6), and SSH gate cache."""

    def __init__(
        self,
        settings: KBSettings,
        db,
        cache_path: Path | None = None,
        nftables_conf_path: Path | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.cache_path = cache_path or (settings.hermes_dir.parent / "admin_allowed.json")
        self.nftables_conf_path = nftables_conf_path or Path("/etc/nftables.conf")
        self._seed_defaults()

    def _seed_defaults(self) -> None:
        if self.db.list_admin_ips():
            return
        defaults: list[tuple[str, str, bool, bool]] = [
            ("127.0.0.1/32", "Localhost IPv4 (System)", True, True),
            ("::1/128", "Localhost IPv6 (System)", True, True),
        ]
        seen = {d[0] for d in defaults}
        for raw in self.settings.admin_allowed_cidrs:
            try:
                norm = normalize_cidr(raw)
            except ValueError:
                continue
            if norm in seen:
                continue
            seen.add(norm)
            addr = ipaddress.ip_network(norm, strict=False).network_address
            defaults.append(
                (
                    norm,
                    "Vorkonfigurierter Admin-PC" if not addr.is_loopback else "Localhost",
                    False,
                    addr.is_loopback,
                )
            )
        for cidr, label, locked, is_lo in defaults:
            self.db.upsert_admin_ip(
                AdminIpEntry(cidr=cidr, label=label, locked=locked, is_loopback=is_lo)
            )
            self.db.add_allowlist(cidr, f"Admin-Management: {label}", locked=is_lo)

    def validate_cidr(self, raw: str) -> str:
        return normalize_cidr(raw)

    def add_admin_ip(self, cidr: str, label: str, locked: bool = False) -> AdminIpEntry:
        norm = normalize_cidr(cidr)
        net = ipaddress.ip_network(norm, strict=False)
        entry = AdminIpEntry(
            cidr=norm,
            label=label.strip() or "Admin-Workstation",
            locked=locked or net.network_address.is_loopback,
            is_loopback=net.network_address.is_loopback,
        )
        self.db.upsert_admin_ip(entry)
        self.db.add_allowlist(norm, f"Admin-Management: {entry.label}", locked=entry.is_loopback)
        return entry

    def remove_admin_ip(self, cidr: str, requester_ip: str | None = None) -> tuple[bool, str]:
        norm = normalize_cidr(cidr)
        existing = self.db.get_admin_ip(norm)
        if existing is None:
            return False, "Admin-IP nicht gefunden"
        if existing.locked or existing.is_loopback:
            return False, "Gesperrter System-Loopback-Eintrag kann nicht entfernt werden"

        non_loopback = [e for e in self.db.list_admin_ips() if not e.is_loopback]
        if len(non_loopback) <= 1 and any(e.cidr == norm for e in non_loopback):
            return False, "Mindestens eine feste Admin-IP muss aktiv bleiben (Anti-Lockout-Schutz)"

        if requester_ip and _ip_matches_cidr(requester_ip, norm):
            other_matches = [
                e for e in non_loopback if e.cidr != norm and _ip_matches_cidr(requester_ip, e.cidr)
            ]
            if not other_matches:
                return False, f"Selbst-Aussperrung verhindert: Deine aktuelle IP ({requester_ip}) deckt nur '{norm}' ab"

        ok = self.db.delete_admin_ip(norm)
        return (True, "Entfernt") if ok else (False, "Nicht gefunden")

    def list_admin_ips(self) -> list[AdminIpEntry]:
        return self.db.list_admin_ips()

    def compute_allowed_cidrs(self) -> dict[str, list[str]]:
        v4: set[str] = {"127.0.0.1/32"}
        v6: set[str] = {"::1/128"}
        for entry in self.db.list_admin_ips():
            try:
                net = ipaddress.ip_network(entry.cidr, strict=False)
            except ValueError:
                continue
            if net.version == 4:
                v4.add(str(net))
            else:
                v6.add(str(net))
        return {"v4": sorted(v4), "v6": sorted(v6)}

    def check_ip_access(self, ip_str: str) -> AdminIpCheckResponse:
        try:
            addr = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return AdminIpCheckResponse(ip=ip_str, authorized=False, reason="Ungültige Client-IP")

        if addr.is_loopback:
            return AdminIpCheckResponse(
                ip=str(addr),
                authorized=True,
                reason="Loopback erlaubt",
                matched_cidr="127.0.0.1/32" if addr.version == 4 else "::1/128",
            )

        for entry in self.db.list_admin_ips():
            if _ip_matches_cidr(str(addr), entry.cidr):
                return AdminIpCheckResponse(
                    ip=str(addr),
                    authorized=True,
                    reason=f"Erlaubt über feste Admin-IP ({entry.label})",
                    matched_cidr=entry.cidr,
                )

        return AdminIpCheckResponse(
            ip=str(addr),
            authorized=False,
            reason="Zugriff verweigert: Client-IP ist nicht als feste Admin-IP freigegeben",
        )

    def _persist_nftables_conf(self, v4: list[str], v6: list[str]) -> bool:
        """Updates admin_v4/admin_v6 element lists in /etc/nftables.conf when writable."""
        if not self.nftables_conf_path.exists():
            return False
        try:
            text = self.nftables_conf_path.read_text(encoding="utf-8")
            v4_block = "        elements = { " + ", ".join(v4) + " }"
            v6_block = "        elements = { " + ", ".join(v6) + " }"
            new_text, n4 = re.subn(
                r"(set admin_v4 \{.*?flags interval\r?\n)\s*elements = \{[^}]*\}",
                rf"\1{v4_block}",
                text,
                count=1,
                flags=re.DOTALL,
            )
            new_text, n6 = re.subn(
                r"(set admin_v6 \{.*?flags interval\r?\n)\s*elements = \{[^}]*\}",
                rf"\1{v6_block}",
                new_text,
                count=1,
                flags=re.DOTALL,
            )
            if n4 == 1 and n6 == 1 and new_text != text:
                self.nftables_conf_path.write_text(new_text, encoding="utf-8")
                return True
        except Exception as exc:
            logger.debug("Could not persist %s: %s", self.nftables_conf_path, exc)
        return False

    def sync_enforcement(self) -> dict[str, object]:
        """Writes admin_allowed.json cache and syncs kernel nftables admin_v4/admin_v6 sets."""
        allowed = self.compute_allowed_cidrs()
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(
            json.dumps({"v4": allowed["v4"], "v6": allowed["v6"], "updated_at": utc_now().isoformat()}, indent=2),
            encoding="utf-8",
        )

        nft_synced = False
        persisted_conf = False
        if self.settings.enforcement_mode == "enforce":
            persisted_conf = self._persist_nftables_conf(allowed["v4"], allowed["v6"])
            if shutil.which("nft"):
                lines = ["flush set inet kb admin_v4", "flush set inet kb admin_v6"]
                if allowed["v4"]:
                    lines.append(f"add element inet kb admin_v4 {{ {', '.join(allowed['v4'])} }}")
                if allowed["v6"]:
                    lines.append(f"add element inet kb admin_v6 {{ {', '.join(allowed['v6'])} }}")
                script = "\n".join(lines) + "\n"
                proc = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True, check=False)
                nft_synced = proc.returncode == 0
                if not nft_synced:
                    logger.warning("nft admin sync warning: %s", proc.stderr.strip())
        return {
            "mode": self.settings.enforcement_mode,
            "nft_synced": nft_synced,
            "persisted_conf": persisted_conf,
            "v4_count": len(allowed["v4"]),
            "v6_count": len(allowed["v6"]),
        }
