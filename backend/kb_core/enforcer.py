"""Cross-platform countermeasure enforcement engine (simulation, nftables, eBPF/XDP)."""

from __future__ import annotations

import ipaddress
import logging
import shutil
import subprocess
from datetime import timedelta

from .config import KBSettings
from .database import KBDatabase
from .models import (
    BlockEntry,
    CountermeasureProposal,
    PolicyDecision,
    utc_now,
)

logger = logging.getLogger("kb.enforcer")


def _validate_ip_or_cidr(target: str, is_subnet: bool) -> str:
    if is_subnet:
        return str(ipaddress.ip_network(target, strict=False))
    return str(ipaddress.ip_address(target))


class CountermeasureEnforcer:
    """Applies defensive network blocks safely in simulation or kernel enforce mode."""

    def __init__(self, settings: KBSettings, db: KBDatabase) -> None:
        self.settings = settings
        self.db = db

    def _build_linux_commands(self, validated_target: str, scope: str, ttl_seconds: int) -> list[list[str]]:
        addr_or_net = ipaddress.ip_network(validated_target, strict=False)
        set_name = "block_v6" if addr_or_net.version == 6 else "block_v4"
        cmds: list[list[str]] = [
            [
                "nft",
                "add",
                "element",
                "inet",
                "kb",
                set_name,
                f"{{ {validated_target} timeout {ttl_seconds}s }}",
            ]
        ]
        if scope == "ip" and addr_or_net.version == 4 and self.settings.xdp_interface:
            cmds.append(["kb-xdp-ctl", "ban", validated_target, str(ttl_seconds)])
        return cmds

    def _run_system_commands(self, commands: list[list[str]]) -> tuple[bool, str]:
        executed_preview = " ; ".join(" ".join(cmd) for cmd in commands)
        if self.settings.enforcement_mode != "enforce":
            return True, f"[SIMULATION] {executed_preview}"

        for cmd in commands:
            exe = cmd[0]
            if not shutil.which(exe):
                logger.warning("Enforcer binary %s not installed on host; falling back to recorded block", exe)
                return False, f"[MISSING_BIN:{exe}] {executed_preview}"
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode != 0:
                    err = (proc.stderr or proc.stdout or "").strip()
                    logger.error("Command failed (%s): %s", " ".join(cmd), err)
                    return False, f"[ERR:{proc.returncode}] {executed_preview} ({err[:120]})"
            except Exception as exc:
                logger.error("Enforcer execution exception for %s: %s", exe, exc)
                return False, f"[EXCEPTION] {executed_preview} ({exc})"

        return True, executed_preview

    def apply_block(
        self,
        proposal: CountermeasureProposal,
        decision: PolicyDecision,
    ) -> BlockEntry | None:
        if decision.decision != "auto_execute" and proposal.action != "block_subnet":
            return None

        target_raw = proposal.target_ip or ""
        is_subnet = proposal.action == "block_subnet"
        validated = _validate_ip_or_cidr(target_raw, is_subnet=is_subnet)
        scope = (
            "tarpit_route"
            if proposal.action == "route_to_tarpit"
            else ("subnet" if is_subnet else "ip")
        )

        existing = self.db.get_active_block_for_target(validated)
        if existing is not None:
            return existing

        ttl = decision.enforced_duration_seconds or self.settings.auto_block_ttl_seconds
        commands = self._build_linux_commands(validated, scope, ttl)
        enforced_ok, cmd_summary = self._run_system_commands(commands)

        now = utc_now()
        status = (
            "active"
            if (self.settings.enforcement_mode == "enforce" and enforced_ok)
            else "simulated"
        )
        block = BlockEntry(
            target=validated,
            scope=scope,
            reason=proposal.reason,
            incident_id=proposal.incident_id,
            status=status,
            mode=self.settings.enforcement_mode,
            enforcer_command=cmd_summary,
            created_at=now,
            expires_at=now + timedelta(seconds=ttl),
        )
        self.db.insert_block(block)
        self.db.record_audit(
            actor=proposal.requested_by,
            action=f"enforce:{proposal.action}",
            target=validated,
            outcome=status,
            details={"command": cmd_summary, "ttl": ttl, "incident_id": proposal.incident_id},
        )
        return block

    def revoke_block(self, target: str, actor: str = "admin") -> int:
        is_subnet = "/" in target
        validated = _validate_ip_or_cidr(target, is_subnet=is_subnet)
        count = self.db.revoke_block(validated)
        if count > 0 and self.settings.enforcement_mode == "enforce":
            addr_or_net = ipaddress.ip_network(validated, strict=False)
            set_name = "block_v6" if addr_or_net.version == 6 else "block_v4"
            cmds = [["nft", "delete", "element", "inet", "kb", set_name, f"{{ {validated} }}"]]
            if not is_subnet and addr_or_net.version == 4 and self.settings.xdp_interface:
                cmds.append(["kb-xdp-ctl", "unban", validated])
            self._run_system_commands(cmds)
        if count > 0:
            self.db.record_audit(
                actor=actor,
                action="revoke_block",
                target=validated,
                outcome="revoked",
                details={"revoked_records": count},
            )
        return count

    def sweep_expired(self) -> list[BlockEntry]:
        expired = self.db.expire_stale_blocks()
        for blk in expired:
            self.db.record_audit(
                actor="scheduler",
                action="expire_block",
                target=blk.target,
                outcome="expired",
                details={"block_id": blk.id},
            )
        return expired
