"""Async UDP Syslog receiver for firewalls (OPNsense/pfSense/Linux rsyslog)."""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Awaitable, Callable

from .models import TelemetryEventIn

logger = logging.getLogger("kb.syslog")

_SSH_FAILED_RE = re.compile(
    r"sshd.*(?:Failed\s+password\s+for\s+(?:invalid\s+user\s+)?(\S+)|Invalid\s+user\s+(\S+))\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+\d+)?",
    re.I,
)
_NFT_DROP_RE = re.compile(
    r"SRC=(\d{1,3}(?:\.\d{1,3}){3}).*?DPT=(\d+)",
    re.I,
)


def parse_syslog_line(raw_line: str, peer_ip: str) -> TelemetryEventIn | None:
    """Parse common firewall/SSH syslog lines into structured TelemetryEventIn."""
    line = raw_line.strip()
    if not line:
        return None

    # Strip optional RFC3164/5424 priority header <134>
    line = re.sub(r"^<\d{1,5}>", "", line).strip()

    ssh_m = _SSH_FAILED_RE.search(line)
    if ssh_m:
        user = ssh_m.group(1) or ssh_m.group(2) or "unknown"
        src_ip = ssh_m.group(3)
        return TelemetryEventIn(
            source_ip=src_ip,
            target_host=peer_ip,
            target_port=22,
            protocol="tcp",
            event_type="ssh_failed_login",
            sensor="syslog-sshd",
            username=user,
            payload=line[:512],
            confidence=0.85,
        )

    nft_m = _NFT_DROP_RE.search(line)
    if nft_m:
        src_ip = nft_m.group(1)
        dst_port = int(nft_m.group(2))
        return TelemetryEventIn(
            source_ip=src_ip,
            target_host=peer_ip,
            target_port=dst_port,
            protocol="tcp",
            event_type="port_scan",
            sensor="syslog-firewall",
            payload=line[:512],
            confidence=0.70,
        )

    return None


class _SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, handler: Callable[[TelemetryEventIn], Awaitable[None]]) -> None:
        self._handler = handler

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        text = data.decode("utf-8", errors="replace")
        for line in text.splitlines():
            evt = parse_syslog_line(line, addr[0])
            if evt is not None:
                asyncio.create_task(self._handler(evt))


class SyslogReceiver:
    """Background UDP Syslog server integrated into KB Shield Core."""

    def __init__(
        self,
        host: str,
        port: int,
        on_event: Callable[[TelemetryEventIn], Awaitable[None]],
    ) -> None:
        self.host = host
        self.port = port
        self.on_event = on_event
        self._transport: asyncio.DatagramTransport | None = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _SyslogUDPProtocol(self.on_event),
            local_addr=(self.host, self.port),
        )
        self._transport = transport  # type: ignore[assignment]
        logger.info("Syslog UDP receiver listening on %s:%s", self.host, self.port)

    def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
