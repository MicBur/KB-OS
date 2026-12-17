#!/usr/bin/env python3
"""KB Shield Windows PC / Server Defense Agent (Security Event Log + Windows Firewall)."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import subprocess
import time
from typing import Any

import httpx
import psutil


def _get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def query_recent_windows_security_events(since_record_id: int) -> list[dict[str, Any]]:
    """Read Windows Security Event IDs 4625/4648/4740 via PowerShell Get-WinEvent."""
    ps_script = (
        f"$filter = @{{LogName='Security'; ID=4625,4648,4740}}; "
        f"Get-WinEvent -FilterHashtable $filter -MaxEvents 25 -ErrorAction SilentlyContinue | "
        f"Where-Object {{ $_.RecordId -gt {int(since_record_id)} }} | "
        f"Select-Object RecordId, Id, TimeCreated, Message | ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        raw = (res.stdout or "").strip()
        if not raw:
            return []
        data = json.loads(raw)
        if isinstance(data, dict):
            return [data]
        return data if isinstance(data, list) else []
    except Exception:
        return []


def parse_windows_event_to_telemetry(
    win_evt: dict[str, Any], hostname: str, tags: list[str]
) -> dict[str, Any] | None:
    event_id = int(win_evt.get("Id", 0))
    msg = str(win_evt.get("Message", ""))

    # Extract IPv4 address from Windows Security event text
    import re

    ip_match = re.search(r"(?:Source Network Address|Quellnetzwerkadresse)\s*:\s*(\d{1,3}(?:\.\d{1,3}){3})", msg)
    if not ip_match:
        ip_match = re.search(r"\b((?:\d{1,3}\.){3}\d{1,3})\b", msg)
    if not ip_match:
        return None
    src_ip = ip_match.group(1)
    if src_ip in {"127.0.0.1", "0.0.0.0"}:
        return None

    user_match = re.search(r"(?:Account Name|Kontoname)\s*:\s*([^\r\n\t]+)", msg)
    username = user_match.group(1).strip() if user_match else None

    event_type = "win_failed_logon_4625"
    if event_id == 4648:
        event_type = "win_explicit_creds_4648"
    elif event_id == 4740:
        event_type = "rdp_failed_login"

    return {
        "source_ip": src_ip,
        "target_host": hostname,
        "target_port": 3389,
        "protocol": "tcp",
        "event_type": event_type,
        "sensor": "kb-windows-agent",
        "username": username,
        "host_tags": tags,
        "payload": f"Windows Security EventID={event_id}: {msg[:350]}",
        "confidence": 0.9,
    }


class WindowsAgent:
    def __init__(self, core_url: str, token: str, tags: list[str], enforce: bool) -> None:
        self.core_url = core_url.rstrip("/")
        self.token = token
        self.hostname = socket.gethostname()
        self.agent_id = f"windows-{self.hostname}"
        self.tags = tags
        self.enforce = enforce
        self.applied_blocks: set[str] = set()
        self._last_record_id = 0

    def _headers(self) -> dict[str, str]:
        return {"X-KB-Token": self.token} if self.token else {}

    def _apply_winfw_block(self, target: str) -> None:
        net = ipaddress.ip_network(target, strict=False)
        if net.is_loopback:
            return
        rule_name = f"KBShield_Block_{str(net).replace('/', '_')}"
        if self.enforce:
            subprocess.run(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={rule_name}",
                    "dir=in",
                    "action=block",
                    f"remoteip={target}",
                    "enable=yes",
                ],
                capture_output=True,
                check=False,
            )
        self.applied_blocks.add(target)

    def _remove_winfw_block(self, target: str) -> None:
        rule_name = f"KBShield_Block_{target.replace('/', '_')}"
        if self.enforce:
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                capture_output=True,
                check=False,
            )
        self.applied_blocks.discard(target)

    def _sync_blocklist(self, client: httpx.Client) -> None:
        try:
            resp = client.get(f"{self.core_url}/api/fleet/blocklist", headers=self._headers(), timeout=4.0)
            if resp.status_code != 200:
                return
            desired = {
                item["target"]
                for item in resp.json().get("targets", [])
                if item.get("scope") in {"ip", "subnet", "tarpit_route"}
            }
        except Exception:
            return

        for t in desired - self.applied_blocks:
            try:
                self._apply_winfw_block(t)
            except ValueError:
                pass
        for t in self.applied_blocks - desired:
            self._remove_winfw_block(t)

    def _poll_events(self, client: httpx.Client) -> None:
        events = query_recent_windows_security_events(self._last_record_id)
        for ev in sorted(events, key=lambda x: int(x.get("RecordId", 0))):
            rid = int(ev.get("RecordId", 0))
            if rid > self._last_record_id:
                self._last_record_id = rid
            telemetry = parse_windows_event_to_telemetry(ev, self.hostname, self.tags)
            if telemetry is not None:
                try:
                    client.post(f"{self.core_url}/api/events", json=telemetry, headers=self._headers(), timeout=3.0)
                except Exception:
                    pass

    def _send_heartbeat(self, client: httpx.Client) -> None:
        payload = {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "os_type": "windows",
            "ip_address": _get_local_ip(),
            "tags": self.tags,
            "enforcement_mode": "enforce" if self.enforce else "simulation",
            "active_local_bans": len(self.applied_blocks),
            "cpu_percent": psutil.cpu_percent(interval=None),
            "memory_percent": psutil.virtual_memory().percent,
            "version": "1.0.0",
        }
        try:
            client.post(f"{self.core_url}/api/agents/heartbeat", json=payload, headers=self._headers(), timeout=3.0)
        except Exception:
            pass

    def run_forever(self, interval: float = 4.0) -> None:
        with httpx.Client(trust_env=False) as client:
            last_hb = 0.0
            while True:
                self._poll_events(client)
                self._sync_blocklist(client)
                now = time.monotonic()
                if now - last_hb >= 15.0:
                    self._send_heartbeat(client)
                    last_hb = now
                time.sleep(interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="KB Shield Windows Host Defense Agent")
    parser.add_argument("--core-url", default=os.environ.get("KB_CORE_URL", "http://127.0.0.1:8443"))
    parser.add_argument("--token", default=os.environ.get("KB_AGENT_TOKEN", ""))
    parser.add_argument("--tags", default=os.environ.get("KB_HOST_TAGS", "windows-workstation"))
    parser.add_argument("--enforce", action="store_true", default=os.environ.get("KB_ENFORCEMENT_MODE", "simulation") == "enforce")
    args = parser.parse_args()

    agent = WindowsAgent(
        core_url=args.core_url,
        token=args.token,
        tags=[t.strip() for t in args.tags.split(",") if t.strip()],
        enforce=args.enforce,
    )
    agent.run_forever()


if __name__ == "__main__":
    main()
