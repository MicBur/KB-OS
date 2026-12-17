#!/usr/bin/env python3
"""KB Shield Linux & K3s Node Agent (log tailing, heartbeats, nftables fleet enforcement)."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import psutil

_SSH_FAIL_RE = re.compile(
    r"(?:Failed password for (?:invalid user )?(\S+)|Invalid user (\S+)) from (\d{1,3}(?:\.\d{1,3}){3})",
    re.I,
)
_NGINX_ERR_RE = re.compile(
    r"client:\s*(\d{1,3}(?:\.\d{1,3}){3}).*?(?:limiting requests|directory index|access forbidden|modsecurity)",
    re.I,
)
_HTTP_PROBE_RE = re.compile(
    r'^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[.*?\]\s+"(?:GET|POST|HEAD)\s+([^"\s]+).*?"\s+(400|401|403|404|444)',
    re.I,
)
_SUSP_PATH_RE = re.compile(r"(?i)(?:/\.env|/wp-login\.php|/phpmyadmin|\.\./\.\.|union\+select|jndi:)")


def parse_linux_log_line(line: str, hostname: str, tags: list[str]) -> dict[str, Any] | None:
    m_ssh = _SSH_FAIL_RE.search(line)
    if m_ssh:
        user = m_ssh.group(1) or m_ssh.group(2) or "unknown"
        return {
            "source_ip": m_ssh.group(3),
            "target_host": hostname,
            "target_port": 22,
            "protocol": "tcp",
            "event_type": "ssh_failed_login",
            "sensor": "kb-linux-agent",
            "username": user,
            "host_tags": tags,
            "payload": line.strip()[:512],
            "confidence": 0.9,
        }

    m_http = _HTTP_PROBE_RE.search(line)
    if m_http and _SUSP_PATH_RE.search(m_http.group(2)):
        return {
            "source_ip": m_http.group(1),
            "target_host": hostname,
            "target_port": 443,
            "protocol": "tcp",
            "event_type": "web_secret_scan",
            "sensor": "kb-linux-agent",
            "host_tags": tags,
            "payload": line.strip()[:512],
            "confidence": 0.85,
        }

    m_ngx = _NGINX_ERR_RE.search(line)
    if m_ngx:
        return {
            "source_ip": m_ngx.group(1),
            "target_host": hostname,
            "target_port": 443,
            "protocol": "tcp",
            "event_type": "web_rce_probe",
            "sensor": "kb-linux-agent",
            "host_tags": tags,
            "payload": line.strip()[:512],
            "confidence": 0.8,
        }
    return None


def _get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


class LinuxAgent:
    def __init__(
        self,
        core_url: str,
        token: str,
        os_type: str,
        tags: list[str],
        log_paths: list[Path],
        enforce: bool,
    ) -> None:
        self.core_url = core_url.rstrip("/")
        self.token = token
        self.hostname = socket.gethostname()
        self.agent_id = f"{os_type}-{self.hostname}"
        self.os_type = os_type
        self.tags = tags
        self.log_paths = log_paths
        self.enforce = enforce
        self.applied_blocks: set[str] = set()
        self._offsets: dict[Path, tuple[int, int]] = {}  # path -> (inode, offset)

    def _headers(self) -> dict[str, str]:
        return {"X-KB-Token": self.token} if self.token else {}

    def _ensure_nft_table(self) -> None:
        if not self.enforce or self.os_type == "kbos" or not shutil.which("nft"):
            return
        cmds = [
            ["nft", "add", "table", "inet", "kb_agent"],
            ["nft", "add", "set", "inet", "kb_agent", "block_v4", "{ type ipv4_addr; flags interval,timeout; }"],
            ["nft", "add", "chain", "inet", "kb_agent", "input", "{ type filter hook input priority -10; policy accept; }"],
            ["nft", "flush", "chain", "inet", "kb_agent", "input"],
            ["nft", "add", "rule", "inet", "kb_agent", "input", "ip", "saddr", "@block_v4", "counter", "drop"],
        ]
        for c in cmds:
            subprocess.run(c, capture_output=True, text=True, check=False)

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

        to_add = desired - self.applied_blocks
        to_remove = self.applied_blocks - desired

        for target in to_add:
            try:
                net = ipaddress.ip_network(target, strict=False)
                if net.version != 4 or net.is_loopback:
                    continue
                if self.enforce and self.os_type != "kbos" and shutil.which("nft"):
                    subprocess.run(
                        ["nft", "add", "element", "inet", "kb_agent", "block_v4", f"{{ {target} timeout 3600s }}"],
                        capture_output=True,
                        check=False,
                    )
                self.applied_blocks.add(target)
            except ValueError:
                continue

        for target in to_remove:
            if self.enforce and self.os_type != "kbos" and shutil.which("nft"):
                subprocess.run(
                    ["nft", "delete", "element", "inet", "kb_agent", "block_v4", f"{{ {target} }}"],
                    capture_output=True,
                    check=False,
                )
            self.applied_blocks.discard(target)

    def _poll_logs(self, client: httpx.Client) -> None:
        for path in self.log_paths:
            if not path.exists():
                continue
            try:
                st = path.stat()
                prev_inode, prev_offset = self._offsets.get(path, (st.st_ino, st.st_size))
                if st.st_ino != prev_inode or st.st_size < prev_offset:
                    prev_offset = 0
                if st.st_size == prev_offset:
                    self._offsets[path] = (st.st_ino, prev_offset)
                    continue
                with path.open("r", encoding="utf-8", errors="replace") as f:
                    f.seek(prev_offset)
                    lines = f.readlines()
                    new_offset = f.tell()
                self._offsets[path] = (st.st_ino, new_offset)
                for line in lines:
                    evt = parse_linux_log_line(line, self.hostname, self.tags)
                    if evt is not None:
                        client.post(
                            f"{self.core_url}/api/events",
                            json=evt,
                            headers=self._headers(),
                            timeout=3.0,
                        )
            except Exception:
                continue

    def _send_heartbeat(self, client: httpx.Client) -> None:
        payload = {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "os_type": self.os_type,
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

    def run_forever(self, interval: float = 3.0) -> None:
        self._ensure_nft_table()
        with httpx.Client(trust_env=False) as client:
            last_hb = 0.0
            while True:
                self._poll_logs(client)
                self._sync_blocklist(client)
                now = time.monotonic()
                if now - last_hb >= 15.0:
                    self._send_heartbeat(client)
                    last_hb = now
                time.sleep(interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="KB Shield Linux / K3s Defense Agent")
    parser.add_argument("--core-url", default=os.environ.get("KB_CORE_URL", "http://127.0.0.1:8443"))
    parser.add_argument("--token", default=os.environ.get("KB_AGENT_TOKEN", ""))
    parser.add_argument("--os-type", default=os.environ.get("KB_OS_TYPE", "linux"), choices=["kbos", "linux", "k3s-node"])
    parser.add_argument("--tags", default=os.environ.get("KB_HOST_TAGS", "linux-server"))
    parser.add_argument("--logs", default=os.environ.get("KB_LOG_PATHS", "/var/log/auth.log,/var/log/nginx/access.log"))
    parser.add_argument("--enforce", action="store_true", default=os.environ.get("KB_ENFORCEMENT_MODE", "simulation") == "enforce")
    args = parser.parse_args()

    agent = LinuxAgent(
        core_url=args.core_url,
        token=args.token,
        os_type=args.os_type,
        tags=[t.strip() for t in args.tags.split(",") if t.strip()],
        log_paths=[Path(p.strip()) for p in args.logs.split(",") if p.strip()],
        enforce=args.enforce,
    )
    agent.run_forever()


if __name__ == "__main__":
    main()
