"""Asyncio Deception & Tarpit Server (SSH Tarpit, HTTP Admin/SCADA Honeypot, Port Decoys)."""

from __future__ import annotations

import asyncio
import logging
import os
import random
import re
import socket
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger("kb.tarpit")

_SQLI_RE = re.compile(r"(?i)(?:union\s+select|or\s+1\s*=\s*1|sleep\s*\(|information_schema)")
_TRAVERSAL_RE = re.compile(r"(?i)(?:\.\./\.\./|/etc/passwd|/etc/shadow|win\.ini)")
_RCE_RE = re.compile(r"(?i)(?:\$\{jndi:|cmd\.exe|/bin/sh|bash\s+-i|curl\s+http|wget\s+http)")
_SECRET_RE = re.compile(r"(?i)(?:/\.env|/wp-login\.php|/phpmyadmin|/actuator/env|/\.git)")


@dataclass(slots=True)
class TarpitConfig:
    core_url: str = field(
        default_factory=lambda: os.environ.get("KB_CORE_URL", "http://127.0.0.1:8443")
    )
    agent_token: str = field(
        default_factory=lambda: os.environ.get("KB_AGENT_TOKEN", "")
    )
    host_name: str = field(
        default_factory=lambda: os.environ.get("KB_HOSTNAME", socket.gethostname())
    )
    bind_host: str = field(
        default_factory=lambda: os.environ.get("KB_TARPIT_BIND", "0.0.0.0")
    )
    ssh_port: int = field(
        default_factory=lambda: int(os.environ.get("KB_TARPIT_SSH_PORT", "2222"))
    )
    ssh_delay_seconds: float = field(
        default_factory=lambda: float(os.environ.get("KB_TARPIT_SSH_DELAY", "4.0"))
    )
    ssh_max_clients: int = 256
    http_port: int = field(
        default_factory=lambda: int(os.environ.get("KB_HONEYPOT_HTTP_PORT", "8088"))
    )
    decoy_ports: list[int] = field(default_factory=lambda: [2323, 5020])


class DeceptionServer:
    """Runs SSH tarpit, HTTP honeypot, and ICS/Telnet port decoys in a single event loop."""

    def __init__(self, config: TarpitConfig) -> None:
        self.config = config
        self._servers: list[asyncio.AbstractServer] = []
        self._active_ssh_clients = 0
        self._http_client: httpx.AsyncClient | None = None
        self.trapped_peers: dict[str, float] = {}

    async def _emit_event(self, payload: dict[str, Any]) -> None:
        if self._http_client is None:
            return
        headers = {}
        if self.config.agent_token:
            headers["X-KB-Token"] = self.config.agent_token
        try:
            await self._http_client.post(
                f"{self.config.core_url.rstrip('/')}/api/events",
                json=payload,
                headers=headers,
                timeout=3.0,
            )
        except Exception as exc:
            logger.debug("Could not push deception event to core (%s): %s", self.config.core_url, exc)

    async def _handle_ssh_tarpit(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        src_ip = peer[0] if peer else "0.0.0.0"
        src_port = peer[1] if peer and len(peer) > 1 else 0

        if self._active_ssh_clients >= self.config.ssh_max_clients:
            writer.close()
            return

        self._active_ssh_clients += 1
        started = asyncio.get_running_loop().time()
        self.trapped_peers[src_ip] = started
        bytes_sent = 0
        initial_probe = b""

        try:
            # Read optional quick banner sent by scanner without blocking forever.
            try:
                initial_probe = await asyncio.wait_for(reader.read(128), timeout=0.4)
            except asyncio.TimeoutError:
                pass

            probe_text = initial_probe.decode("utf-8", errors="replace").strip()
            asyncio.create_task(self._emit_event(
                {
                    "source_ip": src_ip,
                    "target_host": self.config.host_name,
                    "target_port": self.config.ssh_port,
                    "protocol": "tcp",
                    "event_type": "honeypot_ssh_tarpit",
                    "sensor": "kb-tarpit-ssh",
                    "payload": f"SSH-Tarpit gefangen (src_port={src_port}, banner={probe_text[:120]})",
                    "confidence": 1.0,
                }
            ))

            # RFC 4253 Section 4.2 allows arbitrary lines before "SSH-2.0-...".
            # Keep bots tied up indefinitely at tiny bandwidth cost.
            while True:
                line = (
                    f"X-KB-PreAuth-Banner-{random.randint(100000, 999999):x}\r\n".encode(
                        "ascii"
                    )
                )
                writer.write(line)
                await writer.drain()
                bytes_sent += len(line)
                await asyncio.sleep(self.config.ssh_delay_seconds)
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, OSError):
            pass
        finally:
            held_for = round(asyncio.get_running_loop().time() - started, 2)
            self._active_ssh_clients = max(0, self._active_ssh_clients - 1)
            self.trapped_peers.pop(src_ip, None)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            logger.info("SSH tarpit released %s after %.2fs (%d bytes)", src_ip, held_for, bytes_sent)

    async def _handle_http_honeypot(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        src_ip = peer[0] if peer else "0.0.0.0"

        try:
            raw = await asyncio.wait_for(reader.read(4096), timeout=3.0)
            req_text = raw.decode("utf-8", errors="replace")
            first_line = req_text.splitlines()[0] if req_text else "GET / HTTP/1.1"
            parts = first_line.split(" ")
            method = parts[0] if len(parts) > 0 else "GET"
            path = parts[1] if len(parts) > 1 else "/"

            event_type = "honeypot_http_probe"
            if _RCE_RE.search(req_text):
                event_type = "web_rce_probe"
            elif _SQLI_RE.search(req_text):
                event_type = "web_sqli"
            elif _TRAVERSAL_RE.search(req_text):
                event_type = "web_path_traversal"
            elif _SECRET_RE.search(path):
                event_type = "web_secret_scan"

            asyncio.create_task(self._emit_event(
                {
                    "source_ip": src_ip,
                    "target_host": self.config.host_name,
                    "target_port": self.config.http_port,
                    "protocol": "tcp",
                    "event_type": event_type,
                    "sensor": "kb-honeypot-http",
                    "payload": f"{method} {path} | {req_text[:300]}",
                    "confidence": 0.98,
                }
            ))

            # Deceptive fake login / gateway prompt to attract automated credential probes.
            body = (
                "<!doctype html><html><head><title>Gateway Administration</title></head>"
                "<body><h2>System Gateway Login</h2>"
                "<form method='POST' action='/api/v1/auth'>"
                "<input name='user' placeholder='Username'/>"
                "<input name='password' type='password' placeholder='Password'/>"
                "<button type='submit'>Login</button></form></body></html>"
            )
            status_line = "HTTP/1.1 401 Unauthorized\r\n" if "auth" in path or "login" in path else "HTTP/1.1 200 OK\r\n"
            resp = (
                f"{status_line}"
                "Server: nginx/1.18.0\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(body.encode('utf-8'))}\r\n"
                "Connection: close\r\n\r\n"
                f"{body}"
            )
            writer.write(resp.encode("utf-8"))
            await writer.drain()
        except (asyncio.TimeoutError, ConnectionResetError, OSError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _make_decoy_handler(self, port: int):
        async def _handle_decoy(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            peer = writer.get_extra_info("peername")
            src_ip = peer[0] if peer else "0.0.0.0"
            is_ics = port in {502, 5020, 2404}
            try:
                data = b""
                try:
                    data = await asyncio.wait_for(reader.read(256), timeout=0.6)
                except asyncio.TimeoutError:
                    pass
                asyncio.create_task(self._emit_event(
                    {
                        "source_ip": src_ip,
                        "target_host": self.config.host_name,
                        "target_port": port,
                        "protocol": "tcp",
                        "event_type": "honeypot_ics_decoy" if is_ics else "honeypot_port_decoy",
                        "sensor": "kb-port-decoy",
                        "host_tags": ["ot-critical"] if is_ics else [],
                        "payload": f"Decoy connect on port {port} ({len(data)} bytes sent)",
                        "confidence": 1.0,
                    }
                ))
                if port == 2323:
                    writer.write(b"Telnet Gateway Ready\r\nlogin: ")
                    await writer.drain()
                    await asyncio.sleep(2.0)
            except OSError:
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        return _handle_decoy

    async def start(self) -> dict[str, int]:
        self._http_client = httpx.AsyncClient(trust_env=False)
        ports: dict[str, int] = {}

        ssh_srv = await asyncio.start_server(
            self._handle_ssh_tarpit, self.config.bind_host, self.config.ssh_port
        )
        self._servers.append(ssh_srv)
        ports["ssh_tarpit"] = ssh_srv.sockets[0].getsockname()[1]

        http_srv = await asyncio.start_server(
            self._handle_http_honeypot, self.config.bind_host, self.config.http_port
        )
        self._servers.append(http_srv)
        ports["http_honeypot"] = http_srv.sockets[0].getsockname()[1]

        for p in self.config.decoy_ports:
            decoy_srv = await asyncio.start_server(
                self._make_decoy_handler(p), self.config.bind_host, p
            )
            self._servers.append(decoy_srv)
            ports[f"decoy_{p}"] = decoy_srv.sockets[0].getsockname()[1]

        logger.info("Deception listeners active: %s", ports)
        return ports

    async def stop(self) -> None:
        for srv in self._servers:
            srv.close()
        for srv in self._servers:
            try:
                await srv.wait_closed()
            except Exception:
                pass
        self._servers.clear()
        if self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    srv = DeceptionServer(TarpitConfig())
    await srv.start()
    try:
        while True:
            await asyncio.sleep(3600)
    except asyncio.CancelledError:
        pass
    finally:
        await srv.stop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
