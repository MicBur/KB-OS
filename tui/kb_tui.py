#!/usr/bin/env python3
"""KB Shield OS Local Appliance Console (tty1 / SSH Live NOC Monitor)."""

from __future__ import annotations

import os
import socket
import time
from typing import Any

import httpx
import psutil
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table


def _detect_lan_ips() -> list[str]:
    ips: list[str] = []
    for iface, addrs in psutil.net_if_addrs().items():
        if iface.startswith("lo"):
            continue
        for a in addrs:
            if a.family == socket.AF_INET and not a.address.startswith("127."):
                ips.append(f"{iface}: {a.address}")
    return ips or ["keine LAN-IP (Kabel prüfen)"]


def _build_layout(core_url: str, data: dict[str, Any]) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=5),
        Layout(name="body"),
        Layout(name="footer", size=3),
    )
    layout["body"].split_row(
        Layout(name="left", ratio=3),
        Layout(name="right", ratio=2),
    )

    health = data.get("health") or {}
    metrics = data.get("metrics") or {}
    incidents = data.get("incidents") or []
    blocks = data.get("blocks") or []
    agents = data.get("agents") or []

    ips_text = " | ".join(_detect_lan_ips())
    mode = str(health.get("enforcement_mode", "offline")).upper()
    ai_mode = str(health.get("ai_mode", "none")).lower()
    ai_label = "ZERO-AI (HERMES+GRAPH)" if ai_mode == "none" else ("GEMINI OPT-IN" if health.get("gemini_configured") else "LOKAL")
    port = os.environ.get("KB_PORT", "8443")

    header_txt = (
        f"[bold cyan]KB Shield Linux 1.0 (Zero-AI Edition)[/bold cyan]  |  "
        f"Host: [bold]{socket.gethostname()}[/bold]  |  Modus: [bold yellow]{mode}[/bold yellow]  |  Engine: [bold green]{ai_label}[/bold green]\n"
        f"LAN / SSH-Zugang: [bold white]{ips_text}[/bold white]   |   Cockpit: [bold cyan]http://<IP>:{port}[/bold cyan]  |  EDL: /api/feeds/edl.txt\n"
        f"Events: [bold]{metrics.get('total_events', 0)}[/bold]  •  Vorfälle: [bold red]{metrics.get('open_incidents', 0)}[/bold red]  •  "
        f"Sperren/EDL: [bold yellow]{metrics.get('active_blocks', 0)}[/bold yellow]  •  Graph: [bold cyan]{metrics.get('graph_nodes', 0)}K/{metrics.get('graph_edges', 0)}E[/bold cyan]  •  "
        f"Vektor: [bold magenta]{metrics.get('vector_entries', 0)}[/bold magenta]  •  CPU: {psutil.cpu_percent(interval=None):.0f}%"
    )
    layout["header"].update(Panel(header_txt, border_style="cyan"))

    inc_table = Table(title="Aktuelle Angriffe / Vorfälle", expand=True)
    inc_table.add_column("Schwere", width=10)
    inc_table.add_column("Quelle", width=16)
    inc_table.add_column("Ziel", width=18)
    inc_table.add_column("Score", width=6)
    inc_table.add_column("Beschreibung")
    for inc in incidents[:10]:
        sev = str(inc.get("severity", "low")).upper()
        color = "red" if sev in {"CRITICAL", "HIGH"} else ("yellow" if sev == "MEDIUM" else "green")
        inc_table.add_row(
            f"[{color}]{sev}[/{color}]",
            str(inc.get("source_ip", "-")),
            str(inc.get("target_host", "-")),
            str(inc.get("threat_score", 0)),
            str(inc.get("title", ""))[:58],
        )
    layout["left"].update(Panel(inc_table, border_style="blue"))

    right_table = Table(title="Aktive Sperren & Agenten", expand=True)
    right_table.add_column("Typ", width=8)
    right_table.add_column("Ziel / Host", width=18)
    right_table.add_column("Status / Info")
    for blk in blocks[:7]:
        right_table.add_row("[red]BAN[/red]", str(blk.get("target", "")), str(blk.get("scope", "")))
    for ag in agents[:5]:
        st = ag.get("status", "online")
        col = "green" if st == "online" else "red"
        right_table.add_row(
            f"[{col}]NODE[/{col}]",
            str(ag.get("hostname", "")),
            f"{ag.get('os_type')} ({ag.get('ip_address')})",
        )
    layout["right"].update(Panel(right_table, border_style="yellow"))

    footer_txt = (
        f"[dim]Core API: {core_url} | Admin-IP: sudo kb-admin-ip wizard | SSD-Installation: sudo kb-install | Ctrl+C[/dim]"
    )
    layout["footer"].update(Panel(footer_txt, border_style="dim"))
    return layout


def run_tui(core_url: str, refresh_seconds: float = 2.0) -> None:
    console = Console()
    with httpx.Client(timeout=2.0, trust_env=False) as client:
        with Live(_build_layout(core_url, {}), console=console, refresh_per_second=1, screen=True) as live:
            while True:
                snapshot: dict[str, Any] = {}
                try:
                    snapshot["health"] = client.get(f"{core_url}/api/health").json()
                    snapshot["metrics"] = client.get(f"{core_url}/api/metrics").json()
                    snapshot["incidents"] = client.get(f"{core_url}/api/incidents?limit=10").json()
                    snapshot["blocks"] = client.get(f"{core_url}/api/blocks?active_only=true&limit=10").json()
                    snapshot["agents"] = client.get(f"{core_url}/api/agents").json()
                except Exception:
                    snapshot = {}
                live.update(_build_layout(core_url, snapshot))
                time.sleep(refresh_seconds)


if __name__ == "__main__":
    url = os.environ.get("KB_CORE_URL", "http://127.0.0.1:8443").rstrip("/")
    try:
        run_tui(url)
    except KeyboardInterrupt:
        pass
