#!/usr/bin/env python3
"""Safe Home-Lab Attack Simulator (strictly restricted to RFC1918 / localhost lab targets)."""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
import time

import httpx


def validate_lab_target(host: str) -> str:
    """Resolve host and refuse any non-private / non-loopback target for safety."""
    resolved = socket.gethostbyname(host)
    ip_obj = ipaddress.ip_address(resolved)
    if not (ip_obj.is_private or ip_obj.is_loopback):
        raise ValueError(
            f"SAFETY BLOCK: '{host}' ({resolved}) is not a private LAN or loopback lab address!"
        )
    return resolved


def probe_ssh_tarpit(host: str, port: int, wait_seconds: float = 1.5) -> str:
    validate_lab_target(host)
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.settimeout(wait_seconds)
        sock.sendall(b"SSH-2.0-KBLabScanner_1.0\r\n")
        received = b""
        start = time.monotonic()
        try:
            while time.monotonic() - start < wait_seconds:
                chunk = sock.recv(512)
                if not chunk:
                    break
                received += chunk
        except socket.timeout:
            pass
    return f"SSH tarpit held connection and sent {len(received)} bytes: {received.decode('ascii', errors='replace').strip()!r}"


def probe_http_honeypot(host: str, port: int) -> list[str]:
    validate_lab_target(host)
    results: list[str] = []
    probes = [
        ("GET", "/.env"),
        ("GET", "/wp-login.php?user=admin' UNION SELECT 1,2--"),
        ("GET", "/../../etc/passwd"),
    ]
    with httpx.Client(base_url=f"http://{host}:{port}", timeout=4.0, trust_env=False) as client:
        for method, path in probes:
            r = client.request(method, path, headers={"User-Agent": "KBLabScanner/1.0"})
            results.append(f"{method} {path} -> HTTP {r.status_code}")
    return results


def probe_port_decoy(host: str, port: int) -> str:
    validate_lab_target(host)
    with socket.create_connection((host, port), timeout=3.0) as sock:
        sock.settimeout(1.0)
        sock.sendall(b"PROBE\r\n")
        try:
            banner = sock.recv(256)
        except socket.timeout:
            banner = b""
    return f"Decoy port {port} responded ({len(banner)} bytes)"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="KB Shield Safe Home-Lab Attack Simulator")
    parser.add_argument("--target", required=True, help="Private LAN IP or localhost of your KB Shield test box")
    parser.add_argument("--core-port", type=int, default=8443)
    parser.add_argument("--ssh-tarpit-port", type=int, default=2222)
    parser.add_argument("--http-honeypot-port", type=int, default=8088)
    parser.add_argument("--decoy-port", type=int, default=5020)
    args = parser.parse_args(argv)

    try:
        resolved = validate_lab_target(args.target)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    print(f"[LabSim] Validated lab target: {args.target} ({resolved})")
    print("[LabSim] 1. Probing SSH Tarpit...")
    print("  ->", probe_ssh_tarpit(args.target, args.ssh_tarpit_port))
    print("[LabSim] 2. Probing HTTP Deception Honeypot...")
    for line in probe_http_honeypot(args.target, args.http_honeypot_port):
        print("  ->", line)
    print("[LabSim] 3. Probing ICS/Port Decoy...")
    print("  ->", probe_port_decoy(args.target, args.decoy_port))
    print("[LabSim] 4. Triggering Kill-Chain + Prompt-Injection test via Core Lab API...")
    with httpx.Client(base_url=f"http://{args.target}:{args.core_port}", timeout=10.0, trust_env=False) as client:
        for scenario in ("killchain", "prompt_injection"):
            res = client.post("/api/lab/simulate", json={"scenario": scenario})
            print(f"  -> {scenario}: HTTP {res.status_code}")
    print("[LabSim] Done. Check the KB Shield Web Cockpit or tty1 TUI!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
