#!/usr/bin/env python3
"""Userspace controller for KB Shield eBPF/XDP kernel map updates via bpftool."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

PIN_DIR = Path(os.environ.get("KB_BPF_PIN_DIR", "/sys/fs/bpf/kb"))
XDP_OBJ = Path(os.environ.get("KB_XDP_OBJ", "/opt/kbshield/kernel/xdp/kb_xdp.o"))


def _ipv4_to_hex_bytes(ip_str: str) -> list[str]:
    addr = ipaddress.IPv4Address(ip_str)
    packed = socket.inet_aton(str(addr))
    return [f"0x{b:02x}" for b in packed]


def _u64_to_hex_bytes(val: int) -> list[str]:
    raw = struct.pack("<Q", val)
    return [f"0x{b:02x}" for b in raw]


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def cmd_attach(iface: str) -> int:
    if not shutil.which("bpftool") or not shutil.which("ip"):
        print("bpftool or iproute2 not found", file=sys.stderr)
        return 1
    if not XDP_OBJ.exists():
        print(f"XDP object missing: {XDP_OBJ}", file=sys.stderr)
        return 1

    PIN_DIR.mkdir(parents=True, exist_ok=True)
    prog_pin = PIN_DIR / "prog"
    if not prog_pin.exists():
        res = _run(
            [
                "bpftool",
                "prog",
                "load",
                str(XDP_OBJ),
                str(prog_pin),
                "pinmaps",
                str(PIN_DIR),
            ]
        )
        if res.returncode != 0:
            print(res.stderr.strip(), file=sys.stderr)
            return res.returncode

    # Try native XDP first, then generic SKB XDP for maximum NIC compatibility.
    for mode in ("xdp", "xdpgeneric"):
        res = _run(["ip", "link", "set", "dev", iface, mode, "pinned", str(prog_pin)])
        if res.returncode == 0:
            print(f"Attached KB Shield XDP ({mode}) on {iface}")
            return 0
    print(f"Failed to attach XDP on {iface}", file=sys.stderr)
    return 1


def cmd_detach(iface: str) -> int:
    for mode in ("xdp", "xdpgeneric", "xdpoffload"):
        _run(["ip", "link", "set", "dev", iface, mode, "off"])
    print(f"Detached XDP from {iface}")
    return 0


def cmd_ban(ip_str: str, ttl_seconds: int = 3600) -> int:
    key = _ipv4_to_hex_bytes(ip_str)
    expiry = int(time.time()) + max(1, ttl_seconds)
    val = _u64_to_hex_bytes(expiry)
    map_path = PIN_DIR / "blocked_ipv4_map"
    if not map_path.exists():
        print("blocked_ipv4_map not pinned; skipping XDP map update")
        return 0
    res = _run(["bpftool", "map", "update", "pinned", str(map_path), "key", *key, "value", *val])
    return res.returncode


def cmd_unban(ip_str: str) -> int:
    key = _ipv4_to_hex_bytes(ip_str)
    map_path = PIN_DIR / "blocked_ipv4_map"
    if not map_path.exists():
        return 0
    res = _run(["bpftool", "map", "delete", "pinned", str(map_path), "key", *key])
    return res.returncode


def cmd_allow(ip_str: str) -> int:
    key = _ipv4_to_hex_bytes(ip_str)
    map_path = PIN_DIR / "allow_ipv4_map"
    if not map_path.exists():
        return 0
    res = _run(["bpftool", "map", "update", "pinned", str(map_path), "key", *key, "value", "0x01"])
    return res.returncode


def cmd_stats() -> int:
    map_path = PIN_DIR / "stats_map"
    if not map_path.exists():
        print(json.dumps({"attached": False}))
        return 0
    res = _run(["bpftool", "-j", "map", "dump", "pinned", str(map_path)])
    print(res.stdout or res.stderr)
    return res.returncode


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: kb-xdp-ctl <attach|detach|ban|unban|allow|stats> [args...]")
        return 2
    sub = argv[1]
    if sub == "attach" and len(argv) == 3:
        return cmd_attach(argv[2])
    if sub == "detach" and len(argv) == 3:
        return cmd_detach(argv[2])
    if sub == "ban" and len(argv) >= 3:
        ttl = int(argv[3]) if len(argv) >= 4 else 3600
        return cmd_ban(argv[2], ttl)
    if sub == "unban" and len(argv) == 3:
        return cmd_unban(argv[2])
    if sub == "allow" and len(argv) == 3:
        return cmd_allow(argv[2])
    if sub == "stats":
        return cmd_stats()
    print("Invalid arguments", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
