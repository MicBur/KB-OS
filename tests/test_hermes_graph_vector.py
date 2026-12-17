"""Tests for Zero-AI Hermes Memory, Neo4j-style Threat Graph, Local Vector DB, EDL & 44G NetFlow/Suricata."""

from __future__ import annotations

import socket
import struct
from pathlib import Path

from fastapi.testclient import TestClient

from kb_core.app import create_app
from kb_core.config import KBSettings
from kb_core.flow_ingest import FlowAnomalyDetector, FlowRecordIn, parse_netflow_v5_packet
from kb_core.hermes_memory import HermesSkillCreateIn
from kb_core.models import TelemetryEventIn


def _build_netflow_v5_sample(src_ip: str, dst_ip: str, dst_ports: list[int]) -> bytes:
    header = struct.pack("!HHIIIIBBH", 5, len(dst_ports), 1000, 1700000000, 0, 1, 0, 0, 0)
    records = bytearray()
    for port in dst_ports:
        rec = bytearray(48)
        rec[0:4] = socket.inet_aton(src_ip)
        rec[4:8] = socket.inet_aton(dst_ip)
        struct.pack_into("!II", rec, 16, 1, 64)
        struct.pack_into("!HH", rec, 32, 44444, port)
        rec[37] = 2  # SYN
        rec[38] = 6  # TCP
        records.extend(rec)
    return header + bytes(records)


def test_netflow_v5_parser_and_sweep_detection():
    pkt = _build_netflow_v5_sample("203.0.113.50", "10.0.1.20", [21, 22, 23, 80, 443, 445, 3389, 8080])
    flows = parse_netflow_v5_packet(pkt)
    assert len(flows) == 8

    detector = FlowAnomalyDetector(port_sweep_threshold=8)
    triggered = [detector.process_flow(f) for f in flows]
    alerts = [a for a in triggered if a is not None]
    assert len(alerts) == 1
    assert alerts[0].event_type == "netflow_port_sweep"
    assert alerts[0].source_ip == "203.0.113.50"


def test_zero_ai_hermes_vector_graph_and_edl(tmp_path: Path):
    cfg = KBSettings(
        db_path=tmp_path / "kb.db",
        hermes_dir=tmp_path / "hermes",
        enforcement_mode="simulation",
        ai_mode="none",  # Explicit Zero-AI company philosophy
        require_auth=False,
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        # 1. Verify Zero-AI health status
        health = client.get("/api/health").json()
        assert health["os"] == "KB Shield OS"
        assert health["ai_mode"] == "none"

        # 2. First attacker hits HTTP honeypot with SQLi payload
        r1 = client.post(
            "/api/events",
            json={
                "source_ip": "198.51.100.11",
                "target_host": "dmz-web-01",
                "target_port": 8088,
                "event_type": "web_sqli",
                "sensor": "kb-honeypot-http",
                "username": "portal_admin",
                "payload": "POST /scada-login user=admin' UNION SELECT password FROM users--",
            },
        )
        assert r1.status_code == 200
        inc1 = r1.json()["incident"]
        assert inc1["analysis"]["provider"] == "hermes_deterministic"
        assert inc1["analysis"]["model"] == "kb-hermes-graph-vector-v1"
        assert "web_exploit_shield" in inc1["matched_skills"]

        # 3. Second distinct IP uses the EXACT SAME payload & username -> Graph + Vector DB must link them!
        r2 = client.post(
            "/api/events",
            json={
                "source_ip": "203.0.113.88",
                "target_host": "dmz-web-01",
                "target_port": 8088,
                "event_type": "web_sqli",
                "sensor": "kb-honeypot-http",
                "username": "portal_admin",
                "payload": "POST /scada-login user=admin' UNION SELECT password FROM users--",
            },
        )
        assert r2.status_code == 200
        inc2 = r2.json()["incident"]
        assert "198.51.100.11" in inc2["graph_peer_ips"]
        assert len(inc2["vector_similar"]) >= 1
        assert inc2["vector_similar"][0]["score"] >= 0.7

        # 4. Verify Vector Search endpoint finds the SQLi / scada incident fast
        vec_res = client.get("/api/vector/search", params={"q": "UNION SELECT scada-login"}).json()
        assert vec_res["count"] >= 1

        # 5. Verify Graph Subgraph & Shared Campaigns
        sub = client.get("/api/graph/subgraph").json()
        assert len(sub["nodes"]) >= 4
        assert len(sub["shared_campaigns"]) >= 1

        # 6. Verify Enterprise Firewall EDL plain-text feed includes both blocked IPs
        edl_txt = client.get("/api/feeds/edl.txt").text
        assert "198.51.100.11" in edl_txt
        assert "203.0.113.88" in edl_txt
        edl_json = client.get("/api/feeds/edl.json").json()
        assert edl_json["count"] >= 2

        # 7. Verify Suricata EVE-JSON alert ingestion for SPAN/Mirror traffic (e.g. Modbus)
        r_suri = client.post(
            "/api/ingest/suricata-eve",
            json={
                "src_ip": "198.51.100.99",
                "dest_ip": "10.99.0.10",
                "dest_port": 502,
                "proto": "TCP",
                "app_proto": "modbus",
                "signature": "ET SCADA Modbus Illegal Function Scan",
                "category": "Potentially Bad Traffic",
                "severity": 1,
            },
        )
        assert r_suri.status_code == 200
        assert r_suri.json()["incident"]["severity"] == "critical"

        # 8. Verify Hermes Markdown Skill creation & hot-reload
        r_sk = client.post(
            "/api/hermes/skills",
            json={
                "id": "custom_rdp_trap",
                "title": "Custom RDP Trap",
                "description": "Sofort-Sperre bei RDP-Tarpit",
                "event_types": ["rdp_failed_login"],
                "mitre_techniques": ["T1021.001"],
                "base_ttl_seconds": 14400,
                "edl_export": True,
                "checklist_de": ["AD Konto prüfen"],
            },
        )
        assert r_sk.status_code == 200
        skills = client.get("/api/hermes/skills").json()
        assert any(s["id"] == "custom_rdp_trap" for s in skills)
        memories = client.get("/api/hermes/memory").json()
        assert len(memories) >= 2
