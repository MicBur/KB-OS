"""44-Gbps scaling telemetry ingestion: NetFlow v5 UDP collector & Suricata EVE-JSON parser."""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from pydantic import BaseModel, Field

from .models import TelemetryEventIn

logger = logging.getLogger("kb.flow")


class FlowRecordIn(BaseModel):
    src_ip: str = Field(min_length=1, max_length=64)
    dst_ip: str = Field(min_length=1, max_length=64)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(default="tcp", max_length=16)
    packets: int = Field(default=1, ge=1)
    bytes_count: int = Field(default=64, ge=0)
    tcp_flags: int = Field(default=2, ge=0, le=255)


class SuricataAlertIn(BaseModel):
    src_ip: str = Field(min_length=1, max_length=64)
    dest_ip: str = Field(min_length=1, max_length=64)
    dest_port: int | None = Field(default=None, ge=0, le=65535)
    proto: str = Field(default="TCP", max_length=16)
    app_proto: str | None = Field(default=None, max_length=32)
    signature: str = Field(min_length=1, max_length=256)
    category: str = Field(default="Network Anomaly", max_length=128)
    severity: int = Field(default=2, ge=1, le=4)
    payload_printable: str = Field(default="", max_length=4096)


def parse_netflow_v5_packet(packet: bytes) -> list[FlowRecordIn]:
    """Decode Cisco/Switch NetFlow v5 UDP binary datagrams into FlowRecordIn objects."""
    if len(packet) < 24:
        return []
    version, count = struct.unpack("!HH", packet[:4])
    if version != 5 or count <= 0:
        return []

    records: list[FlowRecordIn] = []
    offset = 24
    record_size = 48
    for _ in range(min(count, 30)):
        if offset + record_size > len(packet):
            break
        rec = packet[offset : offset + record_size]
        offset += record_size
        src_ip = socket.inet_ntoa(rec[0:4])
        dst_ip = socket.inet_ntoa(rec[4:8])
        d_pkts, d_octets = struct.unpack("!II", rec[16:24])
        _src_port, dst_port = struct.unpack("!HH", rec[32:36])
        tcp_flags = rec[37]
        proto_num = rec[38]
        proto_name = {6: "tcp", 17: "udp", 1: "icmp"}.get(proto_num, str(proto_num))
        records.append(
            FlowRecordIn(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=proto_name,
                packets=max(1, d_pkts),
                bytes_count=d_octets,
                tcp_flags=tcp_flags,
            )
        )
    return records


def suricata_alert_to_telemetry(alert: SuricataAlertIn) -> TelemetryEventIn:
    """Convert Suricata SPAN/Mirror EVE-JSON alert into KB Shield TelemetryEventIn."""
    sig_low = alert.signature.lower()
    app = (alert.app_proto or "").lower()

    event_type = "suricata_alert"
    host_tags: list[str] = ["span-dpi"]
    if "modbus" in sig_low or "iec" in sig_low or app in {"modbus", "enip", "dnp3"}:
        event_type = "honeypot_ics_decoy"
        host_tags.append("ot-critical")
    elif "sql" in sig_low:
        event_type = "web_sqli"
    elif "ssh" in sig_low and "brute" in sig_low:
        event_type = "ssh_failed_login"
    elif "scan" in sig_low:
        event_type = "port_scan"
    elif "smb" in sig_low:
        event_type = "lateral_movement_smb"

    confidence = {1: 0.96, 2: 0.88, 3: 0.72, 4: 0.55}.get(alert.severity, 0.75)
    return TelemetryEventIn(
        source_ip=alert.src_ip,
        target_host=alert.dest_ip,
        target_port=alert.dest_port,
        protocol=alert.proto.lower(),
        event_type=event_type,
        sensor=f"suricata-span:{alert.app_proto or alert.proto.lower()}",
        host_tags=host_tags,
        payload=f"[{alert.category}] {alert.signature} | {alert.payload_printable[:350]}",
        confidence=confidence,
        timestamp=datetime.now(timezone.utc),
    )


class FlowAnomalyDetector:
    """Detects port sweeps and volumetric bursts from 44-Gbps NetFlow/sFlow metadata."""

    def __init__(self, port_sweep_threshold: int = 8) -> None:
        self.port_sweep_threshold = port_sweep_threshold
        self._seen_ports: dict[str, set[int]] = defaultdict(set)
        self._alerted: set[str] = set()

    def process_flow(self, flow: FlowRecordIn) -> TelemetryEventIn | None:
        ports = self._seen_ports[flow.src_ip]
        ports.add(flow.dst_port)
        if len(ports) >= self.port_sweep_threshold and flow.src_ip not in self._alerted:
            self._alerted.add(flow.src_ip)
            return TelemetryEventIn(
                source_ip=flow.src_ip,
                target_host=flow.dst_ip,
                target_port=flow.dst_port,
                protocol=flow.protocol,
                event_type="netflow_port_sweep",
                sensor="netflow-44g-collector",
                payload=(
                    f"NetFlow Port-Sweep erkannt: {len(ports)} Zielports ({sorted(ports)[:10]}) "
                    f"mit {flow.packets} Paketen"
                ),
                confidence=0.90,
            )
        return None


class _NetFlowUDPProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        detector: FlowAnomalyDetector,
        on_event: Callable[[TelemetryEventIn], Awaitable[Any]],
    ) -> None:
        self.detector = detector
        self.on_event = on_event

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        for flow in parse_netflow_v5_packet(data):
            evt = self.detector.process_flow(flow)
            if evt is not None:
                asyncio.create_task(self.on_event(evt))


class NetFlowReceiver:
    """Async UDP NetFlow v5 collector listening for core switch flow exports."""

    def __init__(
        self,
        host: str,
        port: int,
        on_event: Callable[[TelemetryEventIn], Awaitable[Any]],
    ) -> None:
        self.host = host
        self.port = port
        self.on_event = on_event
        self.detector = FlowAnomalyDetector()
        self._transport: asyncio.DatagramTransport | None = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _NetFlowUDPProtocol(self.detector, self.on_event),
            local_addr=(self.host, self.port),
        )
        self._transport = transport  # type: ignore[assignment]
        logger.info("NetFlow UDP collector listening on %s:%s", self.host, self.port)

    def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
