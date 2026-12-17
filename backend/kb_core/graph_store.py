"""Zero-AI Neo4j-style local Threat Knowledge Graph backed by SQLite."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class GraphNode(BaseModel):
    id: str
    node_type: str  # ip, host, user, port, technique, payload_hash, incident, skill, memory
    label: str
    properties: dict[str, Any] = Field(default_factory=dict)
    first_seen: str
    last_seen: str


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    rel_type: str  # ATTACKED, PROBED_PORT, USED_TECHNIQUE, SENT_PAYLOAD, TARGETED_USER, MATCHED_SKILL
    weight: int = 1
    properties: dict[str, Any] = Field(default_factory=dict)
    last_seen: str


class SubgraphResponse(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    shared_campaigns: list[dict[str, Any]] = Field(default_factory=list)


class ThreatGraphStore:
    """Deterministic Neo4j-like property graph for IOC correlation, pivoting, and blast-radius tracing."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        self._conn = conn
        self._lock = lock
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS graph_nodes (
                    id TEXT PRIMARY KEY,
                    node_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    properties_json TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_gnodes_type ON graph_nodes(node_type);

                CREATE TABLE IF NOT EXISTS graph_edges (
                    id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    target TEXT NOT NULL,
                    rel_type TEXT NOT NULL,
                    weight INTEGER NOT NULL,
                    properties_json TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_gedges_src ON graph_edges(source);
                CREATE INDEX IF NOT EXISTS idx_gedges_dst ON graph_edges(target);
                CREATE INDEX IF NOT EXISTS idx_gedges_rel ON graph_edges(rel_type);
                """
            )

    def upsert_node(
        self, node_id: str, node_type: str, label: str, properties: dict[str, Any] | None = None
    ) -> None:
        now = _utc_now_iso()
        props_json = json.dumps(properties or {}, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO graph_nodes (id, node_type, label, properties_json, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    label = excluded.label,
                    properties_json = excluded.properties_json,
                    last_seen = excluded.last_seen
                """,
                (node_id, node_type, label[:160], props_json, now, now),
            )

    def upsert_edge(
        self,
        source: str,
        target: str,
        rel_type: str,
        weight_delta: int = 1,
        properties: dict[str, Any] | None = None,
    ) -> None:
        edge_id = f"{source}--{rel_type}-->{target}"
        now = _utc_now_iso()
        props_json = json.dumps(properties or {}, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO graph_edges (id, source, target, rel_type, weight, properties_json, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    weight = graph_edges.weight + excluded.weight,
                    properties_json = excluded.properties_json,
                    last_seen = excluded.last_seen
                """,
                (edge_id, source, target, rel_type, weight_delta, props_json, now),
            )

    def record_attack_relations(
        self,
        *,
        incident_id: str,
        source_ip: str,
        target_host: str,
        target_port: int | None,
        username: str | None,
        mitre_techniques: list[str],
        payload_hash: str | None,
        skill_ids: list[str],
        threat_score: int,
    ) -> None:
        """Update property graph deterministically for a correlated event/incident."""
        ip_node = f"ip:{source_ip}"
        host_node = f"host:{target_host}"
        inc_node = f"inc:{incident_id}"

        self.upsert_node(ip_node, "ip", source_ip)
        self.upsert_node(host_node, "host", target_host)
        self.upsert_node(inc_node, "incident", incident_id, {"threat_score": threat_score})

        self.upsert_edge(ip_node, host_node, "ATTACKED", properties={"threat_score": threat_score})
        self.upsert_edge(ip_node, inc_node, "TRIGGERED")
        self.upsert_edge(inc_node, host_node, "TARGETS")

        if target_port is not None:
            port_node = f"port:{target_port}"
            self.upsert_node(port_node, "port", f"TCP/{target_port}")
            self.upsert_edge(ip_node, port_node, "PROBED_PORT")

        if username:
            user_node = f"user:{username.lower()}"
            self.upsert_node(user_node, "user", username.lower())
            self.upsert_edge(ip_node, user_node, "TARGETED_USER")

        for tech in mitre_techniques:
            t_node = f"tech:{tech}"
            self.upsert_node(t_node, "technique", tech)
            self.upsert_edge(ip_node, t_node, "USED_TECHNIQUE")

        if payload_hash:
            p_node = f"payload:{payload_hash}"
            self.upsert_node(p_node, "payload_hash", f"sha256:{payload_hash[:10]}")
            self.upsert_edge(ip_node, p_node, "SENT_PAYLOAD")

        for sid in skill_ids:
            s_node = f"skill:{sid}"
            self.upsert_node(s_node, "skill", sid)
            self.upsert_edge(inc_node, s_node, "MATCHED_SKILL")

    def find_related_ips_via_shared_iocs(self, source_ip: str) -> list[dict[str, Any]]:
        """2-hop Neo4j-style campaign pivot: find other IPs sharing payload_hash, user, or technique+host."""
        ip_node = f"ip:{source_ip}"
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT e2.source AS peer_ip_node,
                       e1.rel_type AS via_rel,
                       n.node_type AS via_type,
                       n.label AS via_label,
                       e2.weight AS peer_weight
                FROM graph_edges e1
                JOIN graph_nodes n ON n.id = e1.target
                JOIN graph_edges e2 ON e2.target = e1.target AND e2.rel_type = e1.rel_type
                WHERE e1.source = ?
                  AND e2.source != ?
                  AND e2.source LIKE 'ip:%'
                  AND n.node_type IN ('payload_hash', 'user', 'host')
                ORDER BY e2.weight DESC
                LIMIT 25
                """,
                (ip_node, ip_node),
            ).fetchall()

        pivots: list[dict[str, Any]] = []
        for r in rows:
            pivots.append(
                {
                    "peer_ip": str(r["peer_ip_node"]).removeprefix("ip:"),
                    "shared_relation": r["via_rel"],
                    "shared_node_type": r["via_type"],
                    "shared_indicator": r["via_label"],
                    "weight": r["peer_weight"],
                }
            )
        return pivots

    def get_shared_campaigns(self, limit: int = 15) -> list[dict[str, Any]]:
        """Detect clusters of distinct IPs connected to the same payload, user, or host."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT n.id AS ioc_id,
                       n.node_type AS ioc_type,
                       n.label AS ioc_label,
                       COUNT(DISTINCT e.source) AS ip_count,
                       GROUP_CONCAT(DISTINCT REPLACE(e.source, 'ip:', '')) AS ips
                FROM graph_edges e
                JOIN graph_nodes n ON n.id = e.target
                WHERE e.source LIKE 'ip:%'
                  AND n.node_type IN ('payload_hash', 'user', 'host', 'port')
                GROUP BY n.id
                HAVING ip_count >= 2
                ORDER BY ip_count DESC, n.last_seen DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "ioc_id": r["ioc_id"],
                "ioc_type": r["ioc_type"],
                "ioc_label": r["ioc_label"],
                "attacker_count": r["ip_count"],
                "attacker_ips": str(r["ips"]).split(",") if r["ips"] else [],
            }
            for r in rows
        ]

    def get_subgraph(
        self, center_node_id: str | None = None, depth: int = 2, max_nodes: int = 80
    ) -> SubgraphResponse:
        """Return a Neo4j-style node/edge neighborhood via deterministic BFS or recent active graph."""
        with self._lock:
            if center_node_id:
                visited: set[str] = {center_node_id}
                q: deque[tuple[str, int]] = deque([(center_node_id, 0)])
                while q and len(visited) < max_nodes:
                    curr, d = q.popleft()
                    if d >= depth:
                        continue
                    nbrs = self._conn.execute(
                        "SELECT source, target FROM graph_edges WHERE source = ? OR target = ? LIMIT 40",
                        (curr, curr),
                    ).fetchall()
                    for r in nbrs:
                        nxt = r["target"] if r["source"] == curr else r["source"]
                        if nxt not in visited:
                            visited.add(nxt)
                            q.append((nxt, d + 1))
                            if len(visited) >= max_nodes:
                                break
                placeholders = ",".join("?" for _ in visited)
                node_rows = self._conn.execute(
                    f"SELECT * FROM graph_nodes WHERE id IN ({placeholders})",
                    tuple(visited),
                ).fetchall()
                edge_rows = self._conn.execute(
                    f"SELECT * FROM graph_edges WHERE source IN ({placeholders}) AND target IN ({placeholders})",
                    (*visited, *visited),
                ).fetchall()
            else:
                node_rows = self._conn.execute(
                    "SELECT * FROM graph_nodes ORDER BY last_seen DESC LIMIT ?",
                    (max_nodes,),
                ).fetchall()
                node_ids = [r["id"] for r in node_rows]
                if node_ids:
                    placeholders = ",".join("?" for _ in node_ids)
                    edge_rows = self._conn.execute(
                        f"SELECT * FROM graph_edges WHERE source IN ({placeholders}) AND target IN ({placeholders})",
                        (*node_ids, *node_ids),
                    ).fetchall()
                else:
                    edge_rows = []

        nodes = [
            GraphNode(
                id=r["id"],
                node_type=r["node_type"],
                label=r["label"],
                properties=json.loads(r["properties_json"]),
                first_seen=r["first_seen"],
                last_seen=r["last_seen"],
            )
            for r in node_rows
        ]
        edges = [
            GraphEdge(
                id=r["id"],
                source=r["source"],
                target=r["target"],
                rel_type=r["rel_type"],
                weight=r["weight"],
                properties=json.loads(r["properties_json"]),
                last_seen=r["last_seen"],
            )
            for r in edge_rows
        ]
        return SubgraphResponse(
            nodes=nodes,
            edges=edges,
            shared_campaigns=self.get_shared_campaigns(),
        )
