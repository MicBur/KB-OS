"""Zero-AI deterministic local Vector Database using Char-NGram + Token Hashing & SQLite."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import struct
import threading
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


VECTOR_DIM = 256
_TOKEN_RE = re.compile(r"[a-zA-Z0-9_.:/-]{2,}")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def compute_deterministic_vector(text: str, dim: int = VECTOR_DIM) -> list[float]:
    """Compute a deterministic, L2-normalized feature-hashed vector over tokens & char 3-5-grams.

    Requires zero neural models or external APIs (100% deterministic & Zero-AI compliant).
    """
    vec = [0.0] * dim
    normalized = text.lower().strip()
    if not normalized:
        return vec

    features: list[tuple[str, float]] = []
    tokens = _TOKEN_RE.findall(normalized)
    for tok in tokens[:256]:
        features.append((f"t:{tok}", 2.0))
        # Character 3-grams and 4-grams preserve fuzzy payload/obfuscation similarity
        if len(tok) >= 3:
            for n in (3, 4):
                if len(tok) >= n:
                    for i in range(0, min(len(tok) - n + 1, 32)):
                        features.append((f"g{n}:{tok[i:i+n]}", 1.0))

    # Also capture bigrams across normalized text for multi-word phrase similarity
    for i in range(len(tokens) - 1):
        if i >= 128:
            break
        features.append((f"bi:{tokens[i]}|{tokens[i+1]}", 1.5))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        h1, h2 = struct.unpack("<II", digest)
        idx = h1 % dim
        sign = 1.0 if (h2 & 1) == 0 else -1.0
        vec[idx] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        inv = 1.0 / norm
        vec = [v * inv for v in vec]
    return vec


def _pack_vector(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def _unpack_vector(blob: bytes) -> list[float]:
    count = len(blob) // 4
    return list(struct.unpack(f"<{count}f", blob))


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b))


class VectorSearchHit(BaseModel):
    doc_id: str
    kind: str
    title: str
    snippet: str
    score: float
    metadata: dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime


class LocalVectorStore:
    """Fast local SQLite-backed vector similarity index for incidents, payloads, and Hermes memory."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        self._conn = conn
        self._lock = lock
        self._init_table()

    def _init_table(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vector_entries (
                    doc_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    snippet TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    vector_blob BLOB NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vector_kind ON vector_entries(kind);"
            )

    def upsert(
        self,
        doc_id: str,
        kind: str,
        title: str,
        text: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        combined = f"{title} {text}"
        vec = compute_deterministic_vector(combined)
        blob = _pack_vector(vec)
        now_iso = _utc_now().isoformat()
        snippet = re.sub(r"\s+", " ", text).strip()[:280]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO vector_entries (
                    doc_id, kind, title, snippet, metadata_json, vector_blob, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_id) DO UPDATE SET
                    kind = excluded.kind,
                    title = excluded.title,
                    snippet = excluded.snippet,
                    metadata_json = excluded.metadata_json,
                    vector_blob = excluded.vector_blob,
                    updated_at = excluded.updated_at
                """,
                (
                    doc_id,
                    kind,
                    title[:180],
                    snippet,
                    json.dumps(metadata or {}, ensure_ascii=False),
                    blob,
                    now_iso,
                ),
            )

    def delete(self, doc_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM vector_entries WHERE doc_id = ?", (doc_id,))

    def count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM vector_entries").fetchone()[0])

    def search(
        self,
        query: str,
        top_k: int = 8,
        kind: str | None = None,
        min_score: float = 0.15,
        exclude_doc_id: str | None = None,
    ) -> list[VectorSearchHit]:
        q_vec = compute_deterministic_vector(query)
        with self._lock:
            if kind:
                rows = self._conn.execute(
                    "SELECT * FROM vector_entries WHERE kind = ?", (kind,)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM vector_entries").fetchall()

        hits: list[VectorSearchHit] = []
        for r in rows:
            if exclude_doc_id and r["doc_id"] == exclude_doc_id:
                continue
            d_vec = _unpack_vector(r["vector_blob"])
            score = cosine_similarity(q_vec, d_vec)
            if score >= min_score:
                hits.append(
                    VectorSearchHit(
                        doc_id=r["doc_id"],
                        kind=r["kind"],
                        title=r["title"],
                        snippet=r["snippet"],
                        score=round(float(score), 4),
                        metadata=json.loads(r["metadata_json"]),
                        updated_at=datetime.fromisoformat(r["updated_at"]),
                    )
                )

        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:top_k]
