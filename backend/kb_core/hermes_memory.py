"""File-based, Git-versionable Hermes Memory Vault & Hot-Reloading Markdown Playbook Engine."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from .vector_store import LocalVectorStore


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


class HermesSkillPlaybook(BaseModel):
    id: str
    title: str
    description: str
    event_types: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    base_ttl_seconds: int = 3600
    escalate_multiplier: int = 4
    ot_safe: bool = True
    edl_export: bool = True
    checklist_de: list[str] = Field(default_factory=list)
    file_path: str
    raw_markdown: str


class HermesSkillCreateIn(BaseModel):
    id: str = Field(min_length=2, max_length=64, pattern="^[a-z0-9_-]+$")
    title: str = Field(min_length=3, max_length=120)
    description: str = Field(min_length=3, max_length=300)
    event_types: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    base_ttl_seconds: int = Field(default=3600, ge=60, le=604800)
    edl_export: bool = True
    checklist_de: list[str] = Field(default_factory=list)


class HermesThreatMemoryEntry(BaseModel):
    id: str
    title: str
    tags: list[str] = Field(default_factory=list)
    created_at: str
    content: str
    source_ip: str = ""
    hit_count: int = 1
    last_seen: str = ""
    mitre_techniques: list[str] = Field(default_factory=list)
    payload_hashes: list[str] = Field(default_factory=list)
    edl_active: bool = True


_DEFAULT_SITE_PROFILE = """# Standort- & Schutzprofil (Hermes Context)

- **Organisation:** Enterprise / KRITIS SOC (KB Shield Sensor)
- **KI-Richtlinie:** Strikter Zero-AI-Betrieb (`KB_AI_MODE=none`) – alle Entscheidungen sind 100 % deterministisch, lokal, dateibasiert und revisionssicher.
- **Architektur:** Passiver Out-of-Band-Deception- & Korrelations-Sensor mit Switch-SPAN/NetFlow-Empfang und EDL-Threat-Feed (`/api/feeds/edl.txt`) für die bestehende 44-Gbit/s-Perimeter-Firewall.
- **OT/SCADA-Schutzregel:** Systeme mit Tags `ot-critical`, `scada`, `plc`, `ics` werden niemals automatisch isoliert oder modifiziert.
"""

_DEFAULT_SKILLS: list[dict[str, Any]] = [
    {
        "filename": "deception_honeypot.md",
        "frontmatter": {
            "id": "deception_honeypot",
            "title": "Deception & Tarpit Sofort-Abwehr",
            "description": "Jeder Zugriff auf eigene SSH-Tarpits oder Fake-Web-Portale ist 100 % feindlich (0 % Fehlalarme).",
            "event_types": ["honeypot_ssh_tarpit", "honeypot_http_probe", "honeypot_port_decoy"],
            "mitre_techniques": ["T1595", "T1190", "T1046"],
            "base_ttl_seconds": 7200,
            "escalate_multiplier": 4,
            "ot_safe": True,
            "edl_export": True,
            "checklist_de": [
                "Angreifer-IP im Tarpit ausbremsen und in lokalen EDL-Feed für die 44-Gbit/s-Firewall aufnehmen.",
                "Bei Wiederholungstäter (Hermes Hit >= 2) Sperrzeit automatisch vervierfachen.",
                "ISP-Abuse-Entwurf bei wiederkehrenden Scans dokumentieren.",
            ],
        },
        "body": "# Playbook: Deception & Tarpit\n\nLegitime Mitarbeiter und Kunden kennen diese Köder-Ports nicht. Jeder Treffer führt sofort zu einer zeitlich begrenzten EDL-/Kernel-Sperre.\n",
    },
    {
        "filename": "ot_modbus_canary.md",
        "frontmatter": {
            "id": "ot_modbus_canary",
            "title": "KRITIS OT/Modbus Canary Alarm",
            "description": "Früherkennung von unautorisiertem Scanning auf industriellen Ports (502/5020/2404).",
            "event_types": ["honeypot_ics_decoy"],
            "mitre_techniques": ["T0846", "T1046"],
            "base_ttl_seconds": 86400,
            "escalate_multiplier": 4,
            "ot_safe": True,
            "edl_export": True,
            "checklist_de": [
                "SOFORT prüfen, welche Quelle auf Modbus/ICS-Köder zugegriffen hat.",
                "Keine automatische Host-Isolation in OT-Netzen durchführen (manuelle Vor-Ort-Prüfung!).",
                "NIS-2 / BSI-Erheblichkeit (§ 32 BSIG) bewerten und Berichtsentwurf exportieren.",
            ],
        },
        "body": "# Playbook: OT / SCADA Canary\n\nStrenger Passiv-Schutz: Alarmiert sofort und blockt externe Scanner am IT-Perimeter, ohne je in reale Leittechnik einzugreifen.\n",
    },
    {
        "filename": "brute_force_escalation.md",
        "frontmatter": {
            "id": "brute_force_escalation",
            "title": "SSH / RDP / Windows Brute-Force Abwehr",
            "description": "Korrelierte Abwehr von Passwort-Ratereien und Explicit-Credential-Versuchen.",
            "event_types": ["ssh_failed_login", "rdp_failed_login", "win_failed_logon_4625", "win_explicit_creds_4648"],
            "mitre_techniques": ["T1110.001", "T1021.001"],
            "base_ttl_seconds": 3600,
            "escalate_multiplier": 4,
            "ot_safe": True,
            "edl_export": True,
            "checklist_de": [
                "Externe Quell-IP per nftables/EDL zeitlich begrenzt aussperren.",
                "Bei Windows-Event 4625/4648 betroffenes Benutzerkonto im Active Directory auf Kompromittierung prüfen.",
                "Feste Admin-IP-Freigaben (nftables admin_v4 / kb-admin-ip) für SSH & Cockpit verifizieren.",
            ],
        },
        "body": "# Playbook: Brute-Force & Credential Access\n\nKombiniert `sshd`-Fehlversuche, RDP und Windows Security Event ID 4625/4648.\n",
    },
    {
        "filename": "web_exploit_shield.md",
        "frontmatter": {
            "id": "web_exploit_shield",
            "title": "Web-Exploit, SQLi & Path-Traversal Abwehr",
            "description": "Erkennt SQL-Injection, RCE/Log4Shell, .env-Scans und Path-Traversal über Reverse-Proxy & Honeypot.",
            "event_types": ["web_sqli", "web_path_traversal", "web_rce_probe", "web_secret_scan"],
            "mitre_techniques": ["T1190", "T1083", "T1552"],
            "base_ttl_seconds": 7200,
            "escalate_multiplier": 4,
            "ot_safe": True,
            "edl_export": True,
            "checklist_de": [
                "Quell-IP am Perimeter über 44-Gbit/s-Firewall-EDL sperren.",
                "Betroffenen Web-Endpunkt auf offene CVEs und exponierte .env-/Config-Dateien prüfen.",
            ],
        },
        "body": "# Playbook: Web-Exploit-Schutz\n\nDeterministische Signaturprüfung ohne Cloud-KI.\n",
    },
    {
        "filename": "powershell_lateral_movement.md",
        "frontmatter": {
            "id": "powershell_lateral_movement",
            "title": "PowerShell Obfuskation & Lateral Movement",
            "description": "Erkennt Base64-kodierte PowerShell-Befehle und SMB-Ausbreitungsversuche auf Windows/LAN-Hosts.",
            "event_types": ["suspicious_powershell", "lateral_movement_smb"],
            "mitre_techniques": ["T1059.001", "T1027", "T1021.002"],
            "base_ttl_seconds": 7200,
            "escalate_multiplier": 4,
            "ot_safe": True,
            "edl_export": True,
            "checklist_de": [
                "Dekodierten PowerShell-Befehl im Vorfalls-Dossier prüfen.",
                "Human-in-the-Loop Freigabe für Host-Quarantäne im Cockpit bewerten.",
                "Endpoint-Scan auf dem betroffenen Windows-Host durchführen.",
            ],
        },
        "body": "# Playbook: PowerShell & Lateral Movement\n\nHohe Kritikalität – Host-Quarantäne erfordert explizite SysAdmin-Freigabe.\n",
    },
    {
        "filename": "flow_portscan_anomaly.md",
        "frontmatter": {
            "id": "flow_portscan_anomaly",
            "title": "44G NetFlow / Suricata Portscan & Anomalie",
            "description": "Erkennt Port-Sweeps und verdächtige Flows aus Switch-NetFlow-/Suricata-SPAN-Daten.",
            "event_types": ["port_scan", "netflow_port_sweep", "suricata_alert"],
            "mitre_techniques": ["T1046", "T1595.001"],
            "base_ttl_seconds": 3600,
            "escalate_multiplier": 3,
            "ot_safe": True,
            "edl_export": True,
            "checklist_de": [
                "Gescannte Zielports und internes Quell-/Ziel-Subnetz in NetFlow-Daten prüfen.",
                "Externe Scanner automatisch in den Firewall-EDL-Feed aufnehmen.",
            ],
        },
        "body": "# Playbook: NetFlow & SPAN-DPI Korrelation\n\nErmöglicht 44-Gbit/s-Überwachung über Switch-Metadaten statt Inline-Engpass.\n",
    },
]


def _parse_skill_markdown(path: Path) -> HermesSkillPlaybook | None:
    raw = path.read_text(encoding="utf-8")
    meta: dict[str, Any] = {}
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        if len(parts) >= 3:
            meta = yaml.safe_load(parts[1]) or {}
    skill_id = str(meta.get("id") or path.stem)
    return HermesSkillPlaybook(
        id=skill_id,
        title=str(meta.get("title") or skill_id),
        description=str(meta.get("description") or ""),
        event_types=[str(x) for x in (meta.get("event_types") or [])],
        mitre_techniques=[str(x) for x in (meta.get("mitre_techniques") or [])],
        base_ttl_seconds=int(meta.get("base_ttl_seconds") or 3600),
        escalate_multiplier=int(meta.get("escalate_multiplier") or 4),
        ot_safe=bool(meta.get("ot_safe", True)),
        edl_export=bool(meta.get("edl_export", True)),
        checklist_de=[str(x) for x in (meta.get("checklist_de") or [])],
        file_path=str(path),
        raw_markdown=raw,
    )


def _render_skill_markdown(frontmatter: dict[str, Any], body: str) -> str:
    yaml_block = yaml.safe_dump(frontmatter, sort_keys=False, allow_unicode=True).strip()
    return f"---\n{yaml_block}\n---\n\n{body.strip()}\n"


class HermesMemoryVault:
    """Transparent Markdown/JSON Hermes Memory integrated with KB Shield Vector DB."""

    def __init__(
        self, root_dir: Path, vector_store: LocalVectorStore | None = None
    ) -> None:
        self.root_dir = root_dir
        self.skills_dir = root_dir / "skills"
        self.memory_dir = root_dir / "memory"
        self.profile_path = root_dir / "site_profile.md"
        self.vector_store = vector_store
        self._skill_mtimes: dict[Path, int] = {}
        self._skills: dict[str, HermesSkillPlaybook] = {}
        self._seed_defaults()
        self.reload_skills(force=True)
        self._index_all_memories()

    def _seed_defaults(self) -> None:
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.skills_dir.mkdir(parents=True, exist_ok=True)
        self.memory_dir.mkdir(parents=True, exist_ok=True)
        if not self.profile_path.exists():
            self.profile_path.write_text(_DEFAULT_SITE_PROFILE, encoding="utf-8")
        if not any(self.skills_dir.glob("*.md")):
            for item in _DEFAULT_SKILLS:
                p = self.skills_dir / item["filename"]
                p.write_text(
                    _render_skill_markdown(item["frontmatter"], item["body"]),
                    encoding="utf-8",
                )

    def reload_skills(self, force: bool = False) -> list[HermesSkillPlaybook]:
        """Hot-reload Markdown playbooks whenever any local .md file changes (soul.md rule)."""
        current_files = sorted(self.skills_dir.glob("*.md"))
        changed = force or set(current_files) != set(self._skill_mtimes.keys())
        if not changed:
            for p in current_files:
                if p.stat().st_mtime_ns != self._skill_mtimes.get(p):
                    changed = True
                    break
        if not changed:
            return list(self._skills.values())

        loaded: dict[str, HermesSkillPlaybook] = {}
        new_mtimes: dict[Path, int] = {}
        for p in current_files:
            try:
                new_mtimes[p] = p.stat().st_mtime_ns
                skill = _parse_skill_markdown(p)
                if skill is not None:
                    loaded[skill.id] = skill
                    if self.vector_store is not None:
                        self.vector_store.upsert(
                            doc_id=f"skill:{skill.id}",
                            kind="hermes_skill",
                            title=skill.title,
                            text=f"{skill.description} {' '.join(skill.event_types)} {' '.join(skill.checklist_de)}",
                            metadata={"skill_id": skill.id, "mitre": skill.mitre_techniques},
                        )
            except Exception:
                continue

        self._skill_mtimes = new_mtimes
        self._skills = loaded
        return list(self._skills.values())

    def list_skills(self) -> list[HermesSkillPlaybook]:
        return self.reload_skills(force=False)

    def save_skill(self, payload: HermesSkillCreateIn) -> HermesSkillPlaybook:
        safe_id = re.sub(r"[^a-z0-9_-]", "", payload.id.lower())
        path = self.skills_dir / f"{safe_id}.md"
        fm = {
            "id": safe_id,
            "title": payload.title,
            "description": payload.description,
            "event_types": payload.event_types,
            "mitre_techniques": payload.mitre_techniques,
            "base_ttl_seconds": payload.base_ttl_seconds,
            "escalate_multiplier": 4,
            "ot_safe": True,
            "edl_export": payload.edl_export,
            "checklist_de": payload.checklist_de,
        }
        body = f"# Playbook: {payload.title}\n\n{payload.description}\n"
        path.write_text(_render_skill_markdown(fm, body), encoding="utf-8")
        self.reload_skills(force=True)
        return self._skills[safe_id]

    def match_skills(self, event_types: list[str]) -> list[HermesSkillPlaybook]:
        self.reload_skills(force=False)
        ev_set = set(event_types)
        return [
            sk
            for sk in self._skills.values()
            if any(et in ev_set for et in sk.event_types)
        ]

    @staticmethod
    def _memory_filename_for_ip(source_ip: str) -> str:
        safe = re.sub(r"[^a-zA-Z0-9_-]", "_", source_ip)
        return f"attacker_{safe}.json"

    def get_memory_for_source(self, source_ip: str) -> HermesThreatMemoryEntry | None:
        path = self.memory_dir / self._memory_filename_for_ip(source_ip)
        if not path.exists():
            return None
        try:
            return HermesThreatMemoryEntry.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def record_incident_memory(
        self,
        source_ip: str,
        target_host: str,
        event_types: list[str],
        mitre_techniques: list[str],
        payload_samples: list[str],
        severity: str,
        threat_score: int,
    ) -> HermesThreatMemoryEntry:
        """Persist or update transparent Hermes JSON memory for a hostile source IP."""
        path = self.memory_dir / self._memory_filename_for_ip(source_ip)
        now = _utc_now_iso()
        hashes = [
            hashlib.sha256(p.encode("utf-8", errors="ignore")).hexdigest()[:16]
            for p in payload_samples
            if p
        ]

        existing = self.get_memory_for_source(source_ip)
        if existing is None:
            tags = list(dict.fromkeys(["kb-shield", severity, *event_types[:4]]))
            entry = HermesThreatMemoryEntry(
                id=f"attacker_{re.sub(r'[^a-zA-Z0-9_-]', '_', source_ip)}",
                title=f"Angreifer-Gedächtnis: {source_ip}",
                tags=tags,
                created_at=now,
                last_seen=now,
                source_ip=source_ip,
                hit_count=1,
                mitre_techniques=list(dict.fromkeys(mitre_techniques)),
                payload_hashes=list(dict.fromkeys(hashes))[:20],
                edl_active=threat_score >= 65,
                content=(
                    f"Quelle {source_ip} erstmals erfasst am {now} auf {target_host}. "
                    f"Muster: {', '.join(event_types)}. Schweregrad: {severity.upper()} (Score {threat_score}/100)."
                ),
            )
        else:
            new_hits = existing.hit_count + 1
            merged_tags = list(
                dict.fromkeys(
                    [*existing.tags, "repeat_offender" if new_hits >= 2 else severity, *event_types[:4]]
                )
            )
            merged_mitre = list(dict.fromkeys([*existing.mitre_techniques, *mitre_techniques]))
            merged_hashes = list(dict.fromkeys([*existing.payload_hashes, *hashes]))[:30]
            entry = existing.model_copy(
                update={
                    "tags": merged_tags,
                    "hit_count": new_hits,
                    "last_seen": now,
                    "mitre_techniques": merged_mitre,
                    "payload_hashes": merged_hashes,
                    "edl_active": existing.edl_active or threat_score >= 65,
                    "content": (
                        f"Wiederholungstäter {source_ip} ({new_hits}x erfasst, zuletzt {now} auf {target_host}). "
                        f"Kategorien: {', '.join(merged_tags)}. MITRE: {', '.join(merged_mitre)}."
                    ),
                }
            )

        path.write_text(entry.model_dump_json(indent=2), encoding="utf-8")
        if self.vector_store is not None:
            self.vector_store.upsert(
                doc_id=f"memory:{entry.id}",
                kind="hermes_memory",
                title=entry.title,
                text=f"{entry.content} {' '.join(entry.tags)} {' '.join(payload_samples[:3])}",
                metadata={
                    "source_ip": source_ip,
                    "hit_count": entry.hit_count,
                    "mitre": entry.mitre_techniques,
                },
            )
        return entry

    def list_memories(self, limit: int = 100) -> list[HermesThreatMemoryEntry]:
        entries: list[HermesThreatMemoryEntry] = []
        for p in self.memory_dir.glob("*.json"):
            try:
                entries.append(
                    HermesThreatMemoryEntry.model_validate_json(p.read_text(encoding="utf-8"))
                )
            except Exception:
                continue
        entries.sort(key=lambda e: e.last_seen or e.created_at, reverse=True)
        return entries[:limit]

    def _index_all_memories(self) -> None:
        if self.vector_store is None:
            return
        for entry in self.list_memories(limit=500):
            self.vector_store.upsert(
                doc_id=f"memory:{entry.id}",
                kind="hermes_memory",
                title=entry.title,
                text=f"{entry.content} {' '.join(entry.tags)}",
                metadata={"source_ip": entry.source_ip, "hit_count": entry.hit_count},
            )

    def recommended_ttl_for_source(
        self, source_ip: str, event_types: list[str], max_ttl: int
    ) -> tuple[int, int]:
        """Compute deterministic escalating TTL based on Hermes Memory hit count & matched skill."""
        matched = self.match_skills(event_types)
        base_ttl = max((s.base_ttl_seconds for s in matched), default=3600)
        mult = max((s.escalate_multiplier for s in matched), default=4)
        mem = self.get_memory_for_source(source_ip)
        hits = mem.hit_count if mem else 1
        if hits <= 1:
            return min(base_ttl, max_ttl), hits
        escalated = base_ttl * (mult ** min(hits - 1, 3))
        return min(escalated, max_ttl), hits
