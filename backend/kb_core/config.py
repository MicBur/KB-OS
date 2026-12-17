"""Configuration management for KB Shield OS (Zero-AI deterministic default + optional Gemini)."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal


EnforcementMode = Literal["simulation", "enforce"]
AiMode = Literal["none", "local_heuristic", "gemini"]


def _env(name: str, default: str = "") -> str:
    val = os.environ.get(name)
    return val if val is not None else default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "")
    if not raw:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_list(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name, "")
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _resolve_ai_mode() -> AiMode:
    raw = _env("KB_AI_MODE", "").strip().lower()
    if raw in {"none", "off", "disabled", "zero-ai"}:
        return "none"
    if raw == "local_heuristic":
        return "local_heuristic"
    if raw == "gemini":
        return "gemini"
    # Honor strict company zero-AI philosophy by default unless explicitly activated.
    return "none"


@dataclass(slots=True)
class KBSettings:
    """Runtime settings for the KB Shield appliance and SOAR backend."""

    db_path: Path = field(default_factory=lambda: Path(_env("KB_DB_PATH", "data/kbshield.db")))
    hermes_dir: Path = field(
        default_factory=lambda: Path(_env("KB_HERMES_DIR", "data/hermes-memory"))
    )
    frontend_dist_dir: Path = field(
        default_factory=lambda: Path(_env("KB_FRONTEND_DIST", "frontend/dist"))
    )
    listen_host: str = field(default_factory=lambda: _env("KB_HOST", "0.0.0.0"))
    listen_port: int = field(default_factory=lambda: int(_env("KB_PORT", "8443")))
    syslog_enabled: bool = field(
        default_factory=lambda: _env_bool("KB_SYSLOG_ENABLED", False)
    )
    syslog_host: str = field(default_factory=lambda: _env("KB_SYSLOG_HOST", "0.0.0.0"))
    syslog_port: int = field(default_factory=lambda: int(_env("KB_SYSLOG_PORT", "5514")))
    netflow_enabled: bool = field(
        default_factory=lambda: _env_bool("KB_NETFLOW_ENABLED", False)
    )
    netflow_host: str = field(default_factory=lambda: _env("KB_NETFLOW_HOST", "0.0.0.0"))
    netflow_port: int = field(default_factory=lambda: int(_env("KB_NETFLOW_PORT", "2055")))
    enforcement_mode: EnforcementMode = field(
        default_factory=lambda: (
            "enforce"
            if _env("KB_ENFORCEMENT_MODE", "simulation").strip().lower() == "enforce"
            else "simulation"
        )
    )
    ai_mode: AiMode = field(default_factory=_resolve_ai_mode)
    auto_contain: bool = field(default_factory=lambda: _env_bool("KB_AUTO_CONTAIN", True))
    auto_block_ttl_seconds: int = field(
        default_factory=lambda: int(_env("KB_AUTO_BLOCK_TTL", "3600"))
    )
    max_auto_block_ttl_seconds: int = field(
        default_factory=lambda: int(_env("KB_MAX_AUTO_TTL", "604800"))
    )
    xdp_interface: str = field(default_factory=lambda: _env("KB_XDP_IFACE", ""))
    admin_token: str = field(
        default_factory=lambda: _env("KB_ADMIN_TOKEN", "") or secrets.token_urlsafe(24)
    )
    agent_token: str = field(
        default_factory=lambda: _env("KB_AGENT_TOKEN", "") or secrets.token_urlsafe(24)
    )
    require_auth: bool = field(
        default_factory=lambda: _env_bool("KB_REQUIRE_AUTH", False)
    )
    gemini_api_key: str = field(
        default_factory=lambda: os.environ.get("GEMINI_API_KEY")
        or os.environ.get("GOOGLE_API_KEY")
        or ""
    )
    gemini_triage_model: str = field(
        default_factory=lambda: _env("KB_GEMINI_TRIAGE_MODEL", "gemini-4-hydrogen")
    )
    gemini_forensic_model: str = field(
        default_factory=lambda: _env("KB_GEMINI_FORENSIC_MODEL", "gemini-4-carbon")
    )
    gemini_auto_analyze_threshold: int = field(
        default_factory=lambda: int(_env("KB_GEMINI_THRESHOLD", "65"))
    )
    ot_protected_tags: list[str] = field(
        default_factory=lambda: _env_list(
            "KB_OT_TAGS",
            ["ot-critical", "scada", "plc", "ics", "leittechnik"],
        )
    )
    protected_cidrs: list[str] = field(
        default_factory=lambda: _env_list(
            "KB_PROTECTED_CIDRS",
            [
                "127.0.0.0/8",
                "::1/128",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
            ],
        )
    )
    admin_allowed_cidrs: list[str] = field(
        default_factory=lambda: _env_list(
            "KB_ADMIN_ALLOWED_CIDRS",
            [
                "127.0.0.1/32",
                "::1/128",
                "192.168.0.24/32",
            ],
        )
    )
    organization_name: str = field(
        default_factory=lambda: _env("KB_ORG_NAME", "Enterprise SOC (KB Shield OS)")
    )
    correlation_window_seconds: int = field(
        default_factory=lambda: int(_env("KB_CORRELATION_WINDOW", "300"))
    )
    tarpit_ssh_port: int = field(
        default_factory=lambda: int(_env("KB_TARPIT_SSH_PORT", "2222"))
    )
    honeypot_http_port: int = field(
        default_factory=lambda: int(_env("KB_HONEYPOT_HTTP_PORT", "8088"))
    )

    def ensure_paths(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.hermes_dir.mkdir(parents=True, exist_ok=True)
