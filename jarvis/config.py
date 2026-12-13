"""Settings, loaded from jarvis.toml with safe defaults.

Every safety setting defaults to the strict choice. Loosening one has to
be written down in the config file, so it is visible and reviewable.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

DEFAULT_CONFIG_NAME = "jarvis.toml"


@dataclass
class ScopeSettings:
    require_security_policy: bool = True
    allow_archived: bool = False
    allow_forks: bool = False
    # Repos you have confirmed are out of scope, or asked not to be scanned.
    denylist: list[str] = field(default_factory=list)


@dataclass
class SandboxSettings:
    # "docker", "podman", or "auto" (first one found). There is no "host"
    # option: scanners never run directly on your machine.
    runtime: str = "auto"
    image: str = "jarvis-scanner:latest"
    memory: str = "4g"
    cpus: str = "2"
    timeout_seconds: int = 1800
    # The dependency audit downloads OSV's database (lockfiles only are
    # visible to that container, never your source) and reuses it offline
    # until it is this old.
    # Scanner containers run at the same time (each within the limits
    # above). 1 runs them one after another.
    parallel: int = 2
    osv_db_max_age_hours: int = 24


@dataclass
class AISettings:
    # Only used by `jarvis audit --ai-fix`, which is off unless you pass it.
    model: str = "claude-sonnet-5-5"
    api_url: str = "https://api.anthropic.com/v1/messages"
    max_findings: int = 10      # excerpts sent per run, worst findings first
    context_lines: int = 30     # lines shown above and below each finding
    timeout_seconds: int = 120


@dataclass
class ReviewSettings:
    # Independent AI review of findings (analyst, then challenger). Off
    # unless you pass --review or set enabled = true, so a scan never uses
    # your Claude quota by surprise.
    enabled: bool = False
    # none | claude_code (your own subscription, via the claude CLI) |
    # local (an OpenAI-compatible server on localhost) | manual (review
    # packs for an interactive session) | anthropic_api (paid, also needs
    # allow_paid_api = true and ANTHROPIC_API_KEY).
    provider: str = "none"
    model: str = ""                  # empty: Claude Code's own default
    batch_size: int = 3              # findings per call
    max_findings: int = 25           # reviewed per run, most important first
    max_chars: int = 120_000         # prompt text budget per run
    context_chars: int = 6000        # context shown per finding
    timeout_seconds: int = 300
    local_base_url: str = "http://127.0.0.1:11434/v1"
    local_model: str = "qwen2.5-coder:14b"
    api_model: str = "claude-sonnet-5-5"
    allow_paid_api: bool = False


PROVIDERS = ("none", "claude_code", "local", "manual", "anthropic_api")


@dataclass
class Settings:
    workdir: Path = Path("work")
    # Defaults are in the user's own folders (see jarvis.paths).
    engagements_file: Path | None = None
    audit_log: Path | None = None
    osv_db_dir: Path | None = None
    memory_db: Path | None = None
    scope: ScopeSettings = field(default_factory=ScopeSettings)
    sandbox: SandboxSettings = field(default_factory=SandboxSettings)
    ai: AISettings = field(default_factory=AISettings)
    review: ReviewSettings = field(default_factory=ReviewSettings)

    def engagements_path(self) -> Path:
        from jarvis import paths
        return self.engagements_file or paths.config_dir() / "engagements.toml"

    def audit_log_path(self) -> Path:
        from jarvis import paths
        return self.audit_log or paths.state_dir() / "audit-log.jsonl"

    def memory_path(self) -> Path:
        from jarvis import paths
        return self.memory_db or paths.state_dir() / "memory.sqlite3"

    def osv_db_path(self) -> Path:
        from jarvis import paths
        return self.osv_db_dir or paths.cache_dir() / "osv-db"


def _apply(target, values: dict, section: str) -> None:
    known = {f.name for f in fields(target)}
    for key, value in values.items():
        if key not in known:
            raise ValueError(f"unknown setting [{section}] {key}")
        setattr(target, key, value)


def load(path: Path | None = None) -> Settings:
    """Load settings from `path`, else ./jarvis.toml, else the user config
    folder's jarvis.toml (see `jarvis init`)."""
    from jarvis import paths
    settings = Settings()
    if path is None:
        for candidate in (Path(DEFAULT_CONFIG_NAME),
                          paths.config_dir() / DEFAULT_CONFIG_NAME):
            if candidate.exists():
                path = candidate
                break
        else:
            return settings
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))

    if "workdir" in data:
        settings.workdir = Path(data.pop("workdir"))
    for key in ("engagements_file", "audit_log", "osv_db_dir", "memory_db"):
        if key in data:
            setattr(settings, key, Path(data.pop(key)).expanduser())
    _apply(settings.scope, data.pop("scope", {}), "scope")
    _apply(settings.sandbox, data.pop("sandbox", {}), "sandbox")
    _apply(settings.ai, data.pop("ai", {}), "ai")
    _apply(settings.review, data.pop("review", {}), "review")
    if data:
        raise ValueError(f"unknown settings: {', '.join(sorted(data))}")

    if settings.sandbox.runtime not in {"auto", "docker", "podman"}:
        raise ValueError("[sandbox] runtime must be auto, docker or podman")
    if settings.review.provider not in PROVIDERS:
        raise ValueError("[review] provider must be one of " + ", ".join(PROVIDERS))
    settings.scope.denylist = [r.lower() for r in settings.scope.denylist]
    return settings
