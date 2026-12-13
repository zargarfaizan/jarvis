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


@dataclass
class AISettings:
    # Only used by `jarvis audit --ai-fix`, which is off unless you pass it.
    model: str = "claude-sonnet-5-5"
    api_url: str = "https://api.anthropic.com/v1/messages"
    max_findings: int = 10      # excerpts sent per run, worst findings first
    context_lines: int = 30     # lines shown above and below each finding
    timeout_seconds: int = 120


@dataclass
class Settings:
    workdir: Path = Path("work")
    scope: ScopeSettings = field(default_factory=ScopeSettings)
    sandbox: SandboxSettings = field(default_factory=SandboxSettings)
    ai: AISettings = field(default_factory=AISettings)


def _apply(target, values: dict, section: str) -> None:
    known = {f.name for f in fields(target)}
    for key, value in values.items():
        if key not in known:
            raise ValueError(f"unknown setting [{section}] {key}")
        setattr(target, key, value)


def load(path: Path | None = None) -> Settings:
    """Load settings from `path`, or ./jarvis.toml if it exists."""
    settings = Settings()
    if path is None:
        path = Path(DEFAULT_CONFIG_NAME)
        if not path.exists():
            return settings
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))

    if "workdir" in data:
        settings.workdir = Path(data.pop("workdir"))
    _apply(settings.scope, data.pop("scope", {}), "scope")
    _apply(settings.sandbox, data.pop("sandbox", {}), "sandbox")
    _apply(settings.ai, data.pop("ai", {}), "ai")
    if data:
        raise ValueError(f"unknown settings: {', '.join(sorted(data))}")

    if settings.sandbox.runtime not in {"auto", "docker", "podman"}:
        raise ValueError("[sandbox] runtime must be auto, docker or podman")
    settings.scope.denylist = [r.lower() for r in settings.scope.denylist]
    return settings
