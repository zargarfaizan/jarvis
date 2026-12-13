"""Where Jarvis keeps per-user files, following the XDG conventions.

- config: $XDG_CONFIG_HOME/jarvis (default ~/.config/jarvis): jarvis.toml,
  engagements.toml
- state:  $XDG_STATE_HOME/jarvis (default ~/.local/state/jarvis): the audit
  log and what Jarvis last saw of your engagements
- cache:  $XDG_CACHE_HOME/jarvis (default ~/.cache/jarvis): downloaded
  vulnerability databases

Nothing here is shared between users, and nothing is inside a project
you scan.
"""

from __future__ import annotations

import os
from pathlib import Path


def _base(var: str, default: str) -> Path:
    value = os.environ.get(var)
    return (Path(value) if value else Path.home() / default) / "jarvis"


def config_dir() -> Path:
    return _base("XDG_CONFIG_HOME", ".config")


def state_dir() -> Path:
    return _base("XDG_STATE_HOME", ".local/state")


def cache_dir() -> Path:
    return _base("XDG_CACHE_HOME", ".cache")
