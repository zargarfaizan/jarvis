"""Per-target folders: work/<owner>__<repo>/{scope.json, clone/, scans/, notes.md}."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from jarvis.errors import JarvisError


def target_dir(workdir: Path, repo: str) -> Path:
    return workdir / repo.replace("/", "__")


def clone(repo: str, dest: Path) -> None:
    """Shallow clone with hooks, LFS downloads and prompts turned off."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    cmd = ["git", "-c", "core.hooksPath=/dev/null",
           "-c", "protocol.file.allow=never",
           "clone", "--depth", "1", "--single-branch", "--no-tags",
           "--no-recurse-submodules",
           f"https://github.com/{repo}.git", str(dest)]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=900)
    if p.returncode != 0:
        raise JarvisError(f"git clone failed: {p.stderr.strip()}",
                          "check the repository name and your network")


def head_commit(clone_dir: Path) -> str | None:
    p = subprocess.run(["git", "-C", str(clone_dir), "rev-parse", "HEAD"],
                       capture_output=True, text=True)
    return p.stdout.strip() or None


def clean(tdir: Path) -> list[str]:
    """Remove clone/ and scans/; keep scope.json and notes.md."""
    removed = []
    for sub in ("clone", "scans"):
        path = tdir / sub
        if path.exists():
            shutil.rmtree(path)
            removed.append(sub)
    return removed
