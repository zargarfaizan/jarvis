"""Per-target folders: work/<owner>__<repo>/{scope.json, clone/, scans/, notes.md}."""

from __future__ import annotations

import shutil
from pathlib import Path

from jarvis import safegit
from jarvis.errors import JarvisError


def target_dir(workdir: Path, repo: str) -> Path:
    return workdir / repo.replace("/", "__")


def clone(repo: str, dest: Path) -> None:
    """Shallow clone with hooks, LFS downloads and prompts turned off."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    p = safegit.clone(f"https://github.com/{repo}.git", dest)
    if p.returncode != 0:
        raise JarvisError(f"git clone failed: {p.stderr.strip()}",
                          "check the repository name and your network")


def head_commit(clone_dir: Path) -> str | None:
    return safegit.head_commit(clone_dir)


def clean(tdir: Path) -> list[str]:
    """Remove clone/ and scans/; keep scope.json and notes.md."""
    removed = []
    for sub in ("clone", "scans"):
        path = tdir / sub
        if path.exists():
            shutil.rmtree(path)
            removed.append(sub)
    return removed
