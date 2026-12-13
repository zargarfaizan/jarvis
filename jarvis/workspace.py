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


def remote_head(repo: str) -> str | None:
    p = safegit.run(["ls-remote", f"https://github.com/{repo}.git", "HEAD"],
                    network=True, timeout=60)
    return p.stdout.split()[0] if p.returncode == 0 and p.stdout.split() else None


def clone_or_reuse(repo: str, dest: Path) -> bool:
    """Reuse an existing clone when the remote's HEAD hasn't moved (cheap
    check, no download); otherwise clone fresh. Returns True if reused."""
    if dest.exists() and (dest / ".git").exists():
        local = head_commit(dest)
        if local and local == remote_head(repo):
            return True
    clone(repo, dest)
    return False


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
