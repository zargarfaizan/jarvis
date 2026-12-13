"""Git, run safely on folders Jarvis doesn't trust.

A repository's own config (`.git/config`) and `.gitattributes` can make
ordinary git commands run programs: `core.fsmonitor`, external diff
drivers, textconv, clean/smudge filters, hooks, pagers and editors. Jarvis
only needs a few read-only commands, so every call:

- turns off hooks, fsmonitor, pagers, editors and external diff;
- never runs textconv or external diff (`--no-ext-diff --no-textconv`);
- compares commits with each other (tree to tree), never the working
  tree, so clean filters are never invoked;
- checks patches on copies in an empty folder, never inside the repo
  (`git apply` reads working files through the repo's filters);
- ignores system and global config that could be pointed elsewhere, and
  disables prompts.

Tests in tests/test_m2_security.py run these commands against a booby-
trapped repository and check that nothing executes.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

HARDENING = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
             "-c", "core.pager=cat", "-c", "core.editor=true",
             "-c", "core.askPass=", "-c", "credential.helper=",
             "-c", "diff.external=", "-c", "protocol.file.allow=never",
             "-c", "core.sshCommand=false", "-c", "uploadpack.packObjectsHook=",
             "-c", "safe.bareRepository=explicit"]


def env(network: bool = False) -> dict:
    """Environment for git. Local read-only commands ignore your global git
    config entirely. Network commands (clone, fetch) keep it, since it may
    hold proxy or certificate settings; the repository being fetched can't
    change global config."""
    keep = ("GIT_SSL_CAINFO", "GIT_SSL_CAPATH") if network else ()
    e = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") or k in keep}
    e.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
              "GIT_LFS_SKIP_SMUDGE": "1", "GIT_PAGER": "cat", "PAGER": "cat",
              "GIT_EDITOR": "true"})
    if not network:
        e["GIT_CONFIG_GLOBAL"] = os.devnull
    return e


def run(args: list[str], cwd: Path | None = None, timeout: int = 120,
        input_text: str | None = None, network: bool = False
        ) -> subprocess.CompletedProcess:
    cmd = ["git", *HARDENING]
    if cwd is not None:
        cmd += ["-C", str(cwd)]
    cmd += args
    return subprocess.run(cmd, capture_output=True, text=True, env=env(network),
                          timeout=timeout, input=input_text)


def clone(url: str, dest: Path, timeout: int = 900) -> subprocess.CompletedProcess:
    """Shallow, single branch, no tags, no submodules, no LFS, no hooks."""
    return run(["clone", "--depth", "1", "--single-branch", "--no-tags",
                "--no-recurse-submodules", url, str(dest)],
               timeout=timeout, network=True)


def head_commit(repo: Path) -> str | None:
    p = run(["rev-parse", "--verify", "--quiet", "HEAD"], cwd=repo)
    return p.stdout.strip() or None


def changed_files(repo: Path, since: str) -> subprocess.CompletedProcess:
    """Names of files changed between the merge base of `since` and HEAD."""
    return run(["diff", "--no-ext-diff", "--no-textconv", "--relative",
                "--name-only", "--diff-filter=ACMR", f"{since}...HEAD"], cwd=repo)


def patch_paths(patch_text: str) -> list[str]:
    paths = []
    for line in patch_text.splitlines():
        for prefix in ("--- a/", "+++ b/"):
            if line.startswith(prefix):
                p = line[len(prefix):].split("\t")[0].strip()
                if p and p not in paths:
                    paths.append(p)
    return paths


def apply_check(repo: Path, patch_file: Path) -> bool:
    """Would the patch apply cleanly? Checked on copies of just the files it
    touches, in an empty folder with no git config or attributes, because
    `git apply` inside the repo reads files through the repo's own
    clean/process filters, which can run programs."""
    repo = Path(repo).resolve()
    text = Path(patch_file).read_text(encoding="utf-8", errors="replace")
    targets = patch_paths(text)
    if not targets:
        return False
    with tempfile.TemporaryDirectory(prefix="jarvis-patch-") as tmp:
        tmp_path = Path(tmp)
        for rel in targets:
            src = (repo / rel).resolve()
            if not src.is_relative_to(repo) or not src.is_file():
                return False
            dest = (tmp_path / rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
        (tmp_path / "change.patch").write_text(text, encoding="utf-8")
        p = run(["apply", "--check", "--recount", "change.patch"], cwd=tmp_path)
        return p.returncode == 0
