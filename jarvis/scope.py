"""Scope checks: decide whether a repository may be scanned at all.

A target passes only if it is public, active, not on the denylist, and
publishes a security policy that tells researchers how to report. The
result records the disclosure channel, so the reporting route is known
before any scanning starts.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from jarvis.config import ScopeSettings
from jarvis.github import GitHub

POLICY_PATHS = ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md",
                "SECURITY.rst", "SECURITY.txt")


@dataclass
class ScopeResult:
    repo: str
    allowed: bool
    reasons: list[str] = field(default_factory=list)   # why it was refused
    notes: list[str] = field(default_factory=list)     # informational
    policy_url: str | None = None
    channel: str | None = None
    default_branch: str | None = None
    language: str | None = None
    checked_at: str = field(default_factory=lambda: dt.datetime.now(
        dt.timezone.utc).isoformat(timespec="seconds"))

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


def find_policy(gh: GitHub, repo: str, owner: str) -> str | None:
    for path in POLICY_PATHS:
        if gh.file_exists(repo, path):
            return f"https://github.com/{repo}/blob/HEAD/{path}"
    # GitHub also applies an org-wide policy from <owner>/.github
    for path in POLICY_PATHS:
        if gh.file_exists(f"{owner}/.github", path):
            return f"https://github.com/{owner}/.github/blob/HEAD/{path}"
    return None


def check(repo: str, settings: ScopeSettings, gh: GitHub) -> ScopeResult:
    result = ScopeResult(repo=repo, allowed=False)

    if repo.lower() in settings.denylist:
        result.reasons.append("repository is on your denylist")
        return result

    meta = gh.repo(repo)
    if meta is None:
        result.reasons.append("repository not found or not public")
        return result

    result.default_branch = meta.get("default_branch")
    result.language = meta.get("language")

    if meta.get("private") or meta.get("visibility", "public") != "public":
        result.reasons.append("repository is not public")
    if meta.get("archived") and not settings.allow_archived:
        result.reasons.append("repository is archived (no one to report to)")
    if meta.get("disabled"):
        result.reasons.append("repository is disabled")
    if meta.get("fork") and not settings.allow_forks:
        parent = (meta.get("parent") or {}).get("full_name", "its parent")
        result.reasons.append(f"repository is a fork; scan {parent} instead")

    owner = repo.split("/")[0]
    result.policy_url = find_policy(gh, repo, owner)
    private_reporting = gh.private_reporting_enabled(repo)

    if private_reporting:
        result.channel = (f"GitHub private vulnerability reporting: "
                          f"https://github.com/{repo}/security/advisories/new")
    elif result.policy_url:
        result.channel = f"as described in the security policy: {result.policy_url}"

    if result.policy_url is None:
        if settings.require_security_policy:
            result.reasons.append(
                "no security policy found, so there is no documented scope "
                "or reporting channel")
        else:
            result.notes.append("no security policy found (allowed by config)")
    if private_reporting is None:
        result.notes.append("could not confirm whether GitHub private "
                            "reporting is enabled")

    result.allowed = not result.reasons
    return result


def save(result: ScopeResult, target_dir: Path) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / "scope.json"
    path.write_text(result.to_json() + "\n", encoding="utf-8")
    return path


def load_saved(target_dir: Path) -> ScopeResult | None:
    path = target_dir / "scope.json"
    if not path.exists():
        return None
    return ScopeResult(**json.loads(path.read_text(encoding="utf-8")))
