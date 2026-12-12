"""Find projects that publish security advisories regularly.

Pulls reviewed advisories from GitHub's global advisory database and
ranks source repositories by how many were published in the window.
"""

from __future__ import annotations

import csv
import datetime as dt
from collections import defaultdict
from pathlib import Path

from jarvis.github import GitHub, parse_repo


def repo_from_advisory(adv: dict) -> str | None:
    url = adv.get("source_code_location") or ""
    if "github.com/" not in url:
        return None
    try:
        return parse_repo(url)
    except ValueError:
        return None


def collect(gh: GitHub, days: int, limit: int = 5000) -> dict[str, dict]:
    since = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    repos: dict[str, dict] = defaultdict(lambda: {
        "count": 0, "ecosystems": set(), "severities": defaultdict(int),
        "last": "", "ids": []})
    params = {"type": "reviewed", "published": f">={since}",
              "per_page": 100, "sort": "published", "direction": "desc"}
    for adv in gh.paginate("/advisories", params, limit=limit):
        repo = repo_from_advisory(adv)
        if not repo:
            continue
        r = repos[repo.lower()]
        r["repo"] = repo
        r["count"] += 1
        r["severities"][adv.get("severity") or "unknown"] += 1
        for v in adv.get("vulnerabilities") or []:
            eco = (v.get("package") or {}).get("ecosystem")
            if eco:
                r["ecosystems"].add(eco)
        r["last"] = max(r["last"], (adv.get("published_at") or "")[:10])
        r["ids"].append(adv.get("cve_id") or adv.get("ghsa_id"))
    return repos


def write_csv(repos: dict[str, dict], path: Path, min_count: int = 1) -> int:
    rows = sorted((r for r in repos.values() if r["count"] >= min_count),
                  key=lambda r: (-r["count"], r["repo"]))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "advisories", "last_published", "ecosystems",
                    "severities", "ids"])
        for r in rows:
            sev = ";".join(f"{k}:{v}" for k, v in sorted(r["severities"].items()))
            w.writerow([r["repo"], r["count"], r["last"],
                        ";".join(sorted(r["ecosystems"])), sev,
                        ";".join(i for i in r["ids"] if i)])
    return len(rows)
