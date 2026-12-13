"""Minimal read-only GitHub REST client (standard library only)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from jarvis.errors import JarvisError

API = "https://api.github.com"
REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")


class GitHubError(JarvisError):
    pass


def parse_repo(value: str) -> str:
    """Accept `owner/repo` or a github.com URL; return `owner/repo`."""
    value = value.strip()
    m = re.match(r"^(?:https?://)?(?:www\.)?github\.com/([^/]+/[^/#?]+)", value)
    if m:
        value = m.group(1)
    value = value.removesuffix(".git").strip("/")
    if not REPO_RE.match(value) or ".." in value:
        raise ValueError(f"not a valid owner/repo: {value!r}")
    return value


def find_token() -> str | None:
    for var in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(var):
            return os.environ[var]
    if shutil.which("gh"):
        try:
            out = subprocess.run(["gh", "auth", "token"], capture_output=True,
                                 text=True, timeout=10)
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
    return None


class GitHub:
    def __init__(self, token: str | None = None, opener=None):
        self.token = token if token is not None else find_token()
        self._open = opener or urllib.request.urlopen

    def _request(self, url: str, accept: str = "application/vnd.github+json"):
        req = urllib.request.Request(url, headers={
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "jarvis-cve",
        })
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with self._open(req, timeout=30) as resp:
                body = resp.read()
                link = resp.headers.get("Link", "") if resp.headers else ""
                return body, link
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None, ""
            if e.code in (403, 429):
                raise GitHubError("GitHub rate limit or permission error",
                                  "set GITHUB_TOKEN (or run `gh auth login`) to "
                                  "raise the limit to 5,000 requests/hour") from e
            raise GitHubError(f"GitHub API error {e.code} for {url}") from e
        except urllib.error.URLError as e:
            raise GitHubError(f"cannot reach GitHub: {e.reason}",
                              "check your internet connection or proxy") from e

    def get_json(self, path: str, params: dict | None = None):
        url = API + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        body, _ = self._request(url)
        return None if body is None else json.loads(body)

    def paginate(self, path: str, params: dict | None = None, limit: int = 1000):
        """Yield items across pages, following the Link header."""
        url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
        count = 0
        while url and count < limit:
            body, link = self._request(url)
            if body is None:
                return
            for item in json.loads(body):
                yield item
                count += 1
                if count >= limit:
                    return
            m = re.search(r'<([^>]+)>;\s*rel="next"', link or "")
            url = m.group(1) if m else None

    def repo(self, full_name: str) -> dict | None:
        return self.get_json(f"/repos/{full_name}")

    def file_exists(self, full_name: str, path: str) -> bool:
        return self.get_json(f"/repos/{full_name}/contents/{path}") is not None

    def private_reporting_enabled(self, full_name: str) -> bool | None:
        """True/False if GitHub says; None if it can't tell (e.g. no token)."""
        try:
            data = self.get_json(
                f"/repos/{full_name}/private-vulnerability-reporting")
        except GitHubError:
            return None
        if data is None:
            return None
        return bool(data.get("enabled"))
