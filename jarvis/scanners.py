"""Scanner definitions, language detection and result parsing.

Each scanner runs inside the sandbox image built from Dockerfile.scanner.
Static analysis runs offline. The dependency audit (osv-scanner) is the
only step with network access; it reads lockfiles and never installs or
runs anything from the project.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

SKIP_DIRS = {".git", "node_modules", "vendor", "third_party", "third-party",
             "dist", "build", "target", ".venv", "venv", "__pycache__",
             ".tox", "site-packages", "bower_components",
             ".jarvis"}  # audit's own output folder

# Code that ships to users is what gets CVEs; these folders rarely do.
NON_PRODUCT_DIRS = {"tests", "test", "testing", "examples", "example", "docs",
                    "doc", "benchmarks", "fixtures"}

EXTENSIONS = {
    "python": {".py"},
    "javascript": {".js", ".jsx", ".mjs", ".cjs"},
    "typescript": {".ts", ".tsx"},
    "go": {".go"},
    "rust": {".rs"},
    "java": {".java"},
    "kotlin": {".kt"},
    "ruby": {".rb"},
    "php": {".php"},
    "c": {".c", ".h"},
    "cpp": {".cc", ".cpp", ".cxx", ".hpp", ".hh"},
    "csharp": {".cs"},
}

# Folders of the semgrep-rules repo baked into the image at /rules.
SEMGREP_RULE_DIRS = {
    "python": "python", "javascript": "javascript", "typescript": "typescript",
    "go": "go", "rust": "rust", "java": "java", "kotlin": "kotlin",
    "ruby": "ruby", "php": "php", "c": "c", "cpp": "c", "csharp": "csharp",
}

LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml",
             "requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock",
             "go.mod", "Cargo.lock", "pom.xml", "gradle.lockfile",
             "Gemfile.lock", "composer.lock", "packages.lock.json"}


@dataclass
class Finding:
    tool: str
    rule: str
    severity: str
    path: str
    line: int | None
    message: str


@dataclass
class Scanner:
    name: str
    applies: Callable[[Counter, set[str]], bool]
    argv: Callable[[list[str]], list[str]]
    output: str
    parse: Callable[[Path], list[Finding]]
    online: bool = False
    stdout_to_output: bool = False
    ok_codes: set[int] = field(default_factory=lambda: {0, 1})


def walk(root: Path):
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.is_file() and not path.is_symlink():
            yield path


def detect(clone: Path) -> tuple[Counter, set[str]]:
    """Count source files per language and collect lockfile names."""
    langs: Counter = Counter()
    lockfiles: set[str] = set()
    lookup = {ext: lang for lang, exts in EXTENSIONS.items() for ext in exts}
    for path in walk(clone):
        lang = lookup.get(path.suffix.lower())
        if lang:
            langs[lang] += 1
        if path.name in LOCKFILES:
            lockfiles.add(path.name)
    return langs, lockfiles


def _strip(path: str) -> str:
    path = path.removeprefix("file://")
    return path.removeprefix("/src/").removeprefix("/src")


def _load(path: Path):
    if not path.exists() or path.stat().st_size == 0:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def parse_semgrep(path: Path) -> list[Finding]:
    data = _load(path) or {}
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        out.append(Finding("semgrep", r.get("check_id", "?"),
                           str(extra.get("severity", "INFO")).upper(),
                           _strip(r.get("path", "")),
                           (r.get("start") or {}).get("line"),
                           (extra.get("message") or "").strip()))
    return out


def parse_bandit(path: Path) -> list[Finding]:
    data = _load(path) or {}
    return [Finding("bandit", f"{r.get('test_id')} {r.get('test_name', '')}".strip(),
                    str(r.get("issue_severity", "LOW")).upper(),
                    _strip(r.get("filename", "")), r.get("line_number"),
                    r.get("issue_text", "")) for r in data.get("results", [])]


SARIF_LEVELS = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}


def parse_sarif(tool: str) -> Callable[[Path], list[Finding]]:
    def parse(path: Path) -> list[Finding]:
        data = _load(path) or {}
        out = []
        for run in data.get("runs", []):
            for r in run.get("results", []):
                loc = ((r.get("locations") or [{}])[0]
                       .get("physicalLocation", {}))
                out.append(Finding(
                    tool, r.get("ruleId", "?"),
                    SARIF_LEVELS.get(r.get("level", "warning"), "MEDIUM"),
                    _strip(loc.get("artifactLocation", {}).get("uri", "")),
                    loc.get("region", {}).get("startLine"),
                    (r.get("message") or {}).get("text", "")))
        return out
    return parse


def parse_osv(path: Path) -> list[Finding]:
    data = _load(path) or {}
    out = []
    for res in data.get("results", []):
        source = _strip((res.get("source") or {}).get("path", ""))
        for pkg in res.get("packages", []):
            info = pkg.get("package", {})
            for v in pkg.get("vulnerabilities", []):
                aliases = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
                vid = v.get("id", "?")
                label = f"{vid} ({', '.join(aliases)})" if aliases else vid
                out.append(Finding(
                    "osv-scanner", label, "DEPENDENCY", source, None,
                    f"{info.get('ecosystem')} {info.get('name')} "
                    f"{info.get('version')}: {v.get('summary', '').strip()}"))
    return out


def _semgrep_argv(langs: list[str]) -> list[str]:
    configs = sorted({SEMGREP_RULE_DIRS[lang] for lang in langs
                      if lang in SEMGREP_RULE_DIRS})
    argv = ["semgrep", "scan", "--metrics", "off", "--disable-version-check",
            "--json", "--output", "/out/semgrep.json",
            "--max-target-bytes", "5000000", "--timeout", "30"]
    for c in configs:
        argv += ["--config", f"/rules/{c}"]
    for d in sorted(SKIP_DIRS | NON_PRODUCT_DIRS):
        argv += ["--exclude", d]
    return argv + ["/src"]


def _bandit_argv(_langs: list[str]) -> list[str]:
    excludes = ",".join(f"*/{d}/*" for d in sorted(SKIP_DIRS | NON_PRODUCT_DIRS))
    # B101 (assert used) is almost never a vulnerability.
    return ["bandit", "-r", "/src", "-f", "json", "-o", "/out/bandit.json",
            "-q", "-s", "B101", "-x", excludes]


SCANNERS = [
    Scanner("semgrep",
            applies=lambda langs, _: any(l in SEMGREP_RULE_DIRS for l in langs),
            argv=_semgrep_argv, output="semgrep.json", parse=parse_semgrep),
    Scanner("bandit",
            applies=lambda langs, _: "python" in langs,
            argv=_bandit_argv, output="bandit.json", parse=parse_bandit),
    Scanner("flawfinder",
            applies=lambda langs, _: "c" in langs or "cpp" in langs,
            argv=lambda _: ["flawfinder", "--sarif", "--quiet", "--minlevel", "2",
                            "/src"],
            output="flawfinder.sarif", parse=parse_sarif("flawfinder"),
            stdout_to_output=True),
    Scanner("osv-scanner",
            applies=lambda _, lockfiles: bool(lockfiles),
            argv=lambda _: ["osv-scanner", "scan", "source", "-r",
                            "--format", "json", "--output", "/out/osv.json",
                            "/src"],
            output="osv.json", parse=parse_osv, online=True),
]


def select(langs: Counter, lockfiles: set[str]) -> list[Scanner]:
    return [s for s in SCANNERS if s.applies(langs, lockfiles)]


SEVERITY_ORDER = {"CRITICAL": 0, "ERROR": 1, "HIGH": 1, "WARNING": 2,
                  "MEDIUM": 2, "DEPENDENCY": 2, "INFO": 3, "LOW": 3}


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 4),
                                           f.path, f.line or 0))
