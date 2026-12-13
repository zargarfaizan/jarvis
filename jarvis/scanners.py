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
    # Filled in by jarvis.fixes: a short, human-readable suggested fix.
    fix: str = ""
    # Tool-specific data the fix suggester needs (semgrep autofix text and
    # offsets, osv package and fixed versions). Not shown to users directly.
    extra: dict = field(default_factory=dict, compare=False)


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
    # Scanners added after the first image: run only if the image's
    # versions.json lists this key, so an older image still works.
    image_key: str | None = None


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
        start, end = r.get("start") or {}, r.get("end") or {}
        md = extra.get("metadata") or {}
        meta = {"end_line": end.get("line"),
                "confidence": md.get("confidence"),
                "cwe": md.get("cwe"),
                "owasp": md.get("owasp"),
                "rule_url": md.get("source") or md.get("shortlink")}
        # Rules with a `fix:` key come with a ready replacement for the
        # matched code, with metavariables already filled in.
        if isinstance(extra.get("fix"), str):
            meta.update({"autofix": extra["fix"],
                         "start_offset": start.get("offset"),
                         "end_offset": end.get("offset")})
        refs = md.get("references") or []
        if refs:
            meta["references"] = [str(u) for u in refs[:3]]
        out.append(Finding("semgrep", r.get("check_id", "?"),
                           str(extra.get("severity", "INFO")).upper(),
                           _strip(r.get("path", "")),
                           start.get("line"),
                           (extra.get("message") or "").strip(),
                           extra={k: v for k, v in meta.items() if v is not None}))
    return out


def parse_bandit(path: Path) -> list[Finding]:
    data = _load(path) or {}
    return [Finding("bandit", f"{r.get('test_id')} {r.get('test_name', '')}".strip(),
                    str(r.get("issue_severity", "LOW")).upper(),
                    _strip(r.get("filename", "")), r.get("line_number"),
                    r.get("issue_text", ""),
                    extra={"test_id": r.get("test_id"),
                           "more_info": r.get("more_info"),
                           "confidence": r.get("issue_confidence"),
                           "cwe": (r.get("issue_cwe") or {}).get("id"),
                           "end_line": (r.get("line_range") or [None])[-1]})
            for r in data.get("results", [])]


def parse_gitleaks(path: Path) -> list[Finding]:
    """Gitleaks runs with --redact; the secret and the matched text are
    dropped here anyway, so no secret value is ever stored or shown."""
    data = _load(path) or []
    out = []
    for r in data if isinstance(data, list) else []:
        rule = r.get("RuleID", "?")
        desc = (r.get("Description") or rule).strip()
        out.append(Finding(
            "gitleaks", rule, "HIGH", _strip(r.get("File", "")), r.get("StartLine"),
            f"{desc}. A credential-like value is committed here (value not shown).",
            extra={"cwe": "CWE-798", "confidence": "MEDIUM",
                   "end_line": r.get("EndLine"),
                   "entropy": round(float(r.get("Entropy") or 0), 2)}))
    return out


def _gitleaks_argv(_langs: list[str]) -> list[str]:
    # Jarvis's own config and an empty ignore folder; see Dockerfile.scanner.
    return ["gitleaks", "dir", "/src", "--no-banner", "--no-color",
            "--config", "/etc/jarvis/gitleaks.toml",
            "--gitleaks-ignore-path", "/etc/jarvis/gitleaks-ignore",
            "--redact", "--report-format", "json", "--report-path", "/out/gitleaks.json",
            "--max-target-megabytes", "5", "--log-level", "warn"]


# Files a repository can use to silence a scanner. Jarvis honors them like
# inline suppressions (they are the authors' recorded decisions) but says
# so in the report, since a hostile repository could use them to hide code.
SUPPRESSION_FILES = {".semgrepignore": "semgrep", ".gitleaksignore": "gitleaks",
                     ".bandit": "bandit"}


def suppression_files(root: Path) -> list[str]:
    return sorted(f"{name} ({tool})" for name, tool in SUPPRESSION_FILES.items()
                  if (root / name).is_file())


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
            # osv-scanner groups aliases of one issue and gives a CVSS score
            group_score = {}
            for g in pkg.get("groups", []) or []:
                for gid in g.get("ids", []) or []:
                    group_score[gid] = g.get("max_severity")
            for v in pkg.get("vulnerabilities", []):
                aliases = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
                vid = v.get("id", "?")
                label = f"{vid} ({', '.join(aliases)})" if aliases else vid
                out.append(Finding(
                    "osv-scanner", label, "DEPENDENCY", source, None,
                    f"{info.get('ecosystem')} {info.get('name')} "
                    f"{info.get('version')}: {v.get('summary', '').strip()}",
                    extra={"ecosystem": info.get("ecosystem"),
                           "name": info.get("name"),
                           "version": info.get("version"),
                           "fixed": _fixed_versions(v, info),
                           "advisory": vid,
                           "aliases": v.get("aliases", []),
                           "advisory_severity": (v.get("database_specific") or {})
                           .get("severity"),
                           "cvss": group_score.get(vid)}))
    return out


def _fixed_versions(vuln: dict, pkg: dict) -> list[str]:
    """Every version listed as fixing `vuln` for this package, from the OSV
    record's affected ranges. Choosing the right one is jarvis.fixes' job."""
    out = []
    for aff in vuln.get("affected", []):
        p = aff.get("package") or {}
        if p.get("name") != pkg.get("name"):
            continue
        if p.get("ecosystem") and pkg.get("ecosystem") and \
                p["ecosystem"].split(":")[0] != pkg["ecosystem"].split(":")[0]:
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if ev.get("fixed"):
                    out.append(str(ev["fixed"]))
    return sorted(set(out))


def osv_argv(offline: bool) -> list[str]:
    """Dependency audit against OSV's downloadable database (never the
    query API, so package names aren't sent anywhere). With `offline`, the
    cached database is used and the container has no network."""
    argv = ["osv-scanner", "scan", "source", "-r", "--format", "json",
            "--output", "/out/osv.json", "--offline-vulnerabilities"]
    argv += ["--offline"] if offline else ["--download-offline-databases"]
    return argv + ["/src"]


def _semgrep_argv(langs: list[str], rules_root: str = "/rules") -> list[str]:
    configs = sorted({SEMGREP_RULE_DIRS[lang] for lang in langs
                      if lang in SEMGREP_RULE_DIRS})
    argv = ["semgrep", "scan", "--metrics", "off", "--disable-version-check",
            "--json", "--output", "/out/semgrep.json",
            "--max-target-bytes", "5000000", "--timeout", "30"]
    for c in configs:
        argv += ["--config", f"{rules_root}/{c}"]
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
    Scanner("gitleaks",
            applies=lambda langs, lockfiles: bool(langs) or bool(lockfiles),
            argv=_gitleaks_argv, output="gitleaks.json", parse=parse_gitleaks,
            image_key="gitleaks"),
    Scanner("osv-scanner",
            applies=lambda _, lockfiles: bool(lockfiles),
            argv=lambda _: osv_argv(offline=False),
            output="osv.json", parse=parse_osv, online=True),
]


# Which scanners each assessment mode runs. "quick" is for pull requests
# and fast feedback; "comprehensive" adds deeper tools as they are added.
MODES = {
    "quick": {"semgrep", "osv-scanner", "gitleaks"},
    "standard": None,          # every applicable scanner
    "comprehensive": None,
}

MODE_EXPECTATIONS = {
    "quick": "high- and medium-confidence rules only; typically under a minute "
             "for a small project",
    "standard": "every applicable scanner; typically a minute or two for a small "
                "project, longer for large ones",
    "comprehensive": "every scanner plus deeper analysis where available; the "
                     "slowest mode",
}


def select(langs: Counter, lockfiles: set[str], mode: str = "standard") -> list[Scanner]:
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}; use one of {', '.join(MODES)}")
    allowed = MODES[mode]
    return [s for s in SCANNERS if s.applies(langs, lockfiles)
            and (allowed is None or s.name in allowed)]


def argv_for(s: Scanner, langs: list[str], mode: str, versions: dict | None) -> list[str]:
    """The scanner's command for this mode. Quick mode uses the image's
    reduced Semgrep rule set when the image has one."""
    if s.name == "semgrep" and mode == "quick" and (versions or {}).get("quick_rules"):
        return _semgrep_argv(langs, "/rules-quick")
    return s.argv(langs)


SEVERITY_ORDER = {"CRITICAL": 0, "ERROR": 1, "HIGH": 1, "WARNING": 2,
                  "MEDIUM": 2, "DEPENDENCY": 2, "INFO": 3, "LOW": 3}


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 4),
                                           f.path, f.line or 0))
