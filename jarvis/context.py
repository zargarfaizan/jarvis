"""Application context: what the app is, and what surrounds each finding.

Deterministic and offline: no AI is involved. Two parts:

`profile(root)` describes the application: languages, frameworks,
databases, entry points, authentication and authorization markers,
configuration and infrastructure files. Every claim carries file:line
evidence so a reviewer (person or model) can check it.

`bundle(root, issue, profile)` gathers what decides whether a finding is
real, within a character budget: the flagged lines, the enclosing
function (with decorators), the file's imports, places that call the
function, and nearby checks that look like validation or authorization.
Every line in a bundle is numbered and recorded, so a model's citations
can be verified against exactly what it was shown.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from jarvis import scanners
from jarvis.redact import redact

FRAMEWORKS = {
    # Python
    "flask": "Flask", "django": "Django", "fastapi": "FastAPI", "starlette": "Starlette",
    "tornado": "Tornado", "aiohttp": "aiohttp", "pyramid": "Pyramid",
    # JavaScript / TypeScript
    "express": "Express", "koa": "Koa", "fastify": "Fastify", "next": "Next.js",
    "@nestjs/core": "NestJS", "hapi": "hapi", "@hapi/hapi": "hapi",
}
DATABASES = {
    "sqlite3": "SQLite", "psycopg2": "PostgreSQL", "psycopg": "PostgreSQL",
    "pymysql": "MySQL", "mysqlclient": "MySQL", "sqlalchemy": "SQLAlchemy",
    "pymongo": "MongoDB", "redis": "Redis", "pg": "PostgreSQL", "mysql": "MySQL",
    "mysql2": "MySQL", "mongoose": "MongoDB", "mongodb": "MongoDB",
    "sequelize": "Sequelize", "typeorm": "TypeORM", "prisma": "Prisma",
    "@prisma/client": "Prisma", "ioredis": "Redis", "knex": "Knex",
}
ENTRY_POINTS = [
    re.compile(r"@\w*(app|router|bp|blueprint|api)\.(route|get|post|put|patch|delete)\b"),
    re.compile(r"\b(app|router)\.(get|post|put|patch|delete|all|use)\s*\("),
    re.compile(r"^\s*(path|re_path|url)\s*\("),
    re.compile(r"@(Get|Post|Put|Patch|Delete)\("),
]
AUTH_MARKERS = re.compile(
    r"login_required|permission_required|jwt_required|requires_auth|require_auth|"
    r"Depends\(\s*get_current_user|IsAuthenticated|passport\.authenticate|"
    r"requireAuth|isAuthenticated|ensureAuthenticated|verifyToken|authMiddleware|"
    r"@UseGuards|authorize\(|check_permission|has_permission", re.I)
CONTROL_HINTS = re.compile(
    r"\bnot in\b|\bin ALLOWED|allowlist|whitelist|isinstance\(|re\.(fullmatch|match)\(|"
    r"escape|sanitiz|validat|quote\(|is_relative_to|resolve\(\)|safe_join|"
    r"normpath|realpath|startswith\(|parameteri|\?\s*[,)]|%s|placeholders?|"
    r"secure_filename|bleach|DOMPurify|encodeURIComponent|String\(|Number\(|"
    r"parseInt\(|timeout\s*=|verify\s*=\s*True|usedforsecurity", re.I)
CONFIG_FILES = {".env.example", "settings.py", "config.py", "config.js", "config.ts",
                "application.yml", "application.properties", "next.config.js",
                "nginx.conf", "pyproject.toml", "package.json"}
INFRA = {"Dockerfile": "Docker", "docker-compose.yml": "Docker Compose",
         "docker-compose.yaml": "Docker Compose", "compose.yaml": "Docker Compose",
         "Chart.yaml": "Helm", "serverless.yml": "Serverless"}

MAX_EVIDENCE = 8


@dataclass
class Profile:
    languages: dict
    frameworks: dict = field(default_factory=dict)      # name -> evidence
    databases: dict = field(default_factory=dict)
    entry_points: list = field(default_factory=list)    # "file:line: text"
    auth: list = field(default_factory=list)
    config_files: list = field(default_factory=list)
    infrastructure: dict = field(default_factory=dict)

    def summary(self, limit: int = 1500) -> str:
        parts = [f"Languages: {', '.join(f'{k} ({v} files)' for k, v in self.languages.items()) or 'unknown'}"]
        for title, d in (("Frameworks", self.frameworks), ("Databases", self.databases),
                         ("Infrastructure", self.infrastructure)):
            if d:
                parts.append(f"{title}: " + "; ".join(f"{k} ({v})" for k, v in d.items()))
        if self.entry_points:
            parts.append("Entry points (sample): " + "; ".join(self.entry_points[:6]))
        parts.append("Authentication/authorization markers: "
                     + ("; ".join(self.auth[:6]) if self.auth else "none found"))
        text = "\n".join(parts)
        return text[:limit]


def _deps(root: Path) -> dict[str, str]:
    """Dependency names declared in manifests -> where."""
    found = {}
    for path in scanners.walk(root):
        rel = str(path.relative_to(root))
        try:
            if path.name == "requirements.txt":
                for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                    m = re.match(r"\s*([A-Za-z0-9_.\-]+)", line)
                    if m and not line.strip().startswith("#"):
                        found.setdefault(m.group(1).lower(), f"{rel}:{n}")
            elif path.name == "package.json":
                data = json.loads(path.read_text(errors="replace"))
                for sec in ("dependencies", "devDependencies"):
                    for name in (data.get(sec) or {}):
                        found.setdefault(name.lower(), rel)
            elif path.name == "pyproject.toml":
                for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                    m = re.match(r'\s*"([A-Za-z0-9_.\-]+)', line)
                    if m:
                        found.setdefault(m.group(1).lower(), f"{rel}:{n}")
        except (OSError, ValueError):
            continue
    return found


def profile(root: Path) -> Profile:
    root = Path(root)
    langs, _ = scanners.detect(root)
    p = Profile(languages=dict(langs.most_common()))
    deps = _deps(root)
    for dep, where in deps.items():
        if dep in FRAMEWORKS:
            p.frameworks.setdefault(FRAMEWORKS[dep], where)
        if dep in DATABASES:
            p.databases.setdefault(DATABASES[dep], where)
    for path in scanners.walk(root):
        rel = str(path.relative_to(root))
        if path.name in INFRA:
            p.infrastructure.setdefault(INFRA[path.name], rel)
        elif path.suffix == ".tf":
            p.infrastructure.setdefault("Terraform", rel)
        if path.name in CONFIG_FILES and len(p.config_files) < MAX_EVIDENCE:
            p.config_files.append(rel)
        if path.suffix.lower() not in {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for n, line in enumerate(lines, 1):
            if len(p.entry_points) < 40 and any(rx.search(line) for rx in ENTRY_POINTS):
                p.entry_points.append(f"{rel}:{n}: {line.strip()[:100]}")
            if len(p.auth) < 20 and AUTH_MARKERS.search(line):
                p.auth.append(f"{rel}:{n}: {line.strip()[:100]}")
            if not p.databases.get("SQLite") and "import sqlite3" in line:
                p.databases["SQLite"] = f"{rel}:{n}"
    return p


# --- per-finding context ---------------------------------------------------

@dataclass
class Section:
    title: str
    path: str
    lines: list[tuple[int, str]]          # (line number, text)

    def render(self) -> str:
        width = len(str(self.lines[-1][0])) if self.lines else 1
        body = "\n".join(f"{n:>{width}} | {t}" for n, t in self.lines)
        return f"### {self.title} ({self.path})\n{body}"


@dataclass
class Bundle:
    issue_id: str
    sections: list[Section]
    shown: dict[str, dict[int, str]]       # path -> {line: text} actually shown

    def text(self) -> str:
        return "\n\n".join(s.render() for s in self.sections)

    def digest(self) -> str:
        return hashlib.sha256(self.text().encode()).hexdigest()[:24]


def _python_function(source: str, line: int) -> tuple[int, int] | None:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            end = getattr(node, "end_lineno", node.lineno)
            if start <= line <= end and (best is None or start >= best[0]):
                if isinstance(node, ast.ClassDef) and best is not None:
                    continue
                best = (start, end)
    return best


JS_START = re.compile(r"(function\b|=>\s*\{|\)\s*\{\s*$|^\s*(async\s+)?[A-Za-z_$][\w$]*\s*\([^;]*\)\s*\{)")


def _js_function(lines: list[str], line: int, max_up: int = 60) -> tuple[int, int] | None:
    """Brace-matching heuristic: walk up to a line that opens a function,
    then forward to its matching close."""
    for start in range(line, max(0, line - max_up), -1):
        if JS_START.search(lines[start - 1]):
            depth, seen = 0, False
            for end in range(start, min(len(lines), start + 400) + 1):
                text = re.sub(r"(['\"`]).*?\1", "", lines[end - 1])
                for ch in text:
                    if ch == "{":
                        depth += 1
                        seen = True
                    elif ch == "}":
                        depth -= 1
                if seen and depth <= 0:
                    return (start, end) if end >= line else None
            return None
    return None


def _function_name(lines: list[str], start: int) -> str | None:
    for text in lines[start - 1:start + 2]:
        m = (re.search(r"def\s+([A-Za-z_]\w*)", text)
             or re.search(r"function\s+([A-Za-z_$][\w$]*)", text)
             or re.search(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", text)
             or re.search(r"^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(", text))
        if m and m.group(1) not in {"if", "for", "while", "switch", "catch", "function"}:
            return m.group(1)
    return None


def bundle(root: Path, issue: dict, prof: Profile | None = None,
           budget_chars: int = 6000, context_lines: int = 3) -> Bundle | None:
    """Context for one code issue, redacted, within `budget_chars`."""
    root = Path(root).resolve()
    rel = issue.get("path") or ""
    path = (root / rel).resolve()
    if not rel or not path.is_relative_to(root) or not path.is_file():
        return None
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    start = max(1, int(issue.get("start_line") or 1))
    end = min(len(lines), int(issue.get("end_line") or start))
    sections: list[Section] = []
    shown: dict[str, dict[int, str]] = {}
    used = 0

    def add(title: str, p: str, nums: list[int], file_lines: list[str]) -> bool:
        nonlocal used
        rows = [(n, redact(file_lines[n - 1])) for n in nums if 1 <= n <= len(file_lines)]
        if not rows:
            return False
        cost = sum(len(t) + 8 for _, t in rows) + len(title) + len(p) + 10
        if used + cost > budget_chars and sections:
            return False
        sections.append(Section(title, p, rows))
        shown.setdefault(p, {}).update(dict(rows))
        used += cost
        return True

    fn = (_python_function(source, start) if path.suffix == ".py"
          else _js_function(lines, start))
    if fn and fn[1] - fn[0] <= 120:
        add("Enclosing function (flagged lines inside)", rel, list(range(fn[0], fn[1] + 1)), lines)
    else:
        lo, hi = max(1, start - context_lines), min(len(lines), end + context_lines)
        add("Flagged lines", rel, list(range(lo, hi + 1)), lines)

    imports = [n for n, t in enumerate(lines[:80], 1)
               if re.match(r"\s*(import |from \S+ import |const .*require\(|import .* from )", t)]
    if imports:
        add("Imports", rel, imports[:20], lines)

    if fn:
        controls = [n for n in range(fn[0], fn[1] + 1) if CONTROL_HINTS.search(lines[n - 1])]
        name = _function_name(lines, fn[0])
        if name and len(name) > 2:
            callers = _callers(root, name, rel, fn)
            for cpath, cnum, clines in callers[:3]:
                add(f"Call site of {name}", cpath,
                    list(range(max(1, cnum - 2), min(len(clines), cnum + 2) + 1)), clines)
        if controls:
            sections.append(Section("Lines in the function that look like checks "
                                    "(heuristic, may be irrelevant)", rel,
                                    [(n, redact(lines[n - 1])) for n in controls[:10]]))
            shown.setdefault(rel, {}).update({n: redact(lines[n - 1]) for n in controls[:10]})
    return Bundle(issue.get("id", ""), sections, shown)


def _callers(root: Path, name: str, own_path: str, own_span) -> list:
    rx = re.compile(rf"\b{re.escape(name)}\s*\(|\b{re.escape(name)}\b\s*[,)]")
    out = []
    for path in scanners.walk(root):
        if path.suffix.lower() not in {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
            continue
        rel = str(path.relative_to(root))
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for n, t in enumerate(lines, 1):
            if rel == own_path and own_span[0] <= n <= own_span[1]:
                continue
            if rx.search(t) and not re.match(r"\s*(def|function|async function)\s", t):
                out.append((rel, n, lines))
                if len(out) >= 5:
                    return out
    return out
