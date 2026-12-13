"""Normalized findings ("issues"): one per real-world problem, with evidence.

Scanners report observations: a rule matched a line. Several observations
often describe one problem (Semgrep and Bandit both flag the same SQL
string). This module turns observations into issues:

1. normalize each observation (severity, scanner confidence, CWE, lines);
2. merge observations in the same file whose lines overlap and whose CWEs
   belong to the same weakness family (see jarvis.cwe); a generic CWE such
   as CWE-20 merges with a specific one only on the exact same line;
3. give each issue a fingerprint that survives edits elsewhere in the file;
4. attach evidence, references, impact, remediation and a regression-test
   suggestion, with secrets redacted.

Nothing is dropped: every observation ends up in exactly one issue, and
the issue lists them all as evidence. Scanner confidence and severity only
order the list. The outcome starts as `needs_review`; only a person can
mark an issue confirmed (see Outcome).
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from jarvis import cwe as cwelib
from jarvis.redact import redact
from jarvis.scanners import Finding

MODEL_VERSION = 1
MAX_EXCERPT_LINES = 20


class Outcome(str, Enum):
    """Where an issue stands. AI review (M4) may set the `suspected_*` values
    or `needs_review`; only a person sets the `confirmed_*` values,
    `accepted_risk` or `remediated`."""
    needs_review = "needs_review"
    suspected_vulnerability = "suspected_vulnerability"
    suspected_false_positive = "suspected_false_positive"
    confirmed_vulnerability = "confirmed_vulnerability"
    confirmed_false_positive = "confirmed_false_positive"
    accepted_risk = "accepted_risk"
    remediated = "remediated"


HUMAN_ONLY = {Outcome.confirmed_vulnerability, Outcome.confirmed_false_positive,
              Outcome.accepted_risk, Outcome.remediated}

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low", "unknown"]

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2, "unknown": 3}


class Evidence(BaseModel):
    """One scanner observation that supports the issue."""
    scanner: str
    scanner_version: str | None = None
    rule: str
    message: str
    severity: Severity
    confidence: Confidence
    line: int | None = None
    cwe: list[str] = Field(default_factory=list)


class Issue(BaseModel):
    model_version: int = MODEL_VERSION
    id: str
    fingerprint: str
    kind: Literal["code", "dependency"]
    repo: str
    commit: str | None = None
    path: str
    start_line: int | None = None
    end_line: int | None = None
    title: str
    category: str
    cwe: list[str] = Field(default_factory=list)
    severity: Severity
    confidence: Confidence
    scanners: list[str]
    evidence: list[Evidence] = Field(min_length=1)
    code_excerpt: str | None = None
    references: list[str] = Field(min_length=1)
    impact: str = Field(min_length=10)
    remediation: str = Field(min_length=10)
    regression_test: str = Field(min_length=10)
    # Where the remediation text came from, so reports can say so.
    remediation_source: Literal["fix-suggestion", "cwe-guidance", "generic"]
    outcome: Outcome = Outcome.needs_review
    basis: Literal["scanner", "ai", "human"] = "scanner"
    human_note: str = ""
    # The independent AI review (M4), when one ran: both stages' replies,
    # verification problems, provider and prompt version. Advisory only.
    ai_review: dict | None = None
    package: str | None = None
    package_version: str | None = None
    advisories: list[str] = Field(default_factory=list)

    @field_validator("evidence")
    @classmethod
    def _evidence_has_text(cls, v: list[Evidence]) -> list[Evidence]:
        if not any(e.message.strip() or e.rule.strip() for e in v):
            raise ValueError("evidence needs a scanner message or rule")
        return v


# --- normalizing one observation -----------------------------------------

_SEVERITY = {"CRITICAL": "critical", "ERROR": "high", "HIGH": "high",
             "WARNING": "medium", "MEDIUM": "medium", "INFO": "low",
             "LOW": "low", "NOTE": "low"}


def severity_of(f: Finding) -> str:
    if f.tool == "osv-scanner":
        # GitHub advisories say LOW / MODERATE / HIGH / CRITICAL
        sev = str(f.extra.get("advisory_severity") or "").upper()
        if sev in ("CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"):
            return {"MODERATE": "medium"}.get(sev, sev.lower())
        try:
            score = float(f.extra.get("cvss") or "")
        except ValueError:
            return "medium"
        return ("critical" if score >= 9 else "high" if score >= 7
                else "medium" if score >= 4 else "low")
    return _SEVERITY.get(str(f.severity).upper(), "medium")


def confidence_of(f: Finding) -> str:
    if f.tool == "osv-scanner":
        return "high"  # exact version match in a lockfile
    c = str(f.extra.get("confidence") or "").lower()
    return c if c in ("high", "medium", "low") else "unknown"


def cwes_of(f: Finding) -> list[str]:
    raw = f.extra.get("cwe")
    items = raw if isinstance(raw, list) else [raw] if raw is not None else []
    out = []
    for item in items:
        c = cwelib.normalize(item)
        if c and c not in out:
            out.append(c)
    return out


def family_of(cwes: list[str]) -> cwelib.Family:
    for c in cwes:
        if not cwelib.is_generic(c) and cwelib.family_of(c) is not cwelib.UNKNOWN:
            return cwelib.family_of(c)
    return cwelib.UNKNOWN


def _span(f: Finding) -> tuple[int, int]:
    start = f.line or 0
    end = f.extra.get("end_line") or start
    return start, max(start, int(end))


# --- merging -------------------------------------------------------------

def same_issue(a: Finding, b: Finding) -> bool:
    """Do two code observations describe the same problem?"""
    if a.path != b.path:
        return False
    (a0, a1), (b0, b1) = _span(a), _span(b)
    if a0 > b1 or b0 > a1:
        return False
    ca, cb = cwes_of(a), cwes_of(b)
    fa, fb = family_of(ca), family_of(cb)
    if fa is not cwelib.UNKNOWN and fa is fb:
        return True
    # A generic CWE describes the same thing less precisely, but only
    # trust that on the exact same line.
    if a0 == b0:
        generic_a = not ca or all(cwelib.is_generic(c) for c in ca)
        generic_b = not cb or all(cwelib.is_generic(c) for c in cb)
        if generic_a and generic_b:
            return a.tool == b.tool and a.rule == b.rule
        return (generic_a and ca and fb is not cwelib.UNKNOWN) or \
               (generic_b and cb and fa is not cwelib.UNKNOWN)
    return False


def group(findings: list[Finding]) -> list[list[Finding]]:
    """Union-find over code observations; dependency observations group by
    lockfile and package version."""
    code = [f for f in findings if f.tool != "osv-scanner"]
    parent = list(range(len(code)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    by_path: dict[str, list[int]] = {}
    for i, f in enumerate(code):
        by_path.setdefault(f.path, []).append(i)
    for idxs in by_path.values():
        for x in range(len(idxs)):
            for y in range(x + 1, len(idxs)):
                if same_issue(code[idxs[x]], code[idxs[y]]):
                    parent[root(idxs[x])] = root(idxs[y])
    groups: dict[int, list[Finding]] = {}
    for i, f in enumerate(code):
        groups.setdefault(root(i), []).append(f)

    deps: dict[tuple, list[Finding]] = {}
    for f in findings:
        if f.tool == "osv-scanner":
            x = f.extra
            deps.setdefault((f.path, x.get("ecosystem"), x.get("name"),
                             x.get("version")), []).append(f)
    return list(groups.values()) + list(deps.values())


# --- building issues -----------------------------------------------------

def _norm_code(text: str) -> str:
    return "\n".join(re.sub(r"\s+", " ", ln).strip() for ln in text.splitlines()
                     if ln.strip())


def _read_lines(root: Path | None, rel: str) -> list[str] | None:
    if root is None:
        return None
    root = root.resolve()
    path = (root / rel).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def fingerprint(kind: str, path: str, family: str, key: str) -> str:
    h = hashlib.sha256(f"{kind}\0{path}\0{family}\0{key}".encode()).hexdigest()
    return h[:24]


def _rule_refs(f: Finding) -> list[str]:
    x = f.extra
    refs = []
    if f.tool == "semgrep":
        if x.get("rule_url"):
            refs.append(x["rule_url"])
        refs += x.get("references", [])
    elif f.tool == "bandit" and x.get("more_info"):
        refs.append(x["more_info"])
    elif f.tool == "osv-scanner" and x.get("advisory"):
        refs.append(f"https://osv.dev/vulnerability/{x['advisory']}")
    return [r for r in refs if isinstance(r, str) and r.startswith("http")]


def _dedupe(items) -> list:
    out = []
    for i in items:
        if i and i not in out:
            out.append(i)
    return out


def build_issue(members: list[Finding], repo: str, commit: str | None,
                versions: dict, root: Path | None) -> Issue:
    first = members[0]
    kind = "dependency" if first.tool == "osv-scanner" else "code"
    all_cwes = _dedupe(c for f in members for c in cwes_of(f))
    fam = cwelib.DEPENDENCY if kind == "dependency" else family_of(all_cwes)
    severity = min((severity_of(f) for f in members), key=SEVERITY_RANK.get)
    confidence = min((confidence_of(f) for f in members), key=CONFIDENCE_RANK.get)
    scanners = _dedupe(f.tool for f in members)

    evidence = [Evidence(
        scanner=f.tool, scanner_version=(versions or {}).get(f.tool),
        rule=f.rule, message=redact(" ".join((f.message or "").split()))[:500],
        severity=severity_of(f), confidence=confidence_of(f), line=f.line,
        cwe=cwes_of(f)) for f in members]

    references = _dedupe([cwelib.link(c) for c in all_cwes if not cwelib.is_generic(c)]
                         + [r for f in members for r in _rule_refs(f)]
                         + list(fam.references))
    if not references:
        references = ["https://cwe.mitre.org/"]

    fixes = _dedupe(f.fix for f in members if f.fix)
    if fixes:
        remediation, source = " ".join(fixes), "fix-suggestion"
    elif fam is not cwelib.UNKNOWN:
        remediation, source = fam.remediation, "cwe-guidance"
    else:
        remediation, source = cwelib.UNKNOWN.remediation, "generic"

    if kind == "dependency":
        x = first.extra
        advisories = _dedupe(f.extra.get("advisory") or f.rule.split(" ")[0]
                             for f in members)
        fp = fingerprint(kind, first.path, fam.key,
                         f"{x.get('ecosystem')}|{x.get('name')}|{x.get('version')}")
        return Issue(
            id=f"J{fp[:10]}", fingerprint=fp, kind=kind, repo=repo, commit=commit,
            path=first.path, title=f"Vulnerable dependency: {x.get('name')} "
            f"{x.get('version')} ({len(advisories)} known "
            f"{'issue' if len(advisories) == 1 else 'issues'})",
            category=fam.key, cwe=all_cwes, severity=severity,
            confidence=confidence, scanners=scanners, evidence=evidence,
            references=references, impact=fam.impact, remediation=remediation,
            regression_test=fam.regression_test, remediation_source=source,
            package=x.get("name"), package_version=x.get("version"),
            advisories=advisories)

    start = min(_span(f)[0] for f in members) or None
    end = max(_span(f)[1] for f in members) or start
    lines = _read_lines(root, first.path)
    excerpt = None
    if lines and start:
        chunk = lines[start - 1:min(end, start + MAX_EXCERPT_LINES - 1)]
        excerpt = redact("\n".join(chunk)) if chunk else None
    key = _norm_code("\n".join(lines[start - 1:end])) if lines and start else ""
    if not key:  # source unavailable: fall back to what the scanners said
        key = "|".join(sorted(f"{f.tool}:{f.rule}" for f in members))
    fp = fingerprint(kind, first.path, fam.key, key)
    title = fam.title if fam is not cwelib.UNKNOWN else _short_rule(first.rule)
    return Issue(
        id=f"J{fp[:10]}", fingerprint=fp, kind=kind, repo=repo, commit=commit,
        path=first.path, start_line=start, end_line=end, title=title,
        category=fam.key, cwe=all_cwes, severity=severity, confidence=confidence,
        scanners=scanners, evidence=evidence, code_excerpt=excerpt,
        references=references, impact=fam.impact, remediation=remediation,
        regression_test=fam.regression_test, remediation_source=source)


def _short_rule(rule: str) -> str:
    return rule.split(".")[-1].replace("-", " ").replace("_", " ").strip() or rule


def rank(issues: list[Issue]) -> list[Issue]:
    return sorted(issues, key=lambda i: (SEVERITY_RANK[i.severity],
                                         CONFIDENCE_RANK[i.confidence],
                                         i.path, i.start_line or 0))


def normalize(findings: list[Finding], root: Path | None, repo: str,
              commit: str | None = None, versions: dict | None = None) -> list[Issue]:
    """Raw scanner findings -> ranked, merged issues. Every finding is
    accounted for in exactly one issue's evidence."""
    issues = [build_issue(g, repo, commit, versions or {}, root)
              for g in group(findings)]
    return rank(issues)
