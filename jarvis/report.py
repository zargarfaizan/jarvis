"""Reports (M5): one `report.json`, and everything else rendered from it.

`build()` turns an assessment into a pydantic `Report`. Renderers read only
that model, so the Markdown, per-finding pages and CSV can never disagree
with the JSON:

- `report.md`: the developer view, grouped by how far each issue has been
  verified: confirmed by a person, unverified scanner observations,
  AI-labeled (unverified), false positives confirmed by a person, and
  possibly fixed. Every issue says what is wrong, why it matters, where,
  what supports it and how strongly, how to fix it, and what regression
  test to add.
- `findings/<id>.md`: the same per issue, for pasting into a ticket.
- `findings.csv`: one row per issue.

SARIF stays one result per scanner observation (D20): GitHub code scanning
identifies alerts by rule and location, and changing that would close and
reopen every existing alert. Each SARIF result carries its issue id.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
from collections import Counter
from pathlib import Path

from pydantic import BaseModel, Field

from jarvis import __version__
from jarvis.findings import Issue
from jarvis.redact import redact

SCHEMA_VERSION = 1

GROUPS = [
    ("confirmed", "Confirmed by a person",
     {"confirmed_vulnerability", "accepted_risk"},
     "A person reviewed these and confirmed them (or accepted the risk)."),
    ("unverified", "Unverified scanner observations: need review",
     {"needs_review"},
     "Reported by one or more scanners. Not yet checked by a person; some may "
     "be false alarms."),
    ("ai_suspected_vulnerability", "AI-labeled: suspected vulnerabilities (unverified)",
     {"suspected_vulnerability"},
     "An AI analyst and an independent AI challenger agreed these look "
     "exploitable, citing code. A person still has to confirm."),
    ("ai_suspected_false_positive", "AI-labeled: suspected false positives (unverified)",
     {"suspected_false_positive"},
     "An AI analyst and challenger agreed these look safe, citing code. They "
     "are kept in the report and in the gate; only a person can dismiss them."),
    ("false_positive", "False positives confirmed by a person",
     {"confirmed_false_positive"},
     "Listed so the decision stays visible."),
    ("remediated", "Marked remediated by a person", {"remediated"}, ""),
]
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


class ScannerRow(BaseModel):
    name: str
    status: str
    findings: int = 0
    detail: str = ""
    duration_s: float | None = None
    version: str | None = None


class Report(BaseModel):
    schema_version: int = SCHEMA_VERSION
    generated: str
    jarvis_version: str
    kind: str                                   # audit | scan
    target: str
    commit: str | None = None
    assessment_id: str | None = None
    reused_from: str | None = None
    state: str
    mode: str
    verdict: str                                # PASS | FAIL | REPORT ONLY
    fail_on: str | None = None
    changed_since: str | None = None
    authorization: list[dict] = Field(default_factory=list)
    profile: dict = Field(default_factory=dict)
    languages: dict = Field(default_factory=dict)
    lockfiles: list[str] = Field(default_factory=list)
    scanners: list[ScannerRow] = Field(default_factory=list)
    not_applicable: list[str] = Field(default_factory=list)
    not_in_mode: list[str] = Field(default_factory=list)
    image_id: str | None = None
    rules: dict = Field(default_factory=dict)
    issues: list[Issue] = Field(default_factory=list)
    issues_outside_change: int = 0
    blocking: list[str] = Field(default_factory=list)       # issue ids
    possibly_fixed: list[dict] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    metrics: dict = Field(default_factory=dict)
    links: dict = Field(default_factory=dict)               # base URL for source links


# --- building ----------------------------------------------------------------------

def evidence_strength(issue: Issue) -> str:
    """How much stands behind an issue, in plain words. Not a verdict."""
    if issue.basis == "human":
        return "confirmed by a person"
    scanners = set(issue.scanners)
    if issue.kind == "dependency":
        return "published advisory for this exact version"
    if len(scanners) >= 2:
        return "strong: independent scanners agree"
    if issue.confidence == "high":
        return "moderate: one scanner, high-confidence rule"
    if issue.confidence == "medium":
        return "moderate: one scanner, medium-confidence rule"
    return "weak: one scanner, low or unknown rule confidence"


SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def limitations(report, changed_since: str | None, ai: dict | None) -> list[str]:
    out = []
    for s in report.statuses:
        if s.status != "ok":
            out.append(f"{s.name} {s.status}" + (f" ({s.detail})" if s.detail else "")
                       + ": its kind of issue may be missing from this report.")
    if getattr(report, "suppression_files", None):
        out.append("The repository's own suppression files were honored: "
                   + ", ".join(report.suppression_files) + ". Review them; they can "
                   "hide findings.")
    if report.not_in_mode:
        out.append(f"Not run in {report.mode} mode: {', '.join(report.not_in_mode)}.")
    if report.mode == "quick":
        out.append("Quick mode uses only high- and medium-confidence rules; it misses "
                   "more than standard mode (about half of labeled cases in the "
                   "benchmark).")
    if changed_since:
        out.append(f"Only issues in files changed since `{changed_since}` are listed; "
                   "the whole tree was scanned.")
    out.append("Static analysis cannot see runtime configuration, deployed "
               "infrastructure, or business logic; no dynamic testing was done.")
    if not ai:
        out.append("No AI review ran; outcomes come from scanners and your own "
                   "verdicts only.")
    else:
        if ai.get("status") != "complete":
            out.append(f"AI review {ai.get('status')}"
                       + (f": {ai['reason']}" if ai.get("reason") else "") + ".")
        out.append("AI review accuracy has not been measured with a real model in "
                   "Jarvis's own tests; treat AI labels as leads.")
    return out


def build(report, *, kind: str, target: str, fail_on: str | None = None,
          changed_since: str | None = None, changed: set[str] | None = None,
          authorization: dict | None = None, profile: dict | None = None,
          link_base: str | None = None, blocked: list | None = None) -> Report:
    issues = list(report.issues)
    outside = 0
    if changed is not None:
        kept = [i for i in issues if i.path in changed or i.kind == "dependency"]
        outside = len(issues) - len(kept)
        issues = kept
    issues.sort(key=lambda i: (-SEV_RANK[i.severity], i.path, i.start_line or 0))
    # The gate is unchanged from earlier versions (backward compatible): it
    # counts raw scanner observations at or above --fail-on. An issue is
    # marked blocking when it contains one of those observations.
    keys = {(f.tool, f.path, f.line, f.rule) for f in (blocked or [])}
    blocking = [i.id for i in issues
                if any((e.scanner, i.path, e.line, e.rule) in keys for e in i.evidence)]
    if fail_on in (None, "none"):
        verdict = "REPORT ONLY"
    else:
        verdict = "FAIL" if blocked else "PASS"
    versions = report.scanner_versions or {}
    ai = (report.metrics or {}).get("ai_review")
    auth = [{"method": m, "allowed": d.allowed, "basis": d.basis,
             "reasons": list(d.reasons)} for m, d in (authorization or {}).items()]
    return Report(
        generated=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        jarvis_version=__version__, kind=kind, target=target, commit=report.commit,
        assessment_id=report.assessment_id, reused_from=report.reused_from,
        state=report.state, mode=report.mode, verdict=verdict, fail_on=fail_on,
        changed_since=changed_since, authorization=auth, profile=profile or {},
        languages=dict(report.languages), lockfiles=list(report.lockfiles),
        scanners=[ScannerRow(name=s.name, status=s.status, findings=s.findings,
                             detail=s.detail or "", duration_s=s.duration_s,
                             version=versions.get(s.name))
                  for s in report.statuses],
        not_applicable=list(report.not_applicable), not_in_mode=list(report.not_in_mode),
        image_id=report.image_id,
        rules={k: v for k, v in versions.items() if k in ("semgrep_rules", "quick_rules")},
        issues=issues, issues_outside_change=outside, blocking=blocking,
        possibly_fixed=list(report.possibly_fixed or []),
        limitations=limitations(report, changed_since, ai),
        metrics=dict(report.metrics or {}),
        links={"base": link_base} if link_base else {})


def github_link_base(repo: str, commit: str | None) -> str | None:
    return f"https://github.com/{repo}/blob/{commit}/" if commit else None


# --- Markdown -------------------------------------------------------------------------

def _where(rep: Report, i: Issue) -> str:
    loc = f"{i.path}:{i.start_line}" if i.start_line else i.path
    base = rep.links.get("base")
    if base and i.start_line:
        end = f"-L{i.end_line}" if i.end_line and i.end_line != i.start_line else ""
        return f"[`{loc}`]({base}{i.path}#L{i.start_line}{end})"
    return f"`{loc}`"


def issue_markdown(rep: Report, i: Issue, heading: str = "###") -> list[str]:
    block = "BLOCKING " if i.id in rep.blocking else ""
    cwe = ", ".join(i.cwe) if i.cwe else "no CWE"
    out = [f"{heading} {block}{i.severity.upper()}: {redact(i.title)} ({i.id})", "",
           f"- **Where:** {_where(rep, i)}",
           f"- **Category:** {i.category} ({cwe})",
           f"- **Status:** {i.outcome.value.replace('_', ' ')} (basis: {i.basis})",
           f"- **Evidence:** {evidence_strength(i)}; "
           f"{len(i.evidence)} observation(s) from {', '.join(i.scanners)}"]
    if i.kind == "dependency":
        out.append(f"- **Package:** {i.package} {i.package_version}"
                   + (f"; advisories {', '.join(i.advisories[:6])}" if i.advisories else ""))
    out += ["", f"**Why it matters.** {redact(i.impact)}", ""]
    out.append("**What the scanners saw.**")
    for e in i.evidence[:6]:
        line = f" line {e.line}" if e.line else ""
        out.append(f"- {e.scanner} `{e.rule}` ({e.severity}, {e.confidence} confidence)"
                   f"{line}: {redact(' '.join(e.message.split()))[:300]}")
    if len(i.evidence) > 6:
        out.append(f"- and {len(i.evidence) - 6} more")
    if i.code_excerpt:
        out += ["", "```", redact(i.code_excerpt.rstrip()), "```"]
    src = {"fix-suggestion": "specific fix", "cwe-guidance": "guidance for this weakness",
           "generic": "general guidance"}[i.remediation_source]
    out += ["", f"**How to fix** ({src}). {redact(i.remediation)}", "",
            f"**Regression test.** {redact(i.regression_test)}"]
    ai = i.ai_review or {}
    if ai.get("status") == "reviewed":
        a, c = ai.get("analyst") or {}, ai.get("challenger") or {}
        out += ["", "**AI review (unverified).**"]
        if a:
            out.append(f"- Analyst: {a.get('verdict')}. "
                       + redact(" ".join(str(a.get("reasoning", "")).split()))[:500])
            for f in (a.get("facts") or [])[:4]:
                out.append(f"  - `{f['file']}:{f['line']}`: {redact(f['claim'])[:200]}")
            if a.get("missing_information"):
                out.append("  - Missing: " + "; ".join(a["missing_information"])[:300])
        if c:
            out.append(f"- Challenger: {c.get('position')}. "
                       + redact(" ".join(str(c.get("strongest_counterargument", "")).split()))[:500])
        for p in ai.get("verification_problems") or []:
            out.append(f"- Evidence check failed: {p}")
    elif ai.get("status"):
        out += ["", f"AI review: {ai['status']}."]
    if i.human_note:
        out += ["", f"**Reviewer note.** {redact(i.human_note)}"]
    out += ["", "**References.** " + ", ".join(i.references[:6]), ""]
    return out


def to_markdown(rep: Report, top: int = 200) -> str:
    counts = Counter(i.outcome.value for i in rep.issues)
    sev = Counter(i.severity for i in rep.issues)
    what = "audit" if rep.kind == "audit" else "scan"
    lines = [f"# Jarvis {what}: {rep.verdict}", "",
             "| | |", "|:--|:--|",
             f"| Target | `{rep.target}` |",
             f"| Commit | `{rep.commit or 'unknown'}` |",
             f"| Generated | {rep.generated} (Jarvis {rep.jarvis_version}) |",
             f"| Assessment | `{rep.assessment_id or 'n/a'}`"
             + (f", results reused from `{rep.reused_from}`" if rep.reused_from else "") + " |",
             f"| Mode | {rep.mode} |",
             "| Gate | " + (f"fail on `{rep.fail_on}`" if rep.fail_on else "none") + " |",
             "| Findings shown | " + (f"files changed since `{rep.changed_since}`"
                                       if rep.changed_since else "whole tree") + " |",
             "", "## Summary", ""]
    lines.append(f"{len(rep.issues)} issue(s): "
                 + ", ".join(f"{sev[s]} {s}" for s in SEVERITY_ORDER if sev[s]) + "."
                 if rep.issues else "No issues found.")
    if rep.issues:
        lines += ["", "| Status | Issues |", "|:--|--:|"]
        for key, title, outcomes, _ in GROUPS:
            n = sum(counts[o] for o in outcomes)
            if n:
                lines.append(f"| {title} | {n} |")
    if rep.blocking:
        lines += ["", f"**{len(rep.blocking)} issue(s) fail the gate** (an observation "
                      f"at severity `{rep.fail_on}` or higher). To clear a false positive "
                      "from the gate, suppress it in the code with a reason "
                      "(`# nosemgrep`, `# nosec`) so the decision is reviewed."]
    first = [i for i in rep.issues if i.outcome.value not in
             ("confirmed_false_positive", "remediated", "suspected_false_positive")][:5]
    if first:
        lines += ["", "Fix first:", ""]
        for i in first:
            lines.append(f"1. **{i.severity}** {redact(i.title)} at {_where(rep, i)} ({i.id})")

    lines += ["", "## Scope and method", ""]
    for a in rep.authorization:
        lines.append(f"- {a['method']}: {'allowed' if a['allowed'] else 'not allowed'}"
                     + (f" ({'; '.join(a['reasons'])})" if a["reasons"] else ""))
    lines.append(f"- Languages: {', '.join(f'{k} ({v})' for k, v in Counter(rep.languages).most_common()) or 'none detected'}")
    lines.append(f"- Lockfiles: {', '.join(rep.lockfiles) or 'none'}")
    if rep.rules:
        lines.append("- Rules: " + ", ".join(f"{k} {v}" for k, v in rep.rules.items()))
    if rep.image_id:
        lines.append(f"- Scanner image: `{rep.image_id[:19]}`")
    if rep.profile:
        lines += ["", "### Application profile (from the code, no AI)", ""]
        for k, v in rep.profile.items():
            if v:
                lines.append(f"- {k}: {v}")

    lines += ["", "## Coverage", "", "| Scanner | Version | Status | Observations | Time |",
              "|:--|:--|:--|--:|--:|"]
    for s in rep.scanners:
        status = s.status + (f" ({s.detail})" if s.detail else "")
        t = f"{s.duration_s:.1f}s" if s.duration_s is not None else ""
        lines.append(f"| {s.name} | {s.version or ''} | {status} | {s.findings} | {t} |")
    if rep.not_applicable:
        lines.append(f"\nNot applicable (no matching files): {', '.join(rep.not_applicable)}.")

    shown = 0
    for key, title, outcomes, intro in GROUPS:
        group = [i for i in rep.issues if i.outcome.value in outcomes]
        if not group:
            continue
        lines += ["", f"## {title} ({len(group)})", ""]
        if intro:
            lines += [intro, ""]
        for i in group:
            if shown >= top:
                break
            lines += issue_markdown(rep, i)
            shown += 1
    if shown < len(rep.issues):
        lines += ["", f"{len(rep.issues) - shown} more issue(s) in `report.json` and "
                      "`findings.csv`."]
    if rep.issues_outside_change:
        lines += ["", f"{rep.issues_outside_change} issue(s) in unchanged files are not "
                      "listed (see `--changed-since`)."]
    if rep.possibly_fixed:
        lines += ["", f"## Possibly fixed ({len(rep.possibly_fixed)})", "",
                  "Present in the previous assessment, gone now. Confirm with "
                  "`jarvis triage <id> --status remediated`.", ""]
        for p in rep.possibly_fixed:
            lines.append(f"- `{p['id']}` {redact(p['title'])} at `{p['path']}:{p.get('start_line')}`")

    lines += ["", "## Limitations", ""] + [f"- {x}" for x in rep.limitations]
    m = rep.metrics
    lines += ["", "## Time and resources", ""]
    if m.get("wall_seconds") is not None:
        lines.append(f"- Total time: {m['wall_seconds']}s (cache {m.get('cache', 'n/a')})")
    ai = m.get("ai_review")
    if ai:
        lines.append(f"- AI review: provider {ai['provider']}, {ai['calls']} call(s), "
                     f"{ai['input_tokens']} input and {ai['output_tokens']} output tokens, "
                     f"{ai['seconds']}s"
                     + (f", ${ai['cost_usd']:.4f}" if ai.get("cost_usd") is not None
                        else " (no per-call cost on a subscription or local model)"))
    lines += ["", "Scanner output is a lead, not a confirmed vulnerability. Record your "
                  "decision with `jarvis triage <id> --status ...`; it is kept for later "
                  "runs. Jarvis never applies a fix or hides an issue.", ""]
    return "\n".join(lines)


# --- CSV and per-finding pages ----------------------------------------------------------

CSV_FIELDS = ["id", "severity", "outcome", "basis", "blocking", "title", "category", "cwe",
              "path", "start_line", "end_line", "scanners", "evidence_strength",
              "package", "package_version", "advisories", "remediation", "regression_test",
              "fingerprint"]


def to_csv(rep: Report) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    w.writeheader()
    for i in rep.issues:
        w.writerow({"id": i.id, "severity": i.severity, "outcome": i.outcome.value,
                    "basis": i.basis, "blocking": i.id in rep.blocking,
                    "title": _cell(i.title), "category": i.category,
                    "cwe": " ".join(i.cwe), "path": i.path, "start_line": i.start_line,
                    "end_line": i.end_line, "scanners": " ".join(i.scanners),
                    "evidence_strength": evidence_strength(i), "package": i.package or "",
                    "package_version": i.package_version or "",
                    "advisories": " ".join(i.advisories),
                    "remediation": _cell(i.remediation),
                    "regression_test": _cell(i.regression_test),
                    "fingerprint": i.fingerprint})
    return buf.getvalue()


def _cell(text: str) -> str:
    """Redacted, and safe to open in a spreadsheet (no formula injection)."""
    t = redact(" ".join(str(text).split()))
    return "'" + t if t[:1] in ("=", "+", "-", "@", "\t", "\r") else t


def write_all(rep: Report, out_dir: Path) -> dict[str, Path]:
    """report.json, report.md, findings.csv and findings/<id>.md."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / "report.json", "md": out_dir / "report.md",
             "csv": out_dir / "findings.csv"}
    data = _redact_tree(json.loads(rep.model_dump_json()))
    paths["json"].write_text(json.dumps(data, indent=2), encoding="utf-8")
    paths["md"].write_text(to_markdown(rep), encoding="utf-8")
    paths["csv"].write_text(to_csv(rep), encoding="utf-8")
    fdir = out_dir / "findings"
    fdir.mkdir(exist_ok=True)
    for old in fdir.glob("J*.md"):
        old.unlink()
    for i in rep.issues:
        (fdir / f"{i.id}.md").write_text("\n".join(issue_markdown(rep, i, "#")),
                                         encoding="utf-8")
    return paths


def _redact_tree(v):
    if isinstance(v, str):
        return redact(v)
    if isinstance(v, list):
        return [_redact_tree(x) for x in v]
    if isinstance(v, dict):
        return {k: _redact_tree(x) for k, x in v.items()}
    return v


def load(path: Path) -> Report:
    return Report.model_validate_json(Path(path).read_text(encoding="utf-8"))
