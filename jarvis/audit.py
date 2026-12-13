"""Own-code mode: scan a local checkout you own, for use as a CI gate.

`jarvis scan` is for other people's public projects, so it insists on a
scope check and a disclosure channel first. `jarvis audit` is for code you
already have on disk and are responsible for, such as your own app in a CI
job. It skips the GitHub scope check (there is nobody to disclose to but
yourself) and never clones or fetches anything; every other protection
stays the same: scanners run in the same locked-down container, the source
is mounted read-only, and only the dependency audit gets network access.

Typical CI use:

    jarvis audit . --changed-since origin/main --fail-on high --sarif jarvis.sarif

That scans the whole tree (so findings have full context), reports only
findings in files changed since `origin/main`, and exits with code 4 if any
of them are HIGH or worse.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from jarvis import auditlog, authz, safegit, sandbox, scanners
from jarvis.config import Settings
from jarvis.errors import JarvisError
from jarvis.pipeline import ScanReport
from jarvis.redact import redact

# How strict the gate is. Each level fails on that rank or anything worse
# (see scanners.SEVERITY_ORDER: 0 critical, 1 high, 2 medium/dependency, 3 low).
FAIL_LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3}
FAIL_CHOICES = [*FAIL_LEVELS, "none"]

EXIT_GATE_FAILED = 4

SARIF_LEVEL = {0: "error", 1: "error", 2: "warning", 3: "note"}


class AuditError(JarvisError):
    pass


def resolve_root(path: Path) -> Path:
    root = path.resolve()
    if not root.is_dir():
        raise AuditError(f"{path} is not a folder",
                         "pass the folder that holds your project's code")
    return root


def changed_files(root: Path, since: str) -> set[str]:
    """Files added, copied, modified or renamed between `since` and HEAD.

    Uses the merge base (`since...HEAD`), so on a pull request it means
    "what this branch changed", not "everything that differs from main".
    Paths are relative to `root`.
    """
    p = safegit.changed_files(root, since)
    if p.returncode != 0:
        raise AuditError(
            f"could not diff against {since!r}: {p.stderr.strip()} "
            "(in CI, check out with fetch-depth: 0 so the base branch exists)")
    return {line.strip() for line in p.stdout.splitlines() if line.strip()}


# CI systems that say which branch a pull request targets (A8).
BASE_BRANCH_VARS = ("GITHUB_BASE_REF", "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
                    "BITBUCKET_PR_DESTINATION_BRANCH", "SYSTEM_PULLREQUEST_TARGETBRANCH")


def _ref_exists(root: Path, ref: str) -> bool:
    p = safegit.run(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], cwd=root,
                    timeout=30)
    return p.returncode == 0


def resolve_base(root: Path, value: str | None, env: dict | None = None,
                 log=print) -> str | None:
    """`--changed-since auto`: the pull request's base branch when a CI
    system names one, else origin/main or origin/master if present, else
    the whole tree (with a message). Any other value is used as given."""
    if value != "auto":
        return value
    env = os.environ if env is None else env
    for var in BASE_BRANCH_VARS:
        branch = (env.get(var) or "").strip().removeprefix("refs/heads/")
        if branch:
            ref = f"origin/{branch}"
            if _ref_exists(root, ref):
                log(f"      --changed-since auto: {ref} (from {var})")
                return ref
            raise AuditError(f"{var} names {branch!r} but {ref} is not available "
                             "(in CI, check out with fetch-depth: 0)")
    for ref in ("origin/main", "origin/master"):
        if _ref_exists(root, ref):
            log(f"      --changed-since auto: {ref} (no pull request base found)")
            return ref
    log("      --changed-since auto: no base branch found; reporting the whole tree")
    return None


def only_changed(findings: list[scanners.Finding],
                 changed: set[str]) -> list[scanners.Finding]:
    """Keep findings in changed files. A dependency finding is kept when its
    lockfile changed, i.e. the change added or bumped a dependency."""
    return [f for f in findings if f.path in changed]


def rank_of(f: scanners.Finding) -> int:
    return scanners.SEVERITY_ORDER.get(f.severity, 4)


def blocking(findings: list[scanners.Finding],
             fail_on: str) -> list[scanners.Finding]:
    if fail_on == "none":
        return []
    limit = FAIL_LEVELS[fail_on]
    return [f for f in findings if rank_of(f) <= limit]


def audit(path: Path, settings: Settings, out_dir: Path,
          changed_since: str | None = None, log=print, mode: str = "standard",
          use_cache: bool = True, resume_id: str | None = None,
          meta: dict | None = None, review_provider: str | None = None):
    """Run the scanners over a local checkout. Returns (report, findings),
    where `findings` is filtered to changed files when asked."""
    root = resolve_root(path)
    changed = changed_files(root, changed_since) if changed_since else None

    runtime = sandbox.detect_runtime(settings.sandbox.runtime)
    if not sandbox.image_exists(runtime, settings.sandbox.image):
        raise sandbox.SandboxError(
            f"scanner image {settings.sandbox.image} not found",
            "run `jarvis setup` first (once; takes a few minutes)")

    log(f"[1/3] auditing {root} (local folder, read only, no clone)")
    if changed is not None:
        log(f"      {len(changed)} file(s) changed since {changed_since}")
    audit_log = auditlog.AuditLog(settings.audit_log_path())
    engagements = authz.load_engagements(settings.engagements_path(), audit_log)
    decisions = {m: authz.authorize(f"local:{root}", m, engagements=engagements,
                                    log=audit_log)
                 for m in ("static", "dependency")}
    from jarvis import assess
    log(f"      mode: {mode} ({scanners.MODE_EXPECTATIONS[mode]})")
    report = assess.run(kind="audit", target=f"local:{root}", name=root.name,
                        src_dir=root, scans_dir=out_dir / "scans", settings=settings,
                        runtime=runtime, decisions=decisions, audit_log=audit_log,
                        mode=mode, use_cache=use_cache, resume_id=resume_id,
                        args={"path": str(root), "out_dir": str(out_dir),
                              "changed_since": changed_since, "mode": mode,
                              "review": review_provider, **(meta or {})},
                        review_provider=review_provider, log=log)
    audit_log.write("report", target=f"local:{root}", path=str(out_dir),
                    state=report.state)

    findings = report.findings
    if changed is not None:
        findings = only_changed(findings, changed)
    # For the report: not part of summary.json.
    report._ctx = {"root": root, "changed": changed, "decisions": decisions}
    log("[3/3] writing report")
    return report, findings


def write_report(path: Path, report: ScanReport,
                 findings: list[scanners.Finding], fail_on: str,
                 changed_since: str | None, top: int = 50,
                 suggestions=None, ai_fixes=None, ai_skipped=None) -> None:
    """report.json, report.md, findings.csv and findings/<id>.md (M5), with
    fix suggestions and the raw scanner observations appended to report.md."""
    from jarvis import context, report as rpt
    ctx = getattr(report, "_ctx", {})
    root = ctx.get("root")
    profile = {}
    if root:
        p = context.profile(root)
        profile = {"Frameworks": "; ".join(f"{k} ({v})" for k, v in p.frameworks.items()),
                   "Databases": "; ".join(f"{k} ({v})" for k, v in p.databases.items()),
                   "Entry points found": len(p.entry_points),
                   "Authentication markers": "; ".join(p.auth[:4]) or "none found",
                   "Infrastructure": "; ".join(f"{k} ({v})" for k, v in p.infrastructure.items())}
    blocked = blocking(findings, fail_on)
    rep = rpt.build(report, kind="audit", target=f"local:{root}" if root else report.repo,
                    fail_on=fail_on, changed_since=changed_since,
                    changed=ctx.get("changed"), authorization=ctx.get("decisions"),
                    profile=profile, blocked=blocked)
    rpt.write_all(rep, path.parent)
    lines = [rpt.to_markdown(rep).rstrip()]

    if suggestions and suggestions.upgrades:
        lines += ["", "## Dependency upgrades", "",
                  "| Package | Lockfile | Now | Upgrade to | Issues fixed |",
                  "|:--|:--|:--|:--|:--|"]
        for u in suggestions.upgrades:
            target = (f"{u.target}+" + (" (major)" if u.major_bump else "")
                      if u.target else "no fix yet")
            fixed = f"{u.fixed} of {u.total}"
            lines.append(f"| {u.name} | `{u.lockfile}` | {u.current} | "
                         f"{target} | {fixed} |")
    if suggestions and suggestions.patches:
        n = sum(len(p.findings) for p in suggestions.patches)
        lines += ["", f"Semgrep autofixes for {n} finding(s) are in "
                  "`autofix.patch`. Review it, then run `git apply autofix.patch`."]
    lines += review_section(report)
    manual = [a for a in (ai_fixes or []) if a.patch and not a.applies]
    if manual or ai_skipped:
        lines += _ai_section(manual, ai_skipped or [])

    ai_by_finding = {id(a.finding): a for a in (ai_fixes or [])}
    lines += ["", f"## Appendix: raw scanner observations ({min(top, len(findings))} "
              f"of {len(findings)})", "",
              "Every observation as the scanners reported it, before merging. "
              "The gate counts these.", ""]
    if not findings:
        lines.append("No findings.")
    for f in findings[:top]:
        mark = "BLOCKING " if f in blocked else ""
        where = f"{f.path}:{f.line}" if f.line else f.path
        msg = redact(" ".join(f.message.split()))[:200]
        lines.append(f"- {mark}**{f.severity}** `{f.rule}` ({f.tool}) "
                     f"at `{where}`: {msg}")
        if f.fix:
            lines.append(f"  - Fix: {f.fix}")
        a = ai_by_finding.get(id(f))
        if a:
            lines.append(_ai_line(a))
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def review_section(report: ScanReport) -> list[str]:
    """How the independent AI review went. The per-issue AI reasoning is in
    each issue above; nothing here is verified."""
    m = (report.metrics or {}).get("ai_review")
    if not m:
        return []
    out = ["", "## Independent AI review (unverified)", "",
           f"Provider `{m['provider']}`" + (f", model `{m['model']}`" if m.get("model") else "")
           + f"; {m['reviewed']} reviewed, {m['from_cache']} from earlier reviews, "
           f"{m['not_reviewed_budget']} not reviewed (budget), "
           f"{m['rejected_citations']} with unverifiable evidence (kept as needs review). "
           f"Status: {m['status']}" + (f" ({m['reason']})" if m.get("reason") else "") + "."]
    if m.get("outcomes"):
        out.append("Outcomes: " + ", ".join(f"{k.replace('_', ' ')} {v}"
                                             for k, v in sorted(m["outcomes"].items())) + ".")
    out += ["", "AI outcomes are leads for a person. Only a person can confirm a "
            "vulnerability or a false positive (`jarvis triage`)."]
    if m["status"] == "paused":
        out += ["", f"Review paused; continue with `jarvis resume {report.assessment_id}`."]
    if m.get("packs_written"):
        out += ["", f"{m['packs_written']} review pack(s) written to `review-packs/`; "
                "review them, then `jarvis review import review-packs` and run again."]
    return out


def _ai_line(a) -> str:
    if a.error:
        return f"  - AI fix: not available ({a.error})"
    status = ("patch in `ai-fix.patch`" if a.applies else
              "patch below needs a manual edit" if a.patch else "no patch")
    expl = redact(" ".join(a.explanation.split()))
    return f"  - AI fix ({a.verdict or 'no verdict'}, {status}): {expl}"


def _ai_section(manual, skipped) -> list[str]:
    out = ["", "## AI fix suggestions", "",
           "Suggestions from a model, made from a short excerpt of each file. "
           "Read every patch before applying it; nothing was changed for you."]
    for a in manual:
        f = a.finding
        out += ["", f"### `{f.path}:{f.line}` {f.rule} (did not apply cleanly)",
                "", "```diff", redact(a.patch.rstrip("\n")), "```"]
    if skipped:
        out += ["", "Not sent to the model:", ""]
        for f, reason in skipped:
            where = f"{f.path}:{f.line}" if f.line else f.path
            out.append(f"- `{where}` {f.rule}: {reason}")
    return out


def to_sarif(findings: list[scanners.Finding], issues: list | None = None) -> dict:
    """SARIF 2.1.0, one run per tool, for GitHub code scanning upload. One
    result per scanner observation keeps alert identities stable (D20); each
    result names the merged issue it belongs to."""
    owner = {}
    for i in issues or []:
        for e in i.evidence:
            owner.setdefault((e.scanner, i.path, e.line, e.rule), i)
    by_tool: dict[str, list[scanners.Finding]] = {}
    for f in findings:
        by_tool.setdefault(f.tool, []).append(f)
    runs = []
    for tool, items in sorted(by_tool.items()):
        results = []
        for f in items:
            region = {"startLine": f.line} if f.line else {}
            loc = {"physicalLocation": {
                "artifactLocation": {"uri": f.path or "."}}}
            if region:
                loc["physicalLocation"]["region"] = region
            results.append({
                "ruleId": f.rule,
                "level": SARIF_LEVEL.get(rank_of(f), "note"),
                "message": {"text": redact(f.message or f.rule) +
                            (f"\n\nSuggested fix: {f.fix}" if f.fix else "")},
                "locations": [loc],
            })
            i = owner.get((f.tool, f.path, f.line, f.rule))
            if i is not None:
                results[-1]["properties"] = {
                    "jarvisIssue": i.id, "jarvisOutcome": i.outcome.value,
                    "jarvisEvidenceStrength": _strength(i)}
        runs.append({
            "tool": {"driver": {"name": f"jarvis/{tool}",
                                "informationUri": "https://github.com/zargarfaizan/jarvis"}},
            "results": results,
        })
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": runs}


def _strength(issue) -> str:
    from jarvis.report import evidence_strength
    return evidence_strength(issue)


def write_sarif(path: Path, findings: list[scanners.Finding], issues: list | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_sarif(findings, issues), indent=2), encoding="utf-8")
