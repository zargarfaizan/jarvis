"""The scan pipeline: scope check -> clone -> sandboxed scanners -> notes."""

from __future__ import annotations

import datetime as dt
import json
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from jarvis import (cwe, environment, findings, fixes, sandbox, scanners, scope,
                    workspace)
from jarvis.redact import redact
from jarvis.config import Settings
from jarvis.github import GitHub


class OutOfScope(RuntimeError):
    def __init__(self, result: scope.ScopeResult):
        self.result = result
        super().__init__("; ".join(result.reasons))


@dataclass
class ScannerStatus:
    name: str
    status: str          # ok | failed | timed out
    findings: int = 0
    online: bool = False
    detail: str = ""
    duration_s: float | None = None


@dataclass
class ScanReport:
    repo: str
    commit: str | None
    languages: dict
    lockfiles: list[str]
    statuses: list[ScannerStatus] = field(default_factory=list)
    findings: list[scanners.Finding] = field(default_factory=list)
    scanner_versions: dict = field(default_factory=dict)
    image_id: str | None = None
    issues: list = field(default_factory=list)   # findings.Issue, merged
    # Scanners that didn't apply (no matching files or lockfiles), so a
    # report can say "not run" instead of silently omitting them.
    not_applicable: list[str] = field(default_factory=list)
    environment: dict = field(default_factory=dict)


def scan(repo: str, settings: Settings, gh: GitHub, log=print) -> ScanReport:
    tdir = workspace.target_dir(settings.workdir, repo)

    log(f"[1/4] checking scope for {repo}")
    result = scope.check(repo, settings.scope, gh)
    scope.save(result, tdir)
    if not result.allowed:
        raise OutOfScope(result)

    runtime = sandbox.detect_runtime(settings.sandbox.runtime)
    if not sandbox.image_exists(runtime, settings.sandbox.image):
        raise sandbox.SandboxError(
            f"scanner image {settings.sandbox.image} not found; "
            "run `jarvis setup` first")

    log("[2/4] cloning (shallow, hooks off)")
    clone_dir = tdir / "clone"
    workspace.clone(repo, clone_dir)

    report = run_scanners(repo, clone_dir, tdir / "scans", settings,
                          runtime, log)
    sugg = fixes.suggest(clone_dir, report.findings)
    if sugg.patches:
        fixes.write_patch(tdir / "autofix.patch", sugg.patches)
    log("[4/4] writing notes.md")
    write_notes(tdir / "notes.md", report, result)
    return report


def run_scanners(name: str, src_dir: Path, scans_dir: Path, settings: Settings,
                 runtime: str, log=print, step: str = "[3/4]") -> ScanReport:
    """Run every applicable scanner over `src_dir` in the sandbox.

    Shared by `scan` (a cloned public repo) and `audit` (your own local
    checkout). Writes raw scanner output and summary.json to `scans_dir`.
    """
    langs, lockfiles = scanners.detect(src_dir)
    selected = scanners.select(langs, lockfiles)
    report = ScanReport(name, workspace.head_commit(src_dir), dict(langs),
                        sorted(lockfiles))
    if not selected:
        log("      no supported languages or lockfiles found")

    report.not_applicable = [s.name for s in scanners.SCANNERS if s not in selected]
    scans_dir.mkdir(parents=True, exist_ok=True)
    info = sandbox.image_info(runtime, settings.sandbox)
    report.image_id, report.scanner_versions = info.id, info.versions or {}
    report.environment = environment.collect(
        runtime, settings, info, {s.name: s.argv(list(langs)) for s in selected})
    for note in info.notes:
        log(f"      note: {note}")
    log(f"{step} running {len(selected)} scanner(s) in {runtime} sandbox")
    for s in selected:
        mode = "online, dependency lookup only" if s.online else "offline"
        log(f"      {s.name} ({mode})")
        argv = s.argv(list(langs))
        started = time.monotonic()
        res = sandbox.run(runtime, settings.sandbox, src_dir, scans_dir, argv,
                          online=s.online,
                          metrics_name=s.name if info.has_wrapper else None)
        elapsed = round(time.monotonic() - started, 2)
        out_path = scans_dir / s.output
        if s.stdout_to_output:
            out_path.write_text(res.stdout, encoding="utf-8")
        if res.timed_out:
            report.statuses.append(ScannerStatus(s.name, "timed out",
                                                 online=s.online,
                                                 duration_s=elapsed))
            continue
        if res.returncode not in s.ok_codes:
            tail = (res.stderr or res.stdout).strip().splitlines()[-3:]
            report.statuses.append(ScannerStatus(
                s.name, "failed", online=s.online,
                detail=f"exit {res.returncode}: {' | '.join(tail)}",
                duration_s=elapsed))
            continue
        found = s.parse(out_path)
        report.findings.extend(found)
        report.statuses.append(ScannerStatus(s.name, "ok", len(found),
                                             online=s.online,
                                             duration_s=elapsed))

    report.findings = scanners.rank(report.findings)
    fixes.suggest(src_dir, report.findings)           # fills Finding.fix
    report.issues = findings.normalize(report.findings, src_dir, name,
                                       report.commit, report.scanner_versions)
    write_summary(scans_dir / "summary.json", report)
    return report


def write_summary(path: Path, report: ScanReport) -> None:
    data = asdict(report)
    data["findings"] = [asdict(f) for f in report.findings]
    for f in data["findings"]:
        f["message"] = redact(f["message"])
    data["issues"] = [i.model_dump(mode="json") for i in report.issues]
    data["issue_model_version"] = findings.MODEL_VERSION
    data["cwe_reference_version"] = cwe.VERSION
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def write_notes(path: Path, report: ScanReport, result: scope.ScopeResult,
                top: int = 25) -> None:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# {report.repo}",
        "",
        "| | |",
        "|:--|:--|",
        f"| Scanned | {now} |",
        f"| Commit | `{report.commit or 'unknown'}` |",
        f"| Security policy | {result.policy_url or 'none'} |",
        f"| Report through | {result.channel or 'see security policy'} |",
        f"| Languages | {', '.join(f'{k} ({v})' for k, v in Counter(report.languages).most_common()) or 'none detected'} |",
        f"| Lockfiles | {', '.join(report.lockfiles) or 'none'} |",
        "",
        "## Scanners",
        "",
        "| Scanner | Status | Findings | Network |",
        "|:--|:--|--:|:--|",
    ]
    for s in report.statuses:
        net = "lookup only" if s.online else "none"
        status = s.status + (f" ({s.detail})" if s.detail else "")
        lines.append(f"| {s.name} | {status} | {s.findings} | {net} |")

    lines += ["", f"## Top findings ({min(top, len(report.findings))} of "
              f"{len(report.findings)})", ""]
    if not report.findings:
        lines.append("No findings.")
    for f in report.findings[:top]:
        where = f"{f.path}:{f.line}" if f.line else f.path
        msg = redact(" ".join(f.message.split()))[:200]
        lines.append(f"- **{f.severity}** `{f.rule}` ({f.tool}) at `{where}`: {msg}")
        if f.fix:
            lines.append(f"  - Suggested fix: {f.fix}")

    lines += [
        "",
        "## Triage (fill in by hand)",
        "",
        "Scanner output is a lead, not a vulnerability. For each finding "
        "you keep, record the result here.",
        "",
        "| Finding | Reachable from untrusted input? | Already reported? | Verdict |",
        "|:--|:--|:--|:--|",
        "| | | | false positive / duplicate / variant / novel |",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
