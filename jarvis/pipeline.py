"""The scan pipeline: scope check -> clone -> sandboxed scanners -> notes."""

from __future__ import annotations

import datetime as dt
import json
import shutil
import time
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from jarvis import (auditlog, authz, cwe, environment, findings, fixes, sandbox,
                    scanners, scope, workspace)
from jarvis.errors import JarvisError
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
    state: str = "complete"   # complete | incomplete | interrupted


def scan(repo: str, settings: Settings, gh: GitHub, log=print) -> ScanReport:
    tdir = workspace.target_dir(settings.workdir, repo)

    log(f"[1/4] checking scope for {repo}")
    audit_log = auditlog.AuditLog(settings.audit_log_path())
    result = scope.check(repo, settings.scope, gh)
    scope.save(result, tdir)
    engagements = authz.load_engagements(settings.engagements_path(), audit_log)
    decisions = {m: authz.authorize(f"github:{repo}", m,
                                    denylist=settings.scope.denylist,
                                    engagements=engagements,
                                    public_scope_ok=result.allowed, log=audit_log)
                 for m in ("static", "dependency")}
    if not decisions["static"].allowed:
        raise OutOfScope(result)
    if not result.allowed:
        log(f"      allowed by engagement {decisions['static'].engagement} "
            "(public-source check did not pass)")

    runtime = sandbox.detect_runtime(settings.sandbox.runtime)
    if not sandbox.image_exists(runtime, settings.sandbox.image):
        raise sandbox.SandboxError(
            f"scanner image {settings.sandbox.image} not found; "
            "run `jarvis setup` first")

    log("[2/4] cloning (shallow, hooks off)")
    clone_dir = tdir / "clone"
    workspace.clone(repo, clone_dir)

    report = run_scanners(repo, clone_dir, tdir / "scans", settings,
                          runtime, log, decisions=decisions, audit=audit_log)
    sugg = fixes.suggest(clone_dir, report.findings)
    if sugg.patches:
        fixes.write_patch(tdir / "autofix.patch", sugg.patches)
    log("[4/4] writing notes.md")
    write_notes(tdir / "notes.md", report, result)
    audit_log.write("report", target=f"github:{repo}", path=str(tdir / "notes.md"),
                    state=report.state)
    return report


class Interrupted(JarvisError):
    """The run was stopped (Ctrl-C or a STOP file). Partial results are saved."""


def stop_requested(settings: Settings) -> bool:
    """An emergency stop: create a file named STOP in the work folder."""
    return (Path(settings.workdir) / "STOP").exists()


def mirror_lockfiles(src_dir: Path, dest: Path) -> list[str]:
    """Copy only lockfiles and manifests, keeping their paths, so the
    networked dependency audit never sees the source code."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    copied = []
    for path in scanners.walk(src_dir):
        if path.name in scanners.LOCKFILES:
            rel = path.relative_to(src_dir)
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest / rel)
            copied.append(str(rel))
    return sorted(copied)


LOCKFILE_ECOSYSTEM = {
    "requirements.txt": "PyPI", "poetry.lock": "PyPI", "Pipfile.lock": "PyPI",
    "uv.lock": "PyPI", "package-lock.json": "npm", "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm", "go.mod": "Go", "Cargo.lock": "crates.io",
    "pom.xml": "Maven", "gradle.lockfile": "Maven", "Gemfile.lock": "RubyGems",
    "composer.lock": "Packagist", "packages.lock.json": "NuGet"}


def ecosystems_for(lockfiles) -> set[str]:
    return {LOCKFILE_ECOSYSTEM.get(Path(f).name, f"unknown:{Path(f).name}")
            for f in lockfiles}


def _read_marker(db_dir: Path) -> dict:
    try:
        data = json.loads((db_dir / ".downloaded").read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def osv_db_fresh(db_dir: Path, max_age_hours: int, needed: set[str]) -> bool:
    """The cached database can be used offline only if it was downloaded
    recently and covers every ecosystem this project uses."""
    m = _read_marker(db_dir)
    try:
        age = time.time() - float(m.get("time", ""))
    except ValueError:
        return False
    return 0 <= age < max_age_hours * 3600 and needed <= set(m.get("ecosystems", []))


def record_osv_download(db_dir: Path, max_age_hours: int, ecosystems: set[str]) -> None:
    m = _read_marker(db_dir)
    previous = set(m.get("ecosystems", [])) if osv_db_fresh(db_dir, max_age_hours, set()) \
        else set()
    (db_dir / ".downloaded").write_text(json.dumps(
        {"time": time.time(), "ecosystems": sorted(previous | ecosystems)}))


def run_scanners(name: str, src_dir: Path, scans_dir: Path, settings: Settings,
                 runtime: str, log=print, step: str = "[3/4]",
                 decisions: dict | None = None, audit=None) -> ScanReport:
    """Run every applicable, authorized scanner over `src_dir` in the sandbox.

    Shared by `scan` (a cloned public repo) and `audit` (your own local
    checkout). `decisions` maps method ("static", "dependency") to an
    authz.Decision; a scanner whose method isn't allowed is reported as
    skipped. Writes raw scanner output and summary.json to `scans_dir`.
    """
    audit = audit or auditlog.NullLog()
    decisions = decisions or {}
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
    run_id = uuid.uuid4().hex[:12]
    commands = {s.name: s.argv(list(langs)) for s in selected}
    report.environment = environment.collect(runtime, settings, info, commands)
    for note in info.notes:
        log(f"      note: {note}")
    log(f"{step} running {len(selected)} scanner(s) in {runtime} sandbox")
    try:
        for s in selected:
            if stop_requested(settings):
                raise Interrupted("stopped: a STOP file is in the work folder",
                                  "delete the STOP file to run again")
            method = "dependency" if s.online else "static"
            decision = decisions.get(method)
            if decision is None or not decision.allowed:
                why = "; ".join(decision.reasons) if decision else "no authorization"
                report.statuses.append(ScannerStatus(
                    s.name, "skipped", online=s.online,
                    detail=f"not authorized: {why}"))
                log(f"      {s.name}: skipped (not authorized)")
                continue
            argv, src, mounts, env = commands[s.name], src_dir, [], {}
            fresh = False
            if s.online:
                # Lockfiles only; the source tree is never in this container.
                src = scans_dir / ".dependency-files"
                needed = ecosystems_for(mirror_lockfiles(src_dir, src))
                db = settings.osv_db_path()
                db.mkdir(parents=True, exist_ok=True)
                fresh = osv_db_fresh(db, settings.sandbox.osv_db_max_age_hours, needed)
                env = {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/osvdb"}
                mounts = [(db, "/osvdb", "ro" if fresh else "rw")]
                argv = scanners.osv_argv(offline=fresh)
            online = s.online and not fresh
            mode = ("lockfiles only, downloading vulnerability database" if online
                    else "lockfiles only, offline with cached database" if s.online
                    else "offline")
            log(f"      {s.name} ({mode})")
            started = time.monotonic()
            res = sandbox.run(runtime, settings.sandbox, src, scans_dir, argv,
                              online=online,
                              metrics_name=s.name if info.has_wrapper else None,
                              decision=decision if not s.online or online
                              else _offline_decision(decision),
                              log=audit, run_id=run_id, mounts=mounts, env=env)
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
            if s.online and online:
                record_osv_download(settings.osv_db_path(),
                                    settings.sandbox.osv_db_max_age_hours, needed)
            found = s.parse(out_path)
            report.findings.extend(found)
            report.statuses.append(ScannerStatus(s.name, "ok", len(found),
                                                 online=s.online,
                                                 duration_s=elapsed))
    except (KeyboardInterrupt, Interrupted) as e:
        killed = sandbox.kill_run(runtime, run_id)
        report.state = "interrupted"
        audit.write("stop", run_id=run_id, reason=str(e) or "Ctrl-C",
                    containers_killed=len(killed))
        _finish(report, src_dir, scans_dir)
        if isinstance(e, Interrupted):
            raise
        raise Interrupted("stopped by Ctrl-C; partial results saved",
                          f"see {scans_dir / 'summary.json'}") from None
    report.state = "complete" if all(st.status == "ok" for st in report.statuses) \
        else "incomplete"
    _finish(report, src_dir, scans_dir)
    return report


def _offline_decision(decision):
    """The cached-database dependency audit runs with no network, which is a
    static-style container; carry the dependency decision's target over."""
    from jarvis.authz import Decision
    return Decision(True, decision.target, "static", basis=decision.basis,
                    engagement=decision.engagement)


def _finish(report: ScanReport, src_dir: Path, scans_dir: Path) -> None:
    report.findings = scanners.rank(report.findings)
    fixes.suggest(src_dir, report.findings)           # fills Finding.fix
    report.issues = findings.normalize(report.findings, src_dir, report.repo,
                                       report.commit, report.scanner_versions)
    write_summary(scans_dir / "summary.json", report)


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
