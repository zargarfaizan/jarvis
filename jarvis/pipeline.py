"""The scan pipeline: scope check -> clone -> sandboxed scanners -> notes."""

from __future__ import annotations

import datetime as dt
import json
import shutil
import time
import uuid
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from jarvis import (auditlog, authz, cwe, environment, findings, fixes, sandbox,
                    scanners, scope, workspace)
from jarvis.errors import JarvisError
from jarvis.progress import Progress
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
    mode: str = "standard"
    not_in_mode: list[str] = field(default_factory=list)
    # The repository's own scanner-suppression files, which were honored.
    suppression_files: list[str] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
    # Memory (M3): which assessment this is, whether results were reused
    # from an identical earlier run, and issues that disappeared since then.
    assessment_id: str | None = None
    reused_from: str | None = None
    possibly_fixed: list = field(default_factory=list)


def scan(repo: str, settings: Settings, gh: GitHub, log=print, mode: str = "standard",
         use_cache: bool = True, resume_id: str | None = None,
         review_provider: str | None = None) -> ScanReport:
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

    log("[2/4] getting the code (shallow, hooks off)")
    clone_dir = tdir / "clone"
    if workspace.clone_or_reuse(repo, clone_dir):
        log("      remote unchanged: reusing the existing clone")

    from jarvis import assess
    log(f"      mode: {mode} ({scanners.MODE_EXPECTATIONS[mode]})")
    report = assess.run(kind="scan", target=f"github:{repo.lower()}", name=repo,
                        src_dir=clone_dir, scans_dir=tdir / "scans", settings=settings,
                        runtime=runtime, decisions=decisions, audit_log=audit_log,
                        mode=mode, use_cache=use_cache, resume_id=resume_id,
                        args={"repo": repo, "mode": mode, "review": review_provider},
                        review_provider=review_provider, log=log)
    sugg = fixes.suggest(clone_dir, report.findings)
    if sugg.patches:
        fixes.write_patch(tdir / "autofix.patch", sugg.patches)
    log("[4/4] writing notes.md and report.md")
    from jarvis import report as rpt
    rep = rpt.build(report, kind="scan", target=f"github:{repo}", authorization=decisions,
                    link_base=rpt.github_link_base(repo, report.commit))
    rpt.write_all(rep, tdir)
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
                 decisions: dict | None = None, audit=None, mode: str = "standard",
                 image=None, done: set[str] | None = None,
                 on_scanner=None, progress=None) -> ScanReport:
    """Run every applicable, authorized scanner over `src_dir` in the sandbox.

    Shared by `scan` (a cloned public repo) and `audit` (your own local
    checkout). `decisions` maps method ("static", "dependency") to an
    authz.Decision; a scanner whose method isn't allowed is reported as
    skipped. `mode` picks the scanners (see scanners.MODES). `done` names
    scanners whose output from an interrupted run is reused (resume);
    `on_scanner(name, status)` is called after each one (checkpoints).
    Writes raw scanner output and summary.json to `scans_dir`.
    """
    done = done or set()
    progress = progress or Progress(log=log)
    audit = audit or auditlog.NullLog()
    decisions = decisions or {}
    langs, lockfiles = scanners.detect(src_dir)
    selected = scanners.select(langs, lockfiles, mode)
    report = ScanReport(name, workspace.head_commit(src_dir), dict(langs),
                        sorted(lockfiles))
    report.mode = mode
    if not selected:
        log("      no supported languages or lockfiles found")

    applicable = scanners.select(langs, lockfiles, "standard")
    report.not_applicable = [s.name for s in scanners.SCANNERS if s not in applicable]
    report.not_in_mode = [s.name for s in applicable if s not in selected]
    report.suppression_files = scanners.suppression_files(src_dir)
    scans_dir.mkdir(parents=True, exist_ok=True)
    info = image or sandbox.image_info(runtime, settings.sandbox)
    report.image_id, report.scanner_versions = info.id, info.versions or {}
    run_id = uuid.uuid4().hex[:12]
    commands = {s.name: scanners.argv_for(s, list(langs), mode, info.versions)
                for s in selected}
    if mode == "quick" and not (info.versions or {}).get("quick_rules"):
        log("      note: scanner image has no quick rule set; using all rules "
            "(run `jarvis setup` to rebuild)")
    report.environment = environment.collect(runtime, settings, info, commands)
    for note in info.notes:
        log(f"      note: {note}")
    workers = max(1, min(settings.sandbox.parallel, len(selected) or 1))
    log(f"{step} running {len(selected)} scanner(s) in {runtime} sandbox"
        + (f", up to {workers} at a time" if workers > 1 else ""))

    def run_one(s, decision):
        """Run one scanner container; returns its status and findings."""
        argv, src, mounts, env = commands[s.name], src_dir, [], {}
        fresh, needed = False, set()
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
        how = ("lockfiles only, downloading vulnerability database" if online
               else "lockfiles only, offline with cached database" if s.online
               else "offline")
        started = time.monotonic()
        kwargs = dict(online=online, metrics_name=s.name if info.has_wrapper else None,
                      decision=decision if not s.online or online
                      else _offline_decision(decision),
                      log=audit, run_id=run_id, mounts=mounts, env=env)
        if workers == 1:
            with progress.step(f"{s.name} ({how})") as tick:
                res = sandbox.run(runtime, settings.sandbox, src, scans_dir, argv, **kwargs)
                tick["suffix"] = "" if res.returncode in s.ok_codes else \
                    f" (exit {res.returncode})"
        else:
            # Several at once: plain lines, since spinners would interleave.
            log(f"      {s.name} ({how}): started")
            res = sandbox.run(runtime, settings.sandbox, src, scans_dir, argv, **kwargs)
        elapsed = round(time.monotonic() - started, 2)
        if workers > 1:
            log(f"      {s.name}: done in {elapsed}s"
                + ("" if res.returncode in s.ok_codes else f" (exit {res.returncode})"))
        out_path = scans_dir / s.output
        if s.stdout_to_output:
            out_path.write_text(res.stdout, encoding="utf-8")
        if res.timed_out:
            return ScannerStatus(s.name, "timed out", online=s.online,
                                 duration_s=elapsed), []
        if res.returncode not in s.ok_codes:
            tail = (res.stderr or res.stdout).strip().splitlines()[-3:]
            return ScannerStatus(s.name, "failed", online=s.online,
                                 detail=f"exit {res.returncode}: {' | '.join(tail)}",
                                 duration_s=elapsed), []
        if s.online and online:
            record_osv_download(settings.osv_db_path(),
                                settings.sandbox.osv_db_max_age_hours, needed)
        found = s.parse(out_path)
        return ScannerStatus(s.name, "ok", len(found), online=s.online,
                             duration_s=elapsed), found

    results: dict[str, tuple] = {}
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="jarvis-scan")
    try:
        futures = {}
        for s in selected:
            if stop_requested(settings):
                raise Interrupted("stopped: a STOP file is in the work folder",
                                  "delete the STOP file to run again")
            if s.name in done and (scans_dir / s.output).exists():
                found = s.parse(scans_dir / s.output)
                results[s.name] = (ScannerStatus(s.name, "ok", len(found), online=s.online,
                                                 detail="reused from the interrupted run"),
                                   found)
                log(f"      {s.name}: reused from the interrupted run")
                continue
            if s.image_key and s.image_key not in (info.versions or {}):
                results[s.name] = (ScannerStatus(
                    s.name, "skipped", online=s.online,
                    detail="not in this scanner image; run `jarvis setup` to rebuild"), [])
                log(f"      {s.name}: skipped (not in this scanner image; run "
                    "`jarvis setup` to rebuild)")
                continue
            method = "dependency" if s.online else "static"
            decision = decisions.get(method)
            if decision is None or not decision.allowed:
                why = "; ".join(decision.reasons) if decision else "no authorization"
                results[s.name] = (ScannerStatus(s.name, "skipped", online=s.online,
                                                 detail=f"not authorized: {why}"), [])
                log(f"      {s.name}: skipped (not authorized)")
                continue
            futures[pool.submit(run_one, s, decision)] = s
        pending = set(futures)
        while pending:
            finished, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
            error = None
            for fut in finished:
                s = futures[fut]
                try:
                    results[s.name] = fut.result()
                except BaseException as e:          # an interrupt inside a worker
                    error = error or e
                    continue
                if results[s.name][0].status == "ok" and on_scanner:
                    on_scanner(s.name, "ok")        # checkpoint before re-raising
            if error is not None:
                raise error
            if pending and stop_requested(settings):
                raise Interrupted("stopped: a STOP file is in the work folder",
                                  "delete the STOP file to run again")
        pool.shutdown(wait=True)
        # Fixed order, whatever finished first, so reports are reproducible.
        for s in selected:
            status, found = results[s.name]
            report.statuses.append(status)
            report.findings.extend(found)
    except (KeyboardInterrupt, Interrupted) as e:
        pool.shutdown(wait=False, cancel_futures=True)
        killed = sandbox.kill_run(runtime, run_id)
        for s in selected:                     # what finished before the stop
            if s.name in results:
                report.statuses.append(results[s.name][0])
                report.findings.extend(results[s.name][1])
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


def assessment_metrics(report: "ScanReport", scans_dir: Path) -> dict:
    """Time, resources and outcome counts for `jarvis history`."""
    per = {}
    for st in report.statuses:
        m = {}
        f = scans_dir / f"{st.name}.metrics.json"
        if f.exists():
            try:
                m = json.loads(f.read_text())
            except (OSError, json.JSONDecodeError):
                m = {}
        per[st.name] = {"status": st.status, "seconds": st.duration_s,
                        "peak_memory_bytes": m.get("peak_memory_bytes"),
                        "peak_anon_memory_bytes": m.get("peak_anon_memory_bytes"),
                        "cpu_seconds": m.get("cpu_seconds")}
    sev, outcome = {}, {}
    for i in report.issues:
        sev[i.severity] = sev.get(i.severity, 0) + 1
        o = i.outcome.value if hasattr(i.outcome, "value") else str(i.outcome)
        outcome[o] = outcome.get(o, 0) + 1
    secs = [v["seconds"] for v in per.values() if v["seconds"] is not None]
    mem = [v["peak_memory_bytes"] for v in per.values() if v["peak_memory_bytes"]]
    return {"scanner_seconds": round(sum(secs), 2) if secs else None,
            "peak_memory_bytes": max(mem) if mem else None,
            "scanners": per, "observations": len(report.findings),
            "issues": len(report.issues), "by_severity": sev, "by_outcome": outcome}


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
    report.metrics = assessment_metrics(report, scans_dir)
    write_summary(scans_dir / "summary.json", report)


def report_from_summary(data: dict) -> ScanReport:
    """Rebuild a ScanReport from a saved summary.json (cache reuse, resume)."""
    known = {f.name for f in fields(ScanReport)}
    kwargs = {k: v for k, v in data.items() if k in known
              and k not in ("statuses", "findings", "issues")}
    report = ScanReport(**kwargs)
    report.statuses = [ScannerStatus(**st) for st in data.get("statuses", [])]
    report.findings = [scanners.Finding(**f) for f in data.get("findings", [])]
    report.issues = [findings.Issue(**i) for i in data.get("issues", [])]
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
        "Full report with merged issues, fixes and regression tests: `report.md` "
        "(also `report.json`, `findings.csv`, `findings/`).",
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
