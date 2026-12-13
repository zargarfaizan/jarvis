"""One assessment, with memory: cache reuse, checkpoints, verdicts, history.

`audit` and `scan` both call `run()`. It:
1. computes a cache key from the code's content, the scanner image and rule
   versions, settings, mode and Jarvis's result models;
2. reuses an identical earlier result when nothing changed (no containers
   start), unless `use_cache` is off;
3. otherwise runs the scanners, checkpointing each one so an interrupted
   run can be resumed (`jarvis resume`);
4. applies human verdicts by fingerprint, lists issues that disappeared
   since the previous assessment of the same target ("possibly fixed"),
   and records metrics for `jarvis history`.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from jarvis import cwe, environment, findings, memory, sandbox, scanners
from jarvis.findings import Outcome
from jarvis.pipeline import (Interrupted, ScanReport, report_from_summary,
                             run_scanners, write_summary)


def _key(target: str, src_dir: Path, settings, info, mode: str) -> str:
    langs, lockfiles = scanners.detect(src_dir)
    selected = scanners.select(langs, lockfiles, mode)
    commands = {s.name: scanners.argv_for(s, list(langs), mode, info.versions)
                for s in selected}
    return memory.cache_key(
        target=target, content=memory.content_hash(src_dir, scanners.walk(src_dir)),
        image_id=info.id, versions=info.versions or {},
        config_hash=environment.config_snapshot(settings, commands)["hash"],
        mode=mode, models={"issue": findings.MODEL_VERSION, "cwe": cwe.VERSION})


def run(*, kind: str, target: str, name: str, src_dir: Path, scans_dir: Path,
        settings, runtime: str, decisions: dict, audit_log, mode: str = "standard",
        use_cache: bool = True, resume_id: str | None = None,
        args: dict | None = None, review_provider: str | None = None,
        log=print) -> ScanReport:
    mem = memory.Memory(settings.memory_path())
    ai = (lambda report, aid: _review(report, src_dir, settings, mem, aid, target,
                                      review_provider, mode, log, scans_dir.parent)) \
        if review_provider and review_provider != "none" else None
    info = sandbox.image_info(runtime, settings.sandbox)
    key = _key(target, src_dir, settings, info, mode)
    started = time.monotonic()

    if use_cache and not resume_id:
        # Cached dependency results go stale as advisories are published, so a
        # hit is only reused while the vulnerability database would be.
        hit = mem.cached(key, settings.sandbox.osv_db_max_age_hours * 3600)
        if hit:
            report = report_from_summary(hit["summary"])
            report.reused_from = hit["id"]
            aid = mem.start(target, kind, mode=mode, out_dir=scans_dir, args=args,
                            cache_key=key, commit=report.commit)
            log(f"      nothing changed since assessment {hit['id']}: reusing its "
                "results (no containers started; use --no-cache to rescan)")
            audit_log.write("cache_hit", target=target, assessment=aid,
                            reused_from=hit["id"])
            return _finish(mem, aid, report, scans_dir, target, key, started,
                           reused=True, ai=ai)

    if resume_id:
        aid = resume_id
        done = {s for s, c in mem.checkpoints(aid).items() if c["status"] == "ok"}
        log(f"      resuming assessment {aid}: reusing {', '.join(sorted(done)) or 'nothing'}")
    else:
        aid = mem.start(target, kind, mode=mode, out_dir=scans_dir, args=args,
                        cache_key=key)
        done = set()
    try:
        report = run_scanners(name, src_dir, scans_dir, settings, runtime, log,
                              step="[2/3]" if kind == "audit" else "[3/4]",
                              decisions=decisions, audit=audit_log, mode=mode,
                              image=info, done=done,
                              on_scanner=lambda n, st: mem.checkpoint(aid, n, st))
    except Interrupted:
        summary_file = scans_dir / "summary.json"
        summary = json.loads(summary_file.read_text()) if summary_file.exists() else None
        mem.finish(aid, "interrupted", summary=summary)
        raise
    return _finish(mem, aid, report, scans_dir, target, key, started, ai=ai)


def _review(report: ScanReport, src_dir: Path, settings, mem, aid: str, target: str,
            provider_name: str, mode: str, log, report_dir: Path) -> dict:
    """Run the AI review over the report's issues (opt-in, M4)."""
    from jarvis import providers, review
    r = settings.review
    provider = providers.make(provider_name, settings)
    issues = [i.model_dump(mode="json") for i in report.issues]
    log(f"      AI review ({provider.name}): analyst then independent challenger")
    res = review.run(issues, src_dir, provider, mode=mode, mem=mem, target=target,
                     assessment_id=aid, max_findings=r.max_findings,
                     max_chars=r.max_chars, batch_size=r.batch_size,
                     context_chars=r.context_chars,
                     pack_dir=report_dir / "review-packs", log=log)
    report.issues = [findings.Issue(**i) for i in issues]
    u = provider.usage
    status = ("paused" if res.paused else "unavailable" if res.unavailable
              else "waiting for manual review" if res.packs_written else "complete")
    return {"status": status, "provider": provider.name, "model": provider.model,
            "reviewed": res.reviewed, "from_cache": res.cached,
            "rejected_citations": res.rejected, "errors": res.errors,
            "not_reviewed_budget": res.skipped_budget, "outcomes": res.by_outcome,
            "packs_written": res.packs_written,
            "reason": res.paused_reason or res.unavailable,
            "calls": u.calls, "input_tokens": u.input_tokens,
            "output_tokens": u.output_tokens, "seconds": round(u.seconds, 2),
            # A subscription has no per-call price; only the paid API path
            # reports one.
            "cost_usd": u.cost_usd}


def _reset_ai(issues: list[dict]) -> None:
    """Results reused from the cache may carry an earlier AI review; it is
    reapplied from the review cache only if review runs again."""
    for i in issues:
        if i.get("basis") == "ai" or i.get("ai_review"):
            if i.get("basis") != "human":
                i["outcome"], i["basis"] = Outcome.needs_review.value, "scanner"
            i["ai_review"] = None


def _finish(mem: memory.Memory, aid: str, report: ScanReport, scans_dir: Path,
            target: str, key: str, started: float, reused: bool = False,
            ai=None) -> ScanReport:
    report.assessment_id = aid
    issues = [i.model_dump(mode="json") for i in report.issues]
    _reset_ai(issues)
    applied = memory.apply_verdicts(issues, mem.verdicts(target))
    report.issues = [findings.Issue(**i) for i in issues]
    ai_metrics = ai(report, aid) if ai and report.state in ("complete", "incomplete") \
        else None
    if ai_metrics:
        issues = [i.model_dump(mode="json") for i in report.issues]
    prev = mem.previous_complete(target, aid)
    if prev:
        report.possibly_fixed = memory.possibly_fixed(mem.issues_of(prev["id"]), issues)
    report.metrics = {**(report.metrics or {}),
                      "wall_seconds": round(time.monotonic() - started, 2),
                      "cache": "hit" if reused else "miss",
                      "verdicts_applied": applied,
                      "possibly_fixed": len(report.possibly_fixed)}
    if ai_metrics:
        report.metrics["ai_review"] = ai_metrics
    scans_dir.mkdir(parents=True, exist_ok=True)
    write_summary(scans_dir / "summary.json", report)
    summary = json.loads((scans_dir / "summary.json").read_text())
    state = "paused" if ai_metrics and ai_metrics["status"] == "paused" else report.state
    mem.finish(aid, state, metrics=report.metrics,
               environment=report.environment, summary=summary, issues=issues,
               reused_from=report.reused_from,
               cache_key=key if report.state == "complete" else None)
    return report


def triage(settings, issue_id: str, status: str, note: str = "",
           target: str | None = None) -> dict:
    """Record a human verdict on an issue (by its id from a report)."""
    from jarvis.errors import JarvisError
    try:
        Outcome(status)
    except ValueError:
        raise JarvisError(f"unknown status {status!r}",
                          "use one of: " + ", ".join(o.value for o in Outcome)) from None
    mem = memory.Memory(settings.memory_path())
    matches = mem.find_issue(issue_id, target)
    if not matches:
        raise JarvisError(f"no issue {issue_id} in your assessment history",
                          "use the id shown in a report (it starts with J)")
    if len(matches) > 1:
        raise JarvisError(f"{issue_id} exists in several targets: "
                          + ", ".join(m["target"] for m in matches),
                          "pass --target to pick one")
    m = matches[0]
    mem.set_verdict(m["target"], m["fingerprint"], status, note)
    return m
