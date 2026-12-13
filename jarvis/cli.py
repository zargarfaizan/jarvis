"""Command-line entry point: `jarvis <command>`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from jarvis import (__version__, ai, audit, auditlog, authz, bench, config, discover,
                    doctor, fixes, paths, pipeline, sandbox, scope, setup_files,
                    workspace)
from jarvis.errors import JarvisError
from jarvis.github import GitHub, parse_repo

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# `jarvis bench run` exit codes: 0 ok, 1 recall dropped or a case newly
# missed, 2 error, 3 incomplete run (a scanner failed or was skipped).
EXIT_INCOMPLETE = 3


def cmd_setup(args, settings) -> int:
    runtime = sandbox.detect_runtime(settings.sandbox.runtime)
    context = Path(args.context) if args.context else PROJECT_ROOT
    if not (context / "Dockerfile.scanner").exists():
        print(f"Dockerfile.scanner not found in {context}", file=sys.stderr)
        return 2
    print(f"building {settings.sandbox.image} with {runtime}...")
    sandbox.build_image(runtime, settings.sandbox.image, context)
    print("done")
    return 0


def cmd_discover(args, settings) -> int:
    gh = GitHub()
    if not gh.token:
        print("note: no GitHub token found; limited to 60 requests/hour",
              file=sys.stderr)
    repos = discover.collect(gh, args.days, limit=args.limit)
    out = Path(args.output)
    n = discover.write_csv(repos, out, min_count=args.min)
    print(f"wrote {n} repositories to {out}")
    return 0


def print_scope(result: scope.ScopeResult) -> None:
    verdict = "IN SCOPE" if result.allowed else "OUT OF SCOPE"
    print(f"{result.repo}: {verdict}")
    for r in result.reasons:
        print(f"  x {r}")
    for n in result.notes:
        print(f"  - {n}")
    if result.policy_url:
        print(f"  policy:  {result.policy_url}")
    if result.channel:
        print(f"  report:  {result.channel}")


def cmd_check(args, settings) -> int:
    gh = GitHub()
    code = 0
    for raw in args.repos:
        repo = parse_repo(raw)
        result = scope.check(repo, settings.scope, gh)
        scope.save(result, workspace.target_dir(settings.workdir, repo))
        print_scope(result)
        code = code or (0 if result.allowed else 3)
    return code


def _review_provider(args, settings) -> str | None:
    """AI review is opt-in (D16): --review, --provider, or [review] enabled."""
    name = getattr(args, "provider", None)
    if name:
        return name
    if getattr(args, "review", False) or settings.review.enabled:
        p = settings.review.provider
        return "claude_code" if p == "none" else p
    return None


def cmd_scan(args, settings) -> int:
    repo = parse_repo(args.repo)
    try:
        report = pipeline.scan(repo, settings, GitHub(), mode=args.mode,
                               use_cache=not args.no_cache,
                               resume_id=getattr(args, "resume_id", None),
                               review_provider=_review_provider(args, settings))
    except pipeline.OutOfScope as e:
        print_scope(e.result)
        print("refusing to scan an out-of-scope repository", file=sys.stderr)
        return 3
    tdir = workspace.target_dir(settings.workdir, repo)
    failed = [s.name for s in report.statuses if s.status != "ok"]
    print(f"{len(report.findings)} finding(s); notes in {tdir / 'notes.md'}")
    if failed:
        print(f"warning: these scanners did not finish: {', '.join(failed)}",
              file=sys.stderr)
    return 0


def cmd_audit(args, settings) -> int:
    out_dir = Path(args.output)
    root = audit.resolve_root(Path(args.path))
    if args.ai_fix and not os.environ.get(ai.API_KEY_ENV):
        # Fail before a long scan, not after it.
        raise ai.AIError(f"--ai-fix needs an API key in {ai.API_KEY_ENV}")
    args.changed_since = audit.resolve_base(root, args.changed_since)
    report, findings = audit.audit(root, settings, out_dir,
                                   changed_since=args.changed_since,
                                   mode=args.mode, use_cache=not args.no_cache,
                                   resume_id=getattr(args, "resume_id", None),
                                   meta={"fail_on": args.fail_on, "sarif": args.sarif},
                                   review_provider=_review_provider(args, settings))
    out_dir.mkdir(parents=True, exist_ok=True)

    sugg = fixes.suggest(root, findings)
    if sugg.patches:
        fixes.write_patch(out_dir / "autofix.patch", sugg.patches)
    ai_fixes, ai_skipped = [], []
    if args.ai_fix:
        ai_fixes, ai_skipped = ai.suggest(root, findings, settings.ai,
                                          limit=args.ai_max)
        good = [a for a in ai_fixes if a.applies]
        if good:
            fixes.write_patch(out_dir / "ai-fix.patch",
                              [fixes.Patch(a.finding.path, a.patch, [a.finding])
                               for a in good])

    report_path = out_dir / "report.md"
    audit.write_report(report_path, report, findings, args.fail_on,
                       args.changed_since, suggestions=sugg,
                       ai_fixes=ai_fixes, ai_skipped=ai_skipped)
    if args.sarif:
        audit.write_sarif(Path(args.sarif), findings, report.issues)

    blocked = audit.blocking(findings, args.fail_on)
    failed = [s.name for s in report.statuses if s.status != "ok"]
    issues = getattr(report, "issues", None) or []
    print(f"{len(issues)} issue(s) from {len(findings)} scanner observation(s), "
          f"{len(blocked)} blocking; report in {report_path}"
          if issues else f"{len(findings)} finding(s), {len(blocked)} blocking; "
          f"report in {report_path}")
    for f in blocked[:20]:
        where = f"{f.path}:{f.line}" if f.line else f.path
        print(f"  {f.severity:<10} {where}  {f.rule} ({f.tool})")
        if f.fix:
            print(f"             fix: {f.fix}")
    extras = [name for name, ok in
              [("autofix.patch", sugg.patches),
               ("ai-fix.patch", any(a.applies for a in ai_fixes))] if ok]
    if extras:
        print(f"suggested patches (review before applying): "
              f"{', '.join(str(out_dir / e) for e in extras)}")
    if failed:
        print(f"warning: these scanners did not finish: {', '.join(failed)}",
              file=sys.stderr)
        if args.strict:
            return 2
    return audit.EXIT_GATE_FAILED if blocked else 0


def _write_bench(result: dict, out: Path | None, md) -> None:
    text = md(result)
    print(text)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        out.with_suffix(".md").write_text(text, encoding="utf-8")
        print(f"saved {out} and {out.with_suffix('.md')}")


def cmd_bench_score(args, settings) -> int:
    result = bench.score_results(Path(args.results), Path(args.expected),
                                 args.layer)
    _write_bench(result, Path(args.json) if args.json else None, bench.to_markdown)
    return 0


def bench_settings(settings, out_dir: Path):
    """The benchmark never reads or writes your real memory or caches: a
    verdict you recorded on a fixture finding must not change the score."""
    import copy
    import shutil as _shutil
    s = copy.deepcopy(settings)
    private = out_dir / ".bench-state"
    if private.exists():
        _shutil.rmtree(private)
    private.mkdir(parents=True)
    s.memory_db = private / "memory.sqlite3"
    s.osv_db_dir = private / "osv-db"
    return s


def cmd_bench_run(args, settings) -> int:
    out_dir = Path(args.output) / args.name
    corpus = Path(getattr(args, "corpus", "bench/fixtures"))
    bs = bench_settings(settings, out_dir)
    mode = getattr(args, "mode", "standard")
    cached = args.cache == "cached"

    provider = getattr(args, "review_provider", None)
    if "reviewed" in args.layers and not provider:
        raise JarvisError("the reviewed layer needs --review-provider",
                          "e.g. --review-provider claude_code (uses your own quota)")

    def scan_one(app: Path, app_out: Path) -> None:
        audit.audit(app, bs, app_out, mode=mode, use_cache=cached,
                    review_provider=provider)

    if cached:
        # Warm every cache with one unscored pass; the scored pass below is
        # the cached measurement.
        print("[bench] warming caches (unscored pass)")
        bench.scan_corpus(corpus, out_dir / ".warm", scan_one)

    # Scan once, score at every requested layer. By default both: `raw` is
    # what Jarvis reported before M1, `issues` is after merging, so the two
    # stay comparable on every run.
    seconds = bench.scan_corpus(corpus, out_dir, scan_one)
    code = 0
    for layer in args.layers:
        result = bench.score_corpus(corpus, out_dir, layer, seconds)
        result["name"] = args.name
        result["cache"] = args.cache
        name = "results.json" if layer == args.layers[-1] else f"results-{layer}.json"
        _write_bench(result, out_dir / name, bench.to_markdown)
        if not args.no_history:
            code = max(code, _record_history(result, args))
    if len(args.layers) > 1:
        before = bench.score_corpus(corpus, out_dir, args.layers[0], seconds)
        after = bench.score_corpus(corpus, out_dir, args.layers[-1], seconds)
        print(f"# {args.layers[0]} vs {args.layers[-1]} on the same scan\n")
        print(bench.compare_markdown(bench.compare(before, after)))
    return code


def cmd_bench_external(args, settings) -> int:
    """Scan an independent benchmark once and score the dev and/or holdout
    sets. Downloads the benchmark at run time; nothing is vendored."""
    from jarvis import external
    out_dir = Path(args.output) / args.name
    src, files = external.prepare(args.benchmark, out_dir / "expected")
    bs = bench_settings(settings, out_dir)
    print(f"[bench] scanning {args.benchmark} at {external.BENCHMARKS[args.benchmark].commit[:12]}")
    import time as _time
    t0 = _time.monotonic()
    provider = getattr(args, "review_provider", None)
    if "reviewed" in args.layers and not provider:
        raise JarvisError("the reviewed layer needs --review-provider")
    audit.audit(src, bs, out_dir / "scan", mode=args.mode, use_cache=False,
                review_provider=provider)
    secs = round(_time.monotonic() - t0, 2)
    code = 0
    datasets = ["dev", "holdout"] if args.dataset == "both" else [args.dataset]
    for dataset in datasets:
        for layer in args.layers:
            result = bench.score_results(out_dir / "scan", files[dataset], layer)
            result["wall_seconds"] = secs
            result["name"] = f"{args.name}-{args.benchmark}"
            result["benchmark"] = args.benchmark
            fname = f"results-{dataset}-{layer}.json"
            _write_bench(result, out_dir / fname, bench.to_markdown)
            if not args.no_history:
                ns = argparse.Namespace(history_dir=args.history_dir, dataset=dataset,
                                        cache="cold", name=result["name"], mode=args.mode)
                code = max(code, _record_history(result, ns))
    return code


def _mode_args(s) -> None:
    from jarvis.scanners import MODES
    s.add_argument("--mode", choices=list(MODES), default="standard",
                   help="quick (PRs, high-confidence rules), standard (default), "
                        "or comprehensive")
    s.add_argument("--no-cache", action="store_true",
                   help="rescan even if nothing changed since the last assessment")


def _review_args(s) -> None:
    from jarvis.config import PROVIDERS
    s.add_argument("--review", action="store_true",
                   help="independent AI review of findings (analyst, then challenger) "
                        "with the provider in jarvis.toml, default your own Claude "
                        "Code subscription; off unless asked")
    s.add_argument("--provider", choices=[p for p in PROVIDERS if p != "none"],
                   help="AI review provider (implies --review)")


def _layers(value: str) -> list[str]:
    layers = [v.strip() for v in value.split(",") if v.strip()]
    bad = [v for v in layers if v not in bench.LAYERS]
    if bad or not layers:
        raise argparse.ArgumentTypeError(
            f"layers must be from {', '.join(bench.LAYERS)}")
    return layers


def _record_history(result: dict, args) -> int:
    hdir = Path(args.history_dir)
    # Only runs with the same coverage are comparable: an incomplete run
    # (a scanner failed) leaves cases unassessed, which would look like a
    # change in recall.
    previous = bench.load_history(hdir, dataset=args.dataset, cache=args.cache,
                                  layer=result.get("layer"), source="live",
                                  complete=bool(result.get("complete")),
                                  mode=getattr(args, "mode", "standard"),
                                  benchmark=result.get("benchmark", "fixtures"))
    review = getattr(args, "review_provider", None) if result.get("layer") == "reviewed" \
        else None
    # AI-reviewed runs are only compared with runs reviewed by the same provider.
    previous = [p for p in previous if p.get("review") == review]
    entry = bench.history_entry(result, args.name,
                                (result.get("environment") or {}).get("jarvis", {})
                                .get("commit") or workspace.head_commit(PROJECT_ROOT),
                                dataset=args.dataset, cache=args.cache,
                                mode=getattr(args, "mode", "standard"), review=review)
    path = bench.save_history(entry, hdir)
    print(f"history: saved {path}")
    cmp = bench.regression_against_history(result, previous)
    incomplete = not result.get("complete")
    if incomplete:
        print("history: INCOMPLETE run (a scanner failed or was skipped): "
              + "; ".join(result.get("scanner_problems") or []))
    if cmp is None:
        print("history: first comparable run, nothing to compare against")
        return EXIT_INCOMPLETE if incomplete else 0
    print(f"history: compared with {cmp['against']}")
    print(bench.compare_markdown(cmp))
    if cmp["recall_dropped"]:
        return 1
    return EXIT_INCOMPLETE if incomplete else 0


def cmd_bench_history(args, settings) -> int:
    entries = bench.load_history(Path(args.history_dir), dataset=args.dataset)
    if not entries:
        print(f"no history in {args.history_dir}")
        return 0
    print("| Recorded | Name | Source | Dataset | Cache | Layer | Precision | Recall "
          "| Missed | Duplicates | Complete |")
    print("|:--|:--|:--|:--|:--|:--|--:|--:|--:|--:|:--|")
    for e in entries:
        o = e["overall"]
        print(f"| {e['recorded']} | {e['name']} | {e.get('source', 'live')} | "
              f"{e['dataset']} | {e['cache']} | {e.get('layer')} | "
              f"{bench._pct(o.get('precision'))} | {bench._pct(o.get('recall'))} | "
              f"{o.get('fn')} | {bench._pct(o.get('duplicate_rate'))} | "
              f"{'yes' if e.get('complete') else 'no'} |")
    return 0


def cmd_bench_compare(args, settings) -> int:
    def load(path):
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise bench.BenchError(f"cannot read {path}: {e}") from None

    cmp = bench.compare(load(args.before), load(args.after))
    print(bench.compare_markdown(cmp))
    # Exit 1 when recall dropped, so CI or a script can treat it as a failure.
    return 1 if cmp["recall_dropped"] else 0


def cmd_init(args, settings) -> int:
    """Create the user's config folder with commented starter files, then
    run the health check. Existing files are never overwritten."""
    cfg_dir = paths.config_dir()
    example = PROJECT_ROOT / "jarvis.example.toml"
    config_text = example.read_text(encoding="utf-8") if example.exists() \
        else setup_files.CONFIG_FALLBACK
    for path, text in ((cfg_dir / "jarvis.toml", config_text),
                       (settings.engagements_path(), setup_files.ENGAGEMENTS_TEMPLATE)):
        made = setup_files.write_if_missing(path, text)
        print(f"{'created' if made else 'kept existing'} {path}")
    print(f"audit log: {settings.audit_log_path()}")
    print()
    return cmd_doctor(args, settings)


def cmd_engagements(args, settings) -> int:
    log = auditlog.AuditLog(settings.audit_log_path())
    engagements = authz.load_engagements(settings.engagements_path(), log)
    if not engagements:
        print(f"no engagements in {settings.engagements_path()}")
        print("(none are needed for `jarvis audit` on your own folder, or for "
              "public repos with a security policy)")
        return 0
    import datetime as _dt
    today = _dt.date.today()
    print("| Id | Target | Methods | Expires | Status |")
    print("|:--|:--|:--|:--|:--|")
    for e in engagements:
        status = "active" if e.expires >= today else "EXPIRED"
        print(f"| {e.id} | {e.target} | {', '.join(e.methods)} | "
              f"{e.expires.isoformat()} | {status} |")
    return 0


def cmd_triage(args, settings) -> int:
    from jarvis import assess
    m = assess.triage(settings, args.issue, args.status, args.note or "", args.target)
    i = m["issue"]
    where = f"{i['path']}:{i.get('start_line')}" if i.get("start_line") else i["path"]
    print(f"{args.issue} ({i['title']}, {where}) in {m['target']}: {args.status}")
    print("This verdict applies to every future assessment of that target, "
          "matched by the issue's fingerprint.")
    return 0


def cmd_history(args, settings) -> int:
    from jarvis import memory as mem_mod
    target = args.target
    if target and ":" not in target:
        target = f"github:{target.lower()}" if "/" in target and not Path(target).exists() \
            else f"local:{Path(target).resolve()}"
    rows = mem_mod.Memory(settings.memory_path()).history(target, args.limit)
    if not rows:
        print("no assessments yet")
        return 0
    print("| Assessment | Target | Kind | Mode | State | Cache | Time | Issues | Fixed? |")
    print("|:--|:--|:--|:--|:--|:--|--:|--:|--:|")
    for r in rows:
        m = r.get("metrics") or {}
        secs = m.get("wall_seconds")
        print(f"| {r['id']} | {r['target']} | {r['kind']} | {r['mode']} | {r['state']} | "
              f"{m.get('cache', '')} | {'' if secs is None else f'{secs}s'} | "
              f"{m.get('issues', '')} | {m.get('possibly_fixed', '')} |")
    return 0


def cmd_resume(args, settings) -> int:
    from jarvis import memory as mem_mod
    row = mem_mod.Memory(settings.memory_path()).get(args.assessment)
    if not row:
        raise JarvisError(f"no assessment {args.assessment}",
                          "`jarvis history` lists assessments")
    if row["state"] not in ("interrupted", "paused", "running"):
        raise JarvisError(f"assessment {args.assessment} is {row['state']}; "
                          "nothing to resume")
    a = row.get("args") or {}
    print(f"resuming {row['kind']} {row['target']} ({row['mode']} mode)")
    ns = argparse.Namespace(mode=row["mode"], no_cache=True, resume_id=row["id"],
                            fail_on=a.get("fail_on", "high"), sarif=a.get("sarif"),
                            strict=False, ai_fix=False, ai_max=None,
                            review=False, provider=a.get("review"))
    if row["kind"] == "audit":
        ns.path, ns.output = a["path"], a["out_dir"]
        ns.changed_since = a.get("changed_since")
        return cmd_audit(ns, settings)
    ns.repo = a["repo"]
    return cmd_scan(ns, settings)


def cmd_review_import(args, settings) -> int:
    from jarvis import memory as mem_mod, review
    res = review.import_packs(Path(args.packs), mem_mod.Memory(settings.memory_path()))
    if not res.reviewed:
        raise JarvisError(f"no *.response.json files with matching packs in {args.packs}",
                          "write <id>.response.json next to each <id>.pack.json")
    print(f"imported {res.reviewed} review(s): "
          + ", ".join(f"{k} {v}" for k, v in sorted(res.by_outcome.items()))
          + (f"; {res.rejected} kept as needs review (unverifiable evidence)"
             if res.rejected else ""))
    print("run the same audit or scan again with --provider manual to apply them")
    return 0


def cmd_lab_list(args, settings) -> int:
    from jarvis import lab
    labs = lab.builtin_labs()
    for name, l in labs.items():
        exp = json.loads((l.context / "expected.json").read_text())
        print(f"{name}: {len(exp['cases'])} labeled cases, port {l.port}")
    if not labs:
        print("no built-in labs found")
    print("your own app image: jarvis lab run --image REF --port N "
          "(needs an engagement allowing dynamic testing of image:REF)")
    return 0


def cmd_lab_run(args, settings) -> int:
    from jarvis import auditlog, authz, lab, sandbox
    if bool(args.name) == bool(args.image):
        raise JarvisError("give a built-in lab name or --image, not both",
                          "see `jarvis lab list`")
    if args.name:
        labs = lab.builtin_labs()
        if args.name not in labs:
            raise JarvisError(f"no built-in lab named {args.name!r}", "see `jarvis lab list`")
        target = labs[args.name]
    else:
        if not args.port:
            raise JarvisError("--image needs --port (the port the app listens on)")
        target = lab.Lab(args.image, args.port, image=args.image)
    runtime = sandbox.detect_runtime(settings.sandbox.runtime)
    log = auditlog.AuditLog(settings.audit_log_path())
    res = lab.run(target, runtime, Path(args.output),
                  engagements=authz.load_engagements(settings.engagements_path(), log),
                  audit=log, spider_minutes=args.minutes)
    print(f"{len(res.alerts)} alert(s); internet reachable from the lab: "
          f"{'no' if res.egress_blocked else 'yes'}; containers left: "
          f"{len(res.left_running)}; report in {Path(args.output) / 'lab-report.md'}")
    if res.score:
        s = res.score
        print(f"labels: TP {s['tp']} FP {s['fp']} FN {s['fn']} TN {s['tn']}; "
              f"missed {', '.join(s['missed']) or 'none'}")
    return 0 if not res.left_running and not res.dropped_other_hosts else 2


def cmd_doctor(args, settings) -> int:
    checks = doctor.run(settings)
    print(doctor.render(checks))
    return doctor.exit_code(checks)


def cmd_clean(args, settings) -> int:
    repo = parse_repo(args.repo)
    tdir = workspace.target_dir(settings.workdir, repo)
    removed = workspace.clean(tdir)
    print(f"removed {', '.join(removed) or 'nothing'}; kept notes.md and scope.json")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jarvis",
        description="Scope-checked, sandboxed vulnerability research for "
                    "public open-source projects, plus `audit` for your own code.")
    p.add_argument("--version", action="version", version=f"jarvis {__version__}")
    p.add_argument("-c", "--config", help="path to jarvis.toml")
    p.add_argument("--debug", action="store_true",
                   help="show full error details (Python traceback)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("setup", help="build the sandboxed scanner image")
    s.add_argument("--context", help="folder containing Dockerfile.scanner")
    s.set_defaults(func=cmd_setup)

    s = sub.add_parser("discover", help="rank repos by recent advisories")
    s.add_argument("--days", type=int, default=365)
    s.add_argument("--min", type=int, default=2, help="minimum advisories")
    s.add_argument("--limit", type=int, default=5000, help="max advisories to read")
    s.add_argument("-o", "--output", default="targets.csv")
    s.set_defaults(func=cmd_discover)

    s = sub.add_parser("check", help="check whether repos are in scope")
    s.add_argument("repos", nargs="+", help="owner/repo or GitHub URL")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("scan", help="scope-check, clone and scan one repo")
    s.add_argument("repo", help="owner/repo or GitHub URL")
    _mode_args(s)
    _review_args(s)
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser(
        "audit",
        help="scan your own local checkout (CI gate; no scope check, no clone)",
        description="Scan code you own, already on disk, with the same "
                    "sandboxed scanners. Exits 4 when a finding meets --fail-on.")
    s.add_argument("path", nargs="?", default=".",
                   help="folder to scan (default: current folder)")
    s.add_argument("--changed-since", metavar="REF",
                   help="only report findings in files changed since REF "
                        "(e.g. origin/main, or `auto` for the pull request's base "
                        "branch in CI); the whole tree is still scanned")
    s.add_argument("--fail-on", choices=audit.FAIL_CHOICES, default="high",
                   help="lowest severity that fails the run (default: high)")
    s.add_argument("--sarif", metavar="FILE",
                   help="also write findings as SARIF for GitHub code scanning")
    s.add_argument("-o", "--output", default=".jarvis",
                   help="folder for raw scanner output and report.md "
                        "(default: .jarvis)")
    s.add_argument("--strict", action="store_true",
                   help="exit 2 if any scanner fails or times out")
    s.add_argument("--ai-fix", action="store_true",
                   help="ask Claude for fix suggestions (needs ANTHROPIC_API_KEY; "
                        "sends short code excerpts, never secrets)")
    _mode_args(s)
    _review_args(s)
    s.add_argument("--ai-max", type=int, metavar="N",
                   help="most findings to send with --ai-fix "
                        "(default: [ai] max_findings, 10)")
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("lab", help="passive dynamic testing of a local lab app "
                                   "on an isolated network")
    lsub = s.add_subparsers(dest="lab_command", required=True)
    r = lsub.add_parser("list", help="built-in labs")
    r.set_defaults(func=cmd_lab_list)
    r = lsub.add_parser("run", help="start a lab, run a passive ZAP baseline, clean up")
    r.add_argument("name", nargs="?", help="built-in lab, e.g. flask-lab")
    r.add_argument("--image", help="your own app image (needs an engagement)")
    r.add_argument("--port", type=int, help="port your app listens on (with --image)")
    r.add_argument("--minutes", type=int, default=1, help="spider time (default 1)")
    r.add_argument("-o", "--output", default="lab-results", help="output folder")
    r.set_defaults(func=cmd_lab_run)

    s = sub.add_parser("review", help="manual AI review: import replies written "
                                      "for review packs (--provider manual)")
    rsub = s.add_subparsers(dest="review_command", required=True)
    r = rsub.add_parser("import", help="verify and store replies to review packs")
    r.add_argument("packs", help="folder with <id>.pack.json and <id>.response.json")
    r.set_defaults(func=cmd_review_import)

    s = sub.add_parser("bench", help="measure accuracy and resource use "
                                     "against labeled fixtures")
    bsub = s.add_subparsers(dest="bench_command", required=True)
    b = bsub.add_parser("run", help="scan every fixture app and score it "
                                    "(needs Docker or Podman)")
    b.add_argument("--corpus", default="bench/fixtures",
                   help="folder of fixture apps, each with expected.json")
    b.add_argument("--name", default="run",
                   help="name for this run, e.g. baseline (default: run)")
    b.add_argument("-o", "--output", default="bench/out",
                   help="where results go (default: bench/out)")
    b.add_argument("--layers", type=_layers, default=["raw", "issues"],
                   help="comma-separated layers to score, e.g. raw,issues "
                        "(default: both; raw = before M1 merging, issues = after; "
                        "reviewed = after AI review, needs --review-provider)")
    b.add_argument("--review-provider", choices=["claude_code", "local", "manual",
                                                 "anthropic_api"],
                   help="run the AI review in the benchmark (uses that provider's "
                        "quota; never on by default)")
    b.add_argument("--dataset", choices=["dev", "holdout"], default="dev",
                   help="which labeled set this is; holdout runs are kept "
                        "separate (default: dev)")
    b.add_argument("--cache", choices=["cold", "cached"], default="cold",
                   help="cold: empty caches (default); cached: warm the caches "
                        "with one unscored pass, then measure. The two are "
                        "recorded separately and never compared")
    b.add_argument("--mode", choices=["quick", "standard", "comprehensive"],
                   default="standard", help="assessment mode to benchmark")
    b.add_argument("--history-dir", default="bench/history",
                   help="where run history is kept (default: bench/history)")
    b.add_argument("--no-history", action="store_true",
                   help="don't save or compare against history")
    b.set_defaults(func=cmd_bench_run)
    b = bsub.add_parser("external", help="scan and score an independent benchmark "
                                         "(downloaded at run time)")
    b.add_argument("benchmark", choices=["benchmarkpython"])
    b.add_argument("--dataset", choices=["dev", "holdout", "both"], default="dev",
                   help="dev for day-to-day work; holdout only at milestone ends")
    b.add_argument("--layers", type=_layers, default=["raw", "issues"])
    b.add_argument("--review-provider", choices=["claude_code", "local", "manual",
                                                 "anthropic_api"])
    b.add_argument("--mode", choices=["quick", "standard", "comprehensive"],
                   default="standard")
    b.add_argument("--name", default="ext")
    b.add_argument("-o", "--output", default="bench/out")
    b.add_argument("--history-dir", default="bench/history")
    b.add_argument("--no-history", action="store_true")
    b.set_defaults(func=cmd_bench_external)

    b = bsub.add_parser("history", help="list saved benchmark runs")
    b.add_argument("--history-dir", default="bench/history")
    b.add_argument("--dataset", choices=["dev", "holdout"])
    b.set_defaults(func=cmd_bench_history)
    b = bsub.add_parser("score", help="score existing results; no scanning")
    b.add_argument("results", help="audit output folder, scans folder or summary.json")
    b.add_argument("expected", help="ground-truth expected.json")
    b.add_argument("--json", metavar="FILE", help="also save the result as JSON")
    b.add_argument("--layer", choices=bench.LAYERS,
                   help="raw scanner output or merged issues (default: issues "
                        "when present)")
    b.set_defaults(func=cmd_bench_score)
    b = bsub.add_parser("compare", help="compare two saved results; exits 1 "
                                        "if recall dropped")
    b.add_argument("before")
    b.add_argument("after")
    b.set_defaults(func=cmd_bench_compare)

    s = sub.add_parser("init", help="create your config folder (config, "
                                    "engagements) and run the health check")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("engagements", help="list your authorizations and whether "
                                           "they are still valid")
    s.set_defaults(func=cmd_engagements)

    s = sub.add_parser("triage", help="record your verdict on an issue; it sticks "
                                      "across future scans")
    s.add_argument("issue", help="issue id from a report, e.g. J1a2b3c4d5e")
    s.add_argument("--status", required=True,
                   choices=["confirmed_vulnerability", "confirmed_false_positive",
                            "accepted_risk", "remediated", "needs_review"])
    s.add_argument("--note", help="why (kept with the verdict)")
    s.add_argument("--target", help="only needed if the id exists in several targets")
    s.set_defaults(func=cmd_triage)

    s = sub.add_parser("history", help="past assessments with time, cache and "
                                       "issue counts")
    s.add_argument("target", nargs="?", help="owner/repo or a local folder")
    s.add_argument("--limit", type=int, default=30)
    s.set_defaults(func=cmd_history)

    s = sub.add_parser("resume", help="finish an interrupted assessment")
    s.add_argument("assessment", help="assessment id from `jarvis history`")
    s.set_defaults(func=cmd_resume)

    s = sub.add_parser("doctor", help="check that everything Jarvis needs is "
                                      "installed and working")
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("clean", help="delete a target's clone and scan output")
    s.add_argument("repo", help="owner/repo or GitHub URL")
    s.set_defaults(func=cmd_clean)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        try:
            settings = config.load(Path(args.config) if args.config else None)
        except (ValueError, OSError) as e:
            raise JarvisError(f"config: {e}", "check jarvis.toml against "
                              "jarvis.example.toml") from e
        return args.func(args, settings)
    except (JarvisError, ValueError, RuntimeError) as e:
        if getattr(args, "debug", False):
            raise
        print(f"error: {e}", file=sys.stderr)
        hint = getattr(e, "hint", None)
        if hint:
            print(f"  fix: {hint}", file=sys.stderr)
        print("  (run with --debug for details)", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
