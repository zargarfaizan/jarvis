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


def cmd_scan(args, settings) -> int:
    repo = parse_repo(args.repo)
    try:
        report = pipeline.scan(repo, settings, GitHub())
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
    report, findings = audit.audit(root, settings, out_dir,
                                   changed_since=args.changed_since)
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
        audit.write_sarif(Path(args.sarif), findings)

    blocked = audit.blocking(findings, args.fail_on)
    failed = [s.name for s in report.statuses if s.status != "ok"]
    print(f"{len(findings)} finding(s), {len(blocked)} blocking; "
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


def cmd_bench_run(args, settings) -> int:
    out_dir = Path(args.output) / args.name

    def scan_one(app: Path, app_out: Path) -> None:
        audit.audit(app, settings, app_out)

    # Scan once, score at every requested layer. By default both: `raw` is
    # what Jarvis reported before M1, `issues` is after merging, so the two
    # stay comparable on every run.
    seconds = bench.scan_corpus(Path(args.corpus), out_dir, scan_one)
    code = 0
    for layer in args.layers:
        result = bench.score_corpus(Path(args.corpus), out_dir, layer, seconds)
        result["name"] = args.name
        name = "results.json" if layer == args.layers[-1] else f"results-{layer}.json"
        _write_bench(result, out_dir / name, bench.to_markdown)
        if not args.no_history:
            code = max(code, _record_history(result, args))
    if len(args.layers) > 1:
        before = bench.score_corpus(Path(args.corpus), out_dir, args.layers[0], seconds)
        after = bench.score_corpus(Path(args.corpus), out_dir, args.layers[-1], seconds)
        print(f"# {args.layers[0]} vs {args.layers[-1]} on the same scan\n")
        print(bench.compare_markdown(bench.compare(before, after)))
    return code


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
                                  complete=bool(result.get("complete")))
    entry = bench.history_entry(result, args.name,
                                (result.get("environment") or {}).get("jarvis", {})
                                .get("commit") or workspace.head_commit(PROJECT_ROOT),
                                dataset=args.dataset, cache=args.cache)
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
                        "(e.g. origin/main); the whole tree is still scanned")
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
    s.add_argument("--ai-max", type=int, metavar="N",
                   help="most findings to send with --ai-fix "
                        "(default: [ai] max_findings, 10)")
    s.set_defaults(func=cmd_audit)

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
                        "(default: both; raw = before M1 merging, issues = after)")
    b.add_argument("--dataset", choices=["dev", "holdout"], default="dev",
                   help="which labeled set this is; holdout runs are kept "
                        "separate (default: dev)")
    b.add_argument("--cache", choices=["cold", "cached"], default="cold",
                   help="record whether caches were empty (cold) or warm; "
                        "the two are never compared (default: cold)")
    b.add_argument("--history-dir", default="bench/history",
                   help="where run history is kept (default: bench/history)")
    b.add_argument("--no-history", action="store_true",
                   help="don't save or compare against history")
    b.set_defaults(func=cmd_bench_run)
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
