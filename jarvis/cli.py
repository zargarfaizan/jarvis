"""Command-line entry point: `jarvis <command>`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from jarvis import (__version__, audit, config, discover, pipeline, sandbox,
                    scope, workspace)
from jarvis.github import GitHub, GitHubError, parse_repo

PROJECT_ROOT = Path(__file__).resolve().parent.parent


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
    report, findings = audit.audit(Path(args.path), settings, out_dir,
                                   changed_since=args.changed_since)
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "report.md"
    audit.write_report(report_path, report, findings, args.fail_on,
                       args.changed_since)
    if args.sarif:
        audit.write_sarif(Path(args.sarif), findings)

    blocked = audit.blocking(findings, args.fail_on)
    failed = [s.name for s in report.statuses if s.status != "ok"]
    print(f"{len(findings)} finding(s), {len(blocked)} blocking; "
          f"report in {report_path}")
    for f in blocked[:20]:
        where = f"{f.path}:{f.line}" if f.line else f.path
        print(f"  {f.severity:<10} {where}  {f.rule} ({f.tool})")
    if failed:
        print(f"warning: these scanners did not finish: {', '.join(failed)}",
              file=sys.stderr)
        if args.strict:
            return 2
    return audit.EXIT_GATE_FAILED if blocked else 0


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
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("clean", help="delete a target's clone and scan output")
    s.add_argument("repo", help="owner/repo or GitHub URL")
    s.set_defaults(func=cmd_clean)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = config.load(Path(args.config) if args.config else None)
        return args.func(args, settings)
    except (ValueError, GitHubError, sandbox.SandboxError, audit.AuditError,
            RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
