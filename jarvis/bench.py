"""Benchmark: score Jarvis's findings against labeled ground truth.

Ground truth lives in an `expected.json` next to each fixture app (see
bench/fixtures/). It is kept out of the source files on purpose, so a
model reviewing the code never sees the answers.

Each case is either:
- code: one or more line ranges in a file, labeled vulnerable or safe;
- dependency: a package in a lockfile, labeled vulnerable or safe.

Scoring is per case, which is what a reviewer cares about:

    vulnerable case with at least one finding in it   -> true positive
    vulnerable case with none                         -> false negative
    safe case with at least one finding in it         -> false positive
    safe case with none                               -> true negative

Findings that land outside every labeled case are counted as
"unlabeled". In a fully labeled fixture they are noise, so they also
count against finding-level precision. Extra findings inside a case that
was already hit are duplicates.

A case is "not assessed" when the scanner that covers it didn't run or
failed (for example, the dependency audit had no network). Those cases
are listed but left out of every metric, so an incomplete run never looks
like a drop in recall.

Resource use comes from the per-scanner metrics files the sandbox writes
(see jarvis.sandbox.read_metrics); where they're missing, it says so
rather than guessing.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

from jarvis.errors import JarvisError

SCHEMA_VERSION = 1

LANGUAGE_BY_EXT = {".py": "python", ".js": "javascript", ".mjs": "javascript",
                   ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript",
                   ".tsx": "typescript", ".go": "go", ".rs": "rust", ".java": "java",
                   ".kt": "kotlin", ".rb": "ruby", ".php": "php", ".c": "c",
                   ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cs": "csharp"}


def language_of(case: dict) -> str:
    if case["kind"] == "dependency":
        return "dependencies"
    return LANGUAGE_BY_EXT.get(Path(case["path"]).suffix.lower(), "other")


class BenchError(JarvisError):
    pass


# --- loading -------------------------------------------------------------

def load_expected(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise BenchError(f"cannot read ground truth {path}: {e}") from None
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise BenchError(f"{path} has no cases")
    seen = set()
    for c in cases:
        if c.get("id") in seen:
            raise BenchError(f"duplicate case id {c.get('id')} in {path}")
        seen.add(c.get("id"))
        if c.get("kind") not in ("code", "dependency"):
            raise BenchError(f"case {c.get('id')}: kind must be code or dependency")
        if c["kind"] == "code" and not c.get("lines"):
            raise BenchError(f"case {c['id']}: code cases need lines")
        if c["kind"] == "dependency" and not c.get("package"):
            raise BenchError(f"case {c['id']}: dependency cases need package")
    return data


def find_summary(results: Path) -> Path:
    """Accept a summary.json, a scans folder, or an audit output folder."""
    results = Path(results)
    for candidate in (results, results / "summary.json",
                      results / "scans" / "summary.json"):
        if candidate.is_file():
            return candidate
    raise BenchError(f"no summary.json found at {results}",
                     "point at an audit output folder (default .jarvis), its "
                     "scans folder, or a summary.json")


def load_summary(results: Path) -> dict:
    path = find_summary(results)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise BenchError(f"{path} is not valid JSON: {e}") from None


def _norm(path: str) -> str:
    return path.replace("\\", "/").lstrip("./") if path else ""


def _package(f: dict) -> str:
    """Package name of a dependency finding. Older summaries have no
    `extra`, so fall back to the message ("npm lodash 4.17.15: ...")."""
    name = (f.get("extra") or {}).get("name")
    if name:
        return str(name)
    parts = (f.get("message") or "").split(" ")
    return parts[1] if len(parts) > 2 else ""


def is_dependency(f: dict) -> bool:
    return f.get("tool") == "osv-scanner" or f.get("kind") == "dependency"


# What gets scored. "raw" is every scanner observation as reported;
# "issues" is after normalization and merging (jarvis.findings). AI review
# adds a third layer in M4, scored separately so its effect is visible:
# "reviewed" leaves out issues the AI review marked as suspected false
# positives (Jarvis still reports them; this measures what a reader who
# trusted the AI would miss and be spared).
LAYERS = ("raw", "issues", "reviewed")
DEPRIORITIZED = {"suspected_false_positive", "confirmed_false_positive"}


def observations(summary: dict, layer: str | None = None) -> tuple[str, list[dict]]:
    """The items to score, as uniform dicts, and the layer they came from."""
    if layer is None:
        layer = "issues" if summary.get("issues") is not None else "raw"
    if layer not in LAYERS:
        raise BenchError(f"unknown layer {layer!r}; use one of {', '.join(LAYERS)}")
    if layer == "raw":
        return layer, list(summary.get("findings") or [])
    if summary.get("issues") is None:
        raise BenchError("these results have no merged issues (made by an older "
                         "Jarvis); score them with --layer raw")
    items = summary["issues"]
    if layer == "reviewed":
        if not any(i.get("ai_review") for i in items) and items:
            raise BenchError("these results have no AI review; run the benchmark "
                             "with --review-provider to score the reviewed layer")
        items = [i for i in items if i.get("outcome") not in DEPRIORITIZED]
    return layer, [{"tool": "+".join(i.get("scanners") or []),
                    "tools": i.get("scanners") or [],
                    "kind": i.get("kind"), "path": i.get("path"),
                    "line": i.get("start_line"), "rule": i.get("title"),
                    "extra": {"name": i.get("package")}}
                   for i in items]


# --- scoring -------------------------------------------------------------

@dataclass
class CaseResult:
    id: str
    kind: str
    vulnerable: bool
    outcome: str                      # tp, fn, fp, tn, not_assessed
    cwe: str = ""
    findings: int = 0                 # findings that landed in this case
    tools: list[str] = field(default_factory=list)


@dataclass
class Score:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def add(self, outcome: str) -> None:
        setattr(self, outcome, getattr(self, outcome) + 1)

    @staticmethod
    def _ratio(a: int, b: int) -> float | None:
        return round(a / b, 4) if b else None

    def metrics(self) -> dict:
        p = self._ratio(self.tp, self.tp + self.fp)
        r = self._ratio(self.tp, self.tp + self.fn)
        if p is None or r is None:
            f1 = None
        else:
            f1 = round(2 * p * r / (p + r), 4) if p + r else 0.0
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn, "tn": self.tn,
                "precision": p, "recall": r, "f1": f1,
                "false_positive_rate": self._ratio(self.fp, self.fp + self.tn),
                "false_negative_rate": self._ratio(self.fn, self.fn + self.tp)}


def _in_case(f: dict, case: dict) -> bool:
    if _norm(f.get("path", "")) != _norm(case["path"]):
        return False
    if case["kind"] == "dependency":
        return is_dependency(f) and _package(f).lower() == case["package"].lower()
    line = f.get("line")
    if is_dependency(f) or not isinstance(line, int):
        return False
    return any(lo <= line <= hi for lo, hi in case["lines"])


# Which scanners can produce findings for each kind of case.
COVERING = {"dependency": {"osv-scanner"},
            "code": {"semgrep", "bandit", "flawfinder"}}


def assessed_kinds(summary: dict) -> set[str]:
    """Kinds of case at least one covering scanner finished for. Summaries
    without statuses (hand-made or very old) are assumed complete."""
    statuses = summary.get("statuses")
    if statuses is None:
        return set(COVERING)
    ok = {s.get("name") for s in statuses if s.get("status") == "ok"}
    return {k for k, tools in COVERING.items() if ok & tools}


def score(summary: dict, expected: dict, layer: str | None = None) -> dict:
    layer, findings = observations(summary, layer)
    cases = expected["cases"]
    assessed = assessed_kinds(summary)
    not_assessed = []
    overall, by_kind = Score(), defaultdict(Score)
    by_cwe: dict[str, Score] = defaultdict(Score)
    by_language: dict[str, Score] = defaultdict(Score)
    by_category: dict[str, Score] = defaultdict(Score)
    by_tool_tp: dict[str, int] = defaultdict(int)
    results, matched_ids = [], set()
    duplicates = matched_total = 0

    for case in cases:
        if case["kind"] not in assessed:
            not_assessed.append(case["id"])
            results.append(CaseResult(case["id"], case["kind"], case["vulnerable"],
                                      "not_assessed", case.get("cwe", "")))
            continue
        hits = [i for i, f in enumerate(findings) if _in_case(f, case)]
        matched_ids.update(hits)
        tools = sorted({findings[i].get("tool", "?") for i in hits})
        if case["vulnerable"]:
            outcome = "tp" if hits else "fn"
        else:
            outcome = "fp" if hits else "tn"
        overall.add(outcome)
        by_kind[case["kind"]].add(outcome)
        if case.get("cwe"):
            by_cwe[case["cwe"]].add(outcome)
        by_language[language_of(case)].add(outcome)
        by_category[_category(case)].add(outcome)
        if outcome == "tp":
            for t in sorted({t for i in hits
                             for t in (findings[i].get("tools") or [findings[i].get("tool")])}):
                by_tool_tp[t] += 1
        if hits:
            matched_total += len(hits)
            duplicates += len(hits) - 1
        results.append(CaseResult(case["id"], case["kind"], case["vulnerable"],
                                  outcome, case.get("cwe", ""), len(hits), tools))

    unlabeled = [f for i, f in enumerate(findings) if i not in matched_ids]
    in_vulnerable = sum(r.findings for r in results if r.vulnerable)
    total = len(findings)
    return {
        "schema": SCHEMA_VERSION,
        "layer": layer,
        "cases": len(cases) - len(not_assessed),
        "not_assessed": not_assessed,
        "findings": total,
        "overall": overall.metrics(),
        "by_kind": {k: v.metrics() for k, v in sorted(by_kind.items())},
        "by_cwe": {k: v.metrics() for k, v in sorted(by_cwe.items())},
        "by_language": {k: v.metrics() for k, v in sorted(by_language.items())},
        "by_category": {k: v.metrics() for k, v in sorted(by_category.items())},
        "true_positives_by_tool": dict(sorted(by_tool_tp.items())),
        "finding_precision": Score._ratio(in_vulnerable, total),
        "duplicates": duplicates,
        "duplicate_rate": Score._ratio(duplicates, matched_total),
        "unlabeled_findings": len(unlabeled),
        "unlabeled": [{"tool": f.get("tool"), "rule": f.get("rule"),
                       "path": f.get("path"), "line": f.get("line")}
                      for f in unlabeled],
        "missed": [r.id for r in results if r.outcome == "fn"],
        "false_alarms": [r.id for r in results if r.outcome == "fp"],
        "case_results": [asdict(r) for r in results],
    }


def _category(case: dict) -> str:
    if case["kind"] == "dependency":
        return "vulnerable-dependency"
    from jarvis import cwe
    return cwe.family_of(cwe.normalize(case.get("cwe"))).key


# --- resources -----------------------------------------------------------

def resources(summary: dict, scans_dir: Path | None) -> dict:
    """Per-scanner time, memory and CPU, from summary.json statuses and the
    sandbox's metrics files. Missing numbers are reported as null."""
    per = {}
    for s in summary.get("statuses") or []:
        name = s.get("name")
        row = {"status": s.get("status"),
               "wall_seconds": s.get("duration_s"),
               "peak_memory_bytes": None, "peak_anon_memory_bytes": None,
               "cpu_seconds": None}
        if scans_dir:
            m = scans_dir / f"{name}.metrics.json"
            if m.is_file():
                try:
                    data = json.loads(m.read_text(encoding="utf-8"))
                    row["peak_memory_bytes"] = data.get("peak_memory_bytes")
                    row["peak_anon_memory_bytes"] = data.get("peak_anon_memory_bytes")
                    row["cpu_seconds"] = data.get("cpu_seconds")
                except (OSError, json.JSONDecodeError):
                    pass
        per[name] = row
    known = [r for r in per.values() if r["wall_seconds"] is not None]
    return {
        "scanners": per,
        "total_scanner_seconds": round(sum(r["wall_seconds"] for r in known), 2)
        if known else None,
        "peak_memory_bytes": max((r["peak_memory_bytes"] for r in per.values()
                                  if r["peak_memory_bytes"]), default=None),
        # Process memory only (sampled; images built before M6 don't record it).
        "peak_anon_memory_bytes": max((r["peak_anon_memory_bytes"] for r in per.values()
                                       if r["peak_anon_memory_bytes"]), default=None),
        "complete": all(r["peak_memory_bytes"] is not None
                        and r["wall_seconds"] is not None for r in per.values())
        if per else False,
    }


KNOWN_SCANNERS = ("semgrep", "bandit", "flawfinder", "osv-scanner")


def scanner_coverage(summary: dict) -> list[dict]:
    """Every known scanner with what happened to it, so nothing is silently
    missing from a result: ok, failed, timed out, not applicable (no
    matching files), or not recorded (results from an older Jarvis)."""
    rows, seen = [], set()
    for s in summary.get("statuses") or []:
        seen.add(s.get("name"))
        rows.append({"name": s.get("name"), "status": s.get("status"),
                     "detail": s.get("detail", ""), "findings": s.get("findings")})
    na = summary.get("not_applicable")
    for name in KNOWN_SCANNERS:
        if name in seen:
            continue
        if na is None:
            rows.append({"name": name, "status": "not recorded",
                         "detail": "older results don't list skipped scanners",
                         "findings": None})
        elif name in na:
            rows.append({"name": name, "status": "not applicable",
                         "detail": "no matching files or lockfiles", "findings": None})
    return rows


def incomplete(coverage: list[dict]) -> list[dict]:
    return [c for c in coverage if c["status"] in ("failed", "timed out", "skipped")]


def score_results(results: Path, expected_path: Path,
                  layer: str | None = None) -> dict:
    summary = load_summary(results)
    summary_path = find_summary(results)
    out = score(summary, load_expected(expected_path), layer)
    out["resources"] = resources(summary, summary_path.parent)
    out["scanner_versions"] = summary.get("scanner_versions") or {}
    out["scanners"] = scanner_coverage(summary)
    out["complete"] = not incomplete(out["scanners"])
    out["environment"] = summary.get("environment") or None
    out["source"] = {"results": str(summary_path), "expected": str(expected_path),
                     "commit": summary.get("commit")}
    return out


# --- corpus runs ---------------------------------------------------------

def corpus_apps(corpus: Path) -> list[Path]:
    apps = sorted(p.parent for p in Path(corpus).glob("*/expected.json"))
    if not apps:
        raise BenchError(f"no fixture apps (folders with expected.json) in {corpus}")
    return apps


def combine(per_app: dict[str, dict]) -> dict:
    """Overall numbers across apps, summed from per-app case counts."""
    total = Score()
    for res in per_app.values():
        o = res["overall"]
        total.tp += o["tp"]; total.fp += o["fp"]
        total.fn += o["fn"]; total.tn += o["tn"]
    by_language, by_category = defaultdict(Score), defaultdict(Score)
    for res in per_app.values():
        for key, target in (("by_language", by_language), ("by_category", by_category)):
            for name, m in res.get(key, {}).items():
                t = target[name]
                t.tp += m["tp"]; t.fp += m["fp"]; t.fn += m["fn"]; t.tn += m["tn"]
    findings = sum(r["findings"] for r in per_app.values())
    dups = sum(r["duplicates"] for r in per_app.values())
    matched = sum(sum(c["findings"] for c in r["case_results"])
                  for r in per_app.values())
    in_vuln = sum(sum(c["findings"] for c in r["case_results"] if c["vulnerable"])
                  for r in per_app.values())
    secs = [r["resources"]["total_scanner_seconds"] for r in per_app.values()
            if r["resources"]["total_scanner_seconds"] is not None]
    mem = [r["resources"]["peak_memory_bytes"] for r in per_app.values()
           if r["resources"]["peak_memory_bytes"]]
    anon = [r["resources"].get("peak_anon_memory_bytes") for r in per_app.values()
            if r["resources"].get("peak_anon_memory_bytes")]
    return {
        **total.metrics(),
        "cases": sum(r["cases"] for r in per_app.values()),
        "findings": findings,
        "finding_precision": Score._ratio(in_vuln, findings),
        "duplicate_rate": Score._ratio(dups, matched),
        "unlabeled_findings": sum(r["unlabeled_findings"] for r in per_app.values()),
        "total_scanner_seconds": round(sum(secs), 2) if secs else None,
        "peak_memory_bytes": max(mem) if mem else None,
        "peak_anon_memory_bytes": max(anon) if anon else None,
        "by_language": {k: v.metrics() for k, v in sorted(by_language.items())},
        "by_category": {k: v.metrics() for k, v in sorted(by_category.items())},
    }


def score_corpus(corpus: Path, out_dir: Path, layer: str | None = None,
                 scan_seconds: dict[str, float] | None = None) -> dict:
    """Score already-scanned fixture apps (out_dir/<app>/) at one layer."""
    per_app = {}
    for app in corpus_apps(corpus):
        res = score_results(out_dir / app.name, app / "expected.json", layer)
        res["wall_seconds"] = (scan_seconds or {}).get(app.name)
        per_app[app.name] = res
    layers = {r["layer"] for r in per_app.values()}
    problems = [f"{app}: {c['name']} {c['status']}" + (f" ({c['detail']})" if c["detail"] else "")
                for app, r in per_app.items() for c in incomplete(r.get("scanners", []))]
    env = next((r.get("environment") for r in per_app.values() if r.get("environment")), None)
    secs = [v for v in (scan_seconds or {}).values() if v is not None]
    return {"schema": SCHEMA_VERSION, "layer": layers.pop() if len(layers) == 1 else "mixed",
            "complete": not problems, "scanner_problems": problems,
            "environment": env,
            "wall_seconds": round(sum(secs), 2) if secs else None,
            "overall": combine(per_app), "apps": per_app}


def scan_corpus(corpus: Path, out_dir: Path, scan_one, log=print) -> dict[str, float]:
    """Scan every fixture app once with `scan_one(app_dir, app_out_dir)`.
    Injected so tests can replay recorded output. Returns seconds per app."""
    seconds = {}
    for app in corpus_apps(corpus):
        log(f"[bench] scanning {app.name}")
        t0 = time.monotonic()
        scan_one(app, out_dir / app.name)
        seconds[app.name] = round(time.monotonic() - t0, 2)
    return seconds


def run_corpus(corpus: Path, out_dir: Path, scan_one, log=print,
               layer: str | None = None) -> dict:
    """Scan once and score at one layer."""
    secs = scan_corpus(corpus, out_dir, scan_one, log)
    return score_corpus(corpus, out_dir, layer, secs)


# --- history -------------------------------------------------------------

HISTORY_KEYS = ("wall_seconds", "tp", "fp", "fn", "tn", "precision", "recall", "f1",
                "false_positive_rate", "false_negative_rate", "findings",
                "finding_precision", "duplicate_rate",
                "unlabeled_findings", "total_scanner_seconds", "peak_memory_bytes",
                "peak_anon_memory_bytes")


def history_entry(result: dict, name: str, commit: str | None,
                  dataset: str = "dev", cache: str = "cold",
                  source: str = "live", note: str = "", mode: str = "standard",
                  review: str | None = None) -> dict:
    """A compact, committable record of one run. `dataset` is dev or holdout;
    `cache` is cold or cached; `source` is live (a real container run) or
    recorded (scored from saved scanner output). Different kinds are never
    compared with each other."""
    o = dict(overall_of(result))
    o.setdefault("wall_seconds", result.get("wall_seconds"))
    return {"schema": SCHEMA_VERSION, "name": name, "commit": commit,
            "recorded": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "dataset": dataset, "cache": cache, "source": source, "note": note,
            "mode": mode, "benchmark": result.get("benchmark", "fixtures"),
            "layer": result.get("layer"), "review": review,
            "overall": {k: o.get(k) for k in HISTORY_KEYS},
            "by_language": o.get("by_language") or result.get("by_language", {}),
            "by_category": o.get("by_category") or result.get("by_category", {}),
            "missed": sorted(_missed(result)),
            "complete": result.get("complete"),
            "scanner_problems": result.get("scanner_problems")
            or [f"{c['name']} {c['status']}" for c in incomplete(result.get("scanners", []))],
            "environment": result.get("environment")}


def save_history(entry: dict, history_dir: Path) -> Path:
    history_dir.mkdir(parents=True, exist_ok=True)
    stamp = entry["recorded"].replace(":", "").replace("-", "")
    base = (f"{stamp}-{entry.get('source', 'live')}-{entry['dataset']}-"
            f"{entry['cache']}-{entry.get('layer')}-{entry['name']}")
    path, n = history_dir / f"{base}.json", 1
    while path.exists():                  # never overwrite an earlier record
        n += 1
        path = history_dir / f"{base}-{n}.json"
    path.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
    return path


def load_history(history_dir: Path, dataset: str | None = None,
                 cache: str | None = None, layer: str | None = None,
                 source: str | None = None, complete: bool | None = None,
                 mode: str | None = None, benchmark: str | None = None) -> list[dict]:
    entries = []
    for p in sorted(Path(history_dir).glob("*.json")):
        try:
            e = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if (dataset and e.get("dataset") != dataset) or \
                (cache and e.get("cache") != cache) or \
                (layer and e.get("layer") != layer) or \
                (source and e.get("source", "live") != source) or \
                (complete is not None and bool(e.get("complete")) != complete) or \
                (mode and e.get("mode", "standard") != mode) or \
                (benchmark and e.get("benchmark", "fixtures") != benchmark):
            continue
        e["_file"] = p.name
        entries.append(e)
    return entries


def regression_against_history(result: dict, history: list[dict]) -> dict | None:
    """Compare a run with the latest comparable history entry."""
    if not history:
        return None
    last = history[-1]
    before = {"overall": last["overall"], "missed": last.get("missed", [])}
    cmp = compare(before, result)
    cmp["against"] = last["_file"]
    return cmp


# --- comparing two runs --------------------------------------------------

# Detection accuracy: did Jarvis find the real bugs and avoid flagging safe
# code? Counted per labeled case, so merging duplicates can't change it.
ACCURACY_KEYS = ["tp", "fp", "fn", "tn", "precision", "recall", "f1",
                 "false_positive_rate", "false_negative_rate"]
# Report noise: how much a person has to read for the same detection.
NOISE_KEYS = ["findings", "finding_precision", "duplicate_rate", "unlabeled_findings"]
COST_KEYS = ["total_scanner_seconds", "peak_memory_bytes"]
COMPARE_KEYS = ACCURACY_KEYS + NOISE_KEYS + COST_KEYS


def overall_of(result: dict) -> dict:
    """Overall metrics from a corpus run, a single-app score or a history
    entry."""
    if "apps" in result or "dataset" in result or "missed" not in result:
        return result["overall"]
    o = dict(result["overall"])
    o.update({k: result.get(k) for k in ("findings", "finding_precision",
                                         "duplicate_rate", "unlabeled_findings")})
    o.update({k: result.get("resources", {}).get(k)
              for k in ("total_scanner_seconds", "peak_memory_bytes")})
    return o


def compare(before: dict, after: dict) -> dict:
    a, b = overall_of(before), overall_of(after)
    rows = {}
    for k in COMPARE_KEYS:
        x, y = a.get(k), b.get(k)
        rows[k] = {"before": x, "after": y,
                   "change": round(y - x, 4) if isinstance(x, (int, float))
                   and isinstance(y, (int, float)) else None}
    recall_drop = (rows["recall"]["change"] or 0) < 0
    newly_missed = sorted(set(_missed(after)) - set(_missed(before)))
    newly_found = sorted(set(_missed(before)) - set(_missed(after)))
    changed = lambda keys: any(rows[k]["change"] not in (None, 0) for k in keys)
    return {"metrics": rows, "recall_dropped": recall_drop or bool(newly_missed),
            "newly_missed": newly_missed, "newly_found": newly_found,
            "accuracy_changed": changed(ACCURACY_KEYS) or bool(newly_missed or newly_found),
            "noise_changed": changed(NOISE_KEYS),
            "complete": {"before": before.get("complete"), "after": after.get("complete")}}


def _missed(result: dict) -> list[str]:
    if "apps" in result:
        return [m for r in result["apps"].values() for m in r["missed"]]
    return list(result.get("missed", []))


# --- output --------------------------------------------------------------

def _pct(v) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


def _mb(v) -> str:
    return "n/a" if not v else f"{v / 1_048_576:.0f} MB"


def _secs(v) -> str:
    return "n/a" if v is None else f"{v:.1f}s"


def _coverage_lines(result: dict) -> list[str]:
    problems = result.get("scanner_problems")
    if problems is None:
        problems = [f"{c['name']} {c['status']}" + (f" ({c['detail']})" if c["detail"] else "")
                    for c in incomplete(result.get("scanners", []))]
    if not problems:
        return ["All applicable scanners finished.", ""]
    return ["**Incomplete run.** These scanners did not finish, so the cases "
            "they cover are *not assessed* (left out of every metric, not "
            "counted as misses):", ""] + [f"- {p}" for p in problems] + [""]


def to_markdown(result: dict) -> str:
    from jarvis import environment as env_mod
    o = overall_of(result)
    lines = ["# Jarvis benchmark", "",
             f"Scored layer: **{result.get('layer', 'raw')}** "
             "(raw = scanner output as reported; issues = after merging)", ""]
    lines += _coverage_lines(result)
    lines += ["## Detection accuracy", "",
              "Did Jarvis find the real vulnerabilities and leave safe code alone? "
              "Counted per labeled case.", "",
              "| Metric | Value |", "|:--|--:|",
              f"| Cases assessed | {o.get('cases', result.get('cases'))} |",
              f"| True positives (found) | {o['tp']} |",
              f"| False negatives (missed) | {o['fn']} |",
              f"| False positives (false alarms) | {o['fp']} |",
              f"| True negatives | {o['tn']} |",
              f"| Precision | {_pct(o['precision'])} |",
              f"| Recall | {_pct(o['recall'])} |",
              f"| F1 | {_pct(o['f1'])} |",
              f"| False-positive rate | {_pct(o['false_positive_rate'])} |",
              "", "## Report noise", "",
              "How much a person has to read for the same detection. Merging "
              "duplicates improves these, not detection accuracy.", "",
              "| Metric | Value |", "|:--|--:|",
              f"| Items reported | {o.get('findings', result.get('findings'))} |",
              f"| Items inside a real vulnerability | {_pct(o.get('finding_precision'))} |",
              f"| Duplicate rate | {_pct(o.get('duplicate_rate'))} |",
              f"| Items outside every labeled case | {o.get('unlabeled_findings')} |",
              "", "## Cost", "",
              f"Scanner time {_secs(o.get('total_scanner_seconds'))}, peak scanner "
              f"memory {_mb(o.get('peak_memory_bytes'))} including page cache, "
              f"{_mb(o.get('peak_anon_memory_bytes'))} process memory (sampled)."]
    for title, key in (("By language", "by_language"), ("By category", "by_category")):
        table = o.get(key) or result.get(key) or {}
        if table:
            lines += ["", f"## {title}", "",
                      "| | TP | FP | FN | TN | Precision | Recall |",
                      "|:--|--:|--:|--:|--:|--:|--:|"]
            for name, m in table.items():
                lines.append(f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | "
                             f"{m['tn']} | {_pct(m['precision'])} | {_pct(m['recall'])} |")
    apps = result.get("apps") or {"result": result}
    for name, r in apps.items():
        lines += ["", f"## {name}", ""]
        if r.get("not_assessed"):
            lines.append(f"Not assessed (scanner didn't run): "
                         f"{', '.join(r['not_assessed'])}  ")
        lines += [f"Missed: {', '.join(r['missed']) or 'none'}  ",
                  f"False alarms: {', '.join(r['false_alarms']) or 'none'}", "",
                  "| CWE | TP | FP | FN | TN |", "|:--|--:|--:|--:|--:|"]
        for cwe, m in r["by_cwe"].items():
            lines.append(f"| {cwe} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} |")
        dep = r["by_kind"].get("dependency")
        if dep:
            lines.append(f"| dependencies | {dep['tp']} | {dep['fp']} | "
                         f"{dep['fn']} | {dep['tn']} |")
        res = r.get("resources", {}).get("scanners", {})
        lines += ["", "| Scanner | Status | Detail | Time | Peak memory | Process memory | CPU |",
                  "|:--|:--|:--|--:|--:|--:|--:|"]
        for c in r.get("scanners", []):
            v = res.get(c["name"], {})
            lines.append(f"| {c['name']} | {c['status']} | {c['detail'] or ''} | "
                         f"{_secs(v.get('wall_seconds'))} | {_mb(v.get('peak_memory_bytes'))} | "
                         f"{_mb(v.get('peak_anon_memory_bytes'))} | "
                         f"{_secs(v.get('cpu_seconds'))} |")
    lines += ["", "## Environment", ""]
    lines += [f"- {x}" for x in env_mod.describe(result.get("environment"))]
    return "\n".join(lines) + "\n"


def compare_markdown(cmp: dict) -> str:
    m = cmp["metrics"]

    def table(keys):
        out = ["| Metric | Before | After | Change |", "|:--|--:|--:|--:|"]
        out += [f"| {k} | {m[k]['before']} | {m[k]['after']} | {m[k]['change']} |"
                for k in keys]
        return out

    lines = ["## Detection accuracy", ""]
    lines.append("Changed." if cmp["accuracy_changed"] else
                 "**Unchanged**: the same cases were found, missed and falsely flagged.")
    lines += [""] + table(ACCURACY_KEYS)
    if cmp.get("newly_found"):
        lines += ["", "Newly found: " + ", ".join(cmp["newly_found"])]
    if cmp["recall_dropped"]:
        lines += ["", "**Recall dropped.** Newly missed: "
                  + (", ".join(cmp["newly_missed"]) or "(rate only)")]
    lines += ["", "## Report noise", ""]
    lines.append("Changed." if cmp["noise_changed"] else "Unchanged.")
    lines += [""] + table(NOISE_KEYS) + ["", "## Cost", ""] + table(COST_KEYS)
    c = cmp.get("complete") or {}
    if c.get("before") is False or c.get("after") is False:
        lines += ["", "**Note:** at least one run was incomplete (a scanner failed); "
                  "its uncovered cases were not assessed."]
    return "\n".join(lines) + "\n"
