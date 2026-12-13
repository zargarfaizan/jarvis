"""Benchmark scoring, fixtures, golden baseline and resource capture."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from jarvis import bench, cli, pipeline, sandbox
from jarvis.config import SandboxSettings, Settings

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "bench" / "fixtures"
GOLDEN = REPO / "bench" / "golden"
APPS = ["python", "javascript"]


# --- fixture integrity ---------------------------------------------------

@pytest.mark.parametrize("app", APPS)
def test_expected_matches_source(app):
    """Every labeled range still points at the function it describes, so an
    edit that shifts lines fails here instead of silently skewing scores."""
    data = bench.load_expected(FIXTURES / app / "expected.json")
    for case in data["cases"]:
        src = FIXTURES / app / case["path"]
        assert src.is_file(), case["id"]
        if case["kind"] == "dependency":
            assert case["package"].lower() in src.read_text().lower(), case["id"]
            continue
        lines = src.read_text().splitlines()
        for (lo, hi), anchor in zip(case["lines"], case["anchors"]):
            block = lines[lo - 1:hi]
            assert any(anchor in line for line in block), (case["id"], anchor)
            assert hi <= len(lines)


def test_corpus_size_and_balance():
    cases = [c for app in APPS
             for c in bench.load_expected(FIXTURES / app / "expected.json")["cases"]]
    assert len(cases) >= 40
    code = [c for c in cases if c["kind"] == "code"]
    assert sum(c["vulnerable"] for c in code) >= 20          # real bugs
    assert sum(not c["vulnerable"] for c in code) >= 15      # safe look-alikes


def test_labels_are_not_in_the_source():
    """Answers stay out of the code so an AI reviewer can't read them."""
    for path in FIXTURES.rglob("*"):
        if path.suffix in {".py", ".js", ".ts"}:
            text = path.read_text().lower()
            for word in ("vulnerable", "cwe-", "expected", "true positive"):
                assert word not in text, (path, word)


# --- golden baseline (regression) ----------------------------------------

BASELINE = {  # current version, recorded 2026-12-12 (see bench/golden/*/README.md)
    # The secret cases added in M6 postdate the recording: one miss and one
    # correct pass per app from them.
    "python": {"tp": 16, "fp": 5, "fn": 2, "tn": 10},
    "javascript": {"tp": 8, "fp": 2, "fn": 5, "tn": 8},
}


@pytest.mark.parametrize("app", APPS)
def test_golden_baseline(app):
    r = bench.score_results(GOLDEN / app, FIXTURES / app / "expected.json")
    assert {k: r["overall"][k] for k in ("tp", "fp", "fn", "tn")} == BASELINE[app]
    # The dependency audit couldn't run when recording: not assessed, not missed.
    deps = [c["id"] for c in bench.load_expected(
        FIXTURES / app / "expected.json")["cases"] if c["kind"] == "dependency"]
    assert r["not_assessed"] == deps
    assert not set(deps) & set(r["missed"])


def test_golden_scoring_is_reproducible():
    a = bench.score_results(GOLDEN / "python", FIXTURES / "python" / "expected.json")
    b = bench.score_results(GOLDEN / "python", FIXTURES / "python" / "expected.json")
    assert a == b


def test_golden_files_have_no_local_paths():
    for f in GOLDEN.rglob("*.json"):
        text = f.read_text()
        # paths from the machine the output was recorded on
        assert "/tmp/claude" not in text and "/home/" not in text and \
            "scratchpad" not in text, f


# --- scoring rules -------------------------------------------------------

def F(path, line, tool="semgrep", rule="r", **extra):
    return {"tool": tool, "rule": rule, "path": path, "line": line,
            "message": extra.pop("message", "m"), "extra": extra}


EXPECTED = {"cases": [
    {"id": "v1", "kind": "code", "path": "a.py", "lines": [[1, 5]],
     "anchors": ["x"], "cwe": "CWE-89", "vulnerable": True},
    {"id": "v2", "kind": "code", "path": "a.py", "lines": [[10, 12], [20, 22]],
     "anchors": ["x", "y"], "cwe": "CWE-78", "vulnerable": True},
    {"id": "s1", "kind": "code", "path": "a.py", "lines": [[30, 33]],
     "anchors": ["x"], "cwe": "CWE-89", "vulnerable": False},
    {"id": "s2", "kind": "code", "path": "b.py", "lines": [[1, 3]],
     "anchors": ["x"], "cwe": "CWE-78", "vulnerable": False},
    {"id": "d1", "kind": "dependency", "path": "requirements.txt",
     "package": "PyYAML", "vulnerable": True},
    {"id": "d2", "kind": "dependency", "path": "requirements.txt",
     "package": "Flask", "vulnerable": False},
]}

OK_STATUSES = [{"name": "semgrep", "status": "ok"},
               {"name": "osv-scanner", "status": "ok"}]


def test_case_level_outcomes_duplicates_and_unlabeled():
    findings = [
        F("a.py", 3), F("a.py", 4, tool="bandit"),       # v1 hit twice
        F("a.py", 21),                                    # v2 via second range
        F("a.py", 31),                                    # s1 false positive
        F("a.py", 50),                                    # unlabeled
        F("requirements.txt", None, tool="osv-scanner", name="pyyaml"),
    ]
    r = bench.score({"findings": findings, "statuses": OK_STATUSES}, EXPECTED)
    o = r["overall"]
    assert (o["tp"], o["fp"], o["fn"], o["tn"]) == (3, 1, 0, 2)
    assert o["precision"] == 0.75 and o["recall"] == 1.0
    assert o["false_positive_rate"] == round(1 / 3, 4)
    assert r["duplicates"] == 1 and r["unlabeled_findings"] == 1
    assert r["false_alarms"] == ["s1"]
    assert r["true_positives_by_tool"] == {"bandit": 1, "osv-scanner": 1, "semgrep": 2}
    assert r["finding_precision"] == round(4 / 6, 4)


def test_misses_and_wrong_file_or_line():
    findings = [F("b.py", 4), F("a.py", 6), F("other.py", 3)]
    r = bench.score({"findings": findings, "statuses": OK_STATUSES}, EXPECTED)
    assert r["missed"] == ["v1", "v2", "d1"]
    assert r["overall"]["recall"] == 0.0


def test_dependency_match_falls_back_to_message():
    old = {"tool": "osv-scanner", "rule": "GHSA-x", "path": "./requirements.txt",
           "line": None, "message": "PyPI PyYAML 5.3: bad"}
    r = bench.score({"findings": [old], "statuses": OK_STATUSES}, EXPECTED)
    assert "d1" not in r["missed"]


def test_cases_not_assessed_when_scanner_failed():
    statuses = [{"name": "semgrep", "status": "ok"},
                {"name": "osv-scanner", "status": "failed"}]
    r = bench.score({"findings": [], "statuses": statuses}, EXPECTED)
    assert r["not_assessed"] == ["d1", "d2"]
    assert r["cases"] == 4 and "d1" not in r["missed"]


def test_summary_without_statuses_assumed_complete():
    r = bench.score({"findings": []}, EXPECTED)
    assert r["not_assessed"] == [] and "d1" in r["missed"]


@pytest.mark.parametrize("bad,match", [
    ({"cases": []}, "no cases"),
    ({"cases": [{"id": "a", "kind": "code", "path": "x", "lines": [[1, 2]],
                 "vulnerable": True}] * 2}, "duplicate"),
    ({"cases": [{"id": "a", "kind": "code", "path": "x", "vulnerable": True}]},
     "need lines"),
    ({"cases": [{"id": "a", "kind": "dependency", "path": "x",
                 "vulnerable": True}]}, "need package"),
    ({"cases": [{"id": "a", "kind": "other"}]}, "kind"),
])
def test_expected_validation(tmp_path, bad, match):
    p = tmp_path / "e.json"
    p.write_text(json.dumps(bad))
    with pytest.raises(bench.BenchError, match=match):
        bench.load_expected(p)


def test_missing_results_is_a_clear_error(tmp_path):
    with pytest.raises(bench.BenchError, match="no summary.json"):
        bench.load_summary(tmp_path)


# --- resources -----------------------------------------------------------

def test_resources_from_metrics_files(tmp_path):
    (tmp_path / "semgrep.metrics.json").write_text(
        json.dumps({"peak_memory_bytes": 300_000_000, "cpu_seconds": 9.5}))
    summary = {"statuses": [{"name": "semgrep", "status": "ok", "duration_s": 12.0},
                            {"name": "bandit", "status": "ok", "duration_s": 1.5}]}
    res = bench.resources(summary, tmp_path)
    assert res["scanners"]["semgrep"]["peak_memory_bytes"] == 300_000_000
    assert res["scanners"]["bandit"]["peak_memory_bytes"] is None
    assert res["total_scanner_seconds"] == 13.5
    assert res["peak_memory_bytes"] == 300_000_000
    assert res["complete"] is False   # bandit's numbers are missing, and it says so


def test_metrics_wrapper_passes_exit_code_and_writes_file(tmp_path):
    env = {**os.environ, "JARVIS_METRICS_DIR": str(tmp_path)}
    p = subprocess.run(["sh", str(REPO / "scanner" / "jarvis-run"), "demo",
                        "sh", "-c", "echo out; exit 3"],
                       capture_output=True, text=True, env=env)
    assert p.returncode == 3 and p.stdout.strip() == "out"
    data = json.loads((tmp_path / "demo.metrics.json").read_text())
    assert set(data) == {"peak_memory_bytes", "peak_anon_memory_bytes", "cpu_seconds"}


def test_dockerfile_installs_wrapper_and_versions():
    text = (REPO / "Dockerfile.scanner").read_text()
    assert "COPY scanner/jarvis-run /usr/local/bin/jarvis-run" in text
    assert "/etc/jarvis/versions.json" in text


def test_build_command_wraps_only_when_asked(tmp_path):
    s = SandboxSettings()
    plain = sandbox.build_command("docker", s, tmp_path, tmp_path, ["semgrep", "x"])
    wrapped = sandbox.build_command("docker", s, tmp_path, tmp_path, ["semgrep", "x"],
                                    metrics_name="semgrep")
    assert plain[-2:] == ["semgrep", "x"] and "jarvis-run" not in plain
    i = wrapped.index(s.image)
    assert wrapped[i + 1:] == ["jarvis-run", "semgrep", "semgrep", "x"]
    assert "--network" in wrapped and wrapped[wrapped.index("--network") + 1] == "none"


def test_image_info(monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if "inspect" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "sha256:abc\n", "")
        return subprocess.CompletedProcess(cmd, 0, '{"semgrep": "1.2.3"}', "")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    info = sandbox.image_info("docker", SandboxSettings())
    assert info.id == "sha256:abc" and info.versions == {"semgrep": "1.2.3"}
    assert info.has_wrapper
    version_cmd = calls[1]
    assert "--network" in version_cmd and "none" in version_cmd
    assert not any(a.startswith("-v") or a == "--volume" for a in version_cmd)


def test_old_image_without_versions(monkeypatch):
    monkeypatch.setattr(sandbox.subprocess, "run", lambda cmd, **kw:
                        subprocess.CompletedProcess(cmd, 1, "", "No such file"))
    info = sandbox.image_info("docker", SandboxSettings())
    assert not info.has_wrapper and "jarvis setup" in info.notes[0]


def test_run_scanners_records_time_and_versions(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n")
    seen = []
    monkeypatch.setattr(sandbox, "image_info", lambda rt, s: sandbox.ImageInfo(
        "sha256:img", {"semgrep": "9.9"}))

    def fake_run(runtime, settings, src_dir, scans_dir, argv, online=False,
                 metrics_name=None, **kw):
        seen.append(metrics_name)
        return sandbox.RunResult(0, "", "")

    monkeypatch.setattr(sandbox, "run", fake_run)
    from jarvis import authz
    decisions = {m: authz.authorize(f"local:{src}", m) for m in ("static", "dependency")}
    report = pipeline.run_scanners("t", src, tmp_path / "scans", Settings(),
                                   "docker", log=lambda m: None, decisions=decisions)
    assert report.scanner_versions == {"semgrep": "9.9"}
    assert report.image_id == "sha256:img"
    assert seen == ["semgrep", "bandit"]                 # wrapper names passed
    assert all(s.duration_s is not None for s in report.statuses if s.status == "ok")
    # an image built before gitleaks was added: skipped and said so, not failed
    gl = next(s for s in report.statuses if s.name == "gitleaks")
    assert gl.status == "skipped" and "jarvis setup" in gl.detail
    saved = json.loads((tmp_path / "scans" / "summary.json").read_text())
    assert saved["scanner_versions"] == {"semgrep": "9.9"}


# --- corpus runs, comparison and CLI -------------------------------------

def replay_golden(app: Path, out: Path) -> None:
    """Stand-in for a real scan: copy the recorded output (incomplete: the
    dependency audit didn't run when it was recorded)."""
    shutil.copytree(GOLDEN / app.name, out / "scans")


def replay_complete(app: Path, out: Path) -> None:
    """The recorded output, marked as if every scanner had finished."""
    replay_golden(app, out)
    p = out / "scans" / "summary.json"
    data = json.loads(p.read_text())
    for st in data["statuses"]:
        st["status"], st["detail"] = "ok", ""
    p.write_text(json.dumps(data))


def test_run_corpus_with_recorded_output(tmp_path):
    result = bench.run_corpus(FIXTURES, tmp_path, replay_golden, log=lambda m: None)
    o = result["overall"]
    assert (o["tp"], o["fp"], o["fn"], o["tn"]) == (24, 7, 7, 18)
    assert o["cases"] == 56
    assert set(result["apps"]) == set(APPS)
    assert "Recall" in bench.to_markdown(result)


def test_compare_flags_recall_drop():
    before = bench.score({"findings": [F("a.py", 3), F("a.py", 11)],
                          "statuses": OK_STATUSES}, EXPECTED)
    after = bench.score({"findings": [F("a.py", 3)],
                         "statuses": OK_STATUSES}, EXPECTED)
    cmp = bench.compare(before, after)
    assert cmp["recall_dropped"] and cmp["newly_missed"] == ["v2"]
    assert not bench.compare(before, before)["recall_dropped"]


def test_cli_score_and_compare(tmp_path, capsys):
    out = tmp_path / "py.json"
    assert cli.main(["bench", "score", str(GOLDEN / "python"),
                     str(FIXTURES / "python" / "expected.json"),
                     "--json", str(out)]) == 0
    assert out.exists() and out.with_suffix(".md").exists()
    assert cli.main(["bench", "compare", str(out), str(out)]) == 0
    worse = json.loads(out.read_text())
    worse["overall"]["recall"] = 0.5
    worse["missed"] = worse["missed"] + ["py-eval"]
    (tmp_path / "worse.json").write_text(json.dumps(worse))
    assert cli.main(["bench", "compare", str(out), str(tmp_path / "worse.json")]) == 1
    assert "Recall dropped" in capsys.readouterr().out


def test_cli_bad_input_is_a_clear_error(tmp_path, capsys):
    assert cli.main(["bench", "score", str(tmp_path), str(tmp_path / "x.json")]) == 2
    assert "no summary.json" in capsys.readouterr().err


def test_works_without_claude(monkeypatch, tmp_path):
    """R7: nothing in scanning or benchmarking needs Claude Code."""
    monkeypatch.setenv("PATH", str(tmp_path))   # no claude (or anything) on PATH
    r = bench.score_results(GOLDEN / "javascript", FIXTURES / "javascript" / "expected.json")
    assert r["overall"]["tp"] == 8
    assert shutil.which("claude") is None


# --- M1 acceptance: merged issues vs raw scanner output -------------------

@pytest.mark.parametrize("app,raw_dup,issues_dup", [
    ("python", 0.5333, 0.2222), ("javascript", 0.3333, 0.0)])
def test_merging_cuts_duplicates_without_losing_recall(app, raw_dup, issues_dup):
    exp = FIXTURES / app / "expected.json"
    raw = bench.score_results(GOLDEN / app, exp, layer="raw")
    merged = bench.score_results(GOLDEN / app, exp, layer="issues")
    assert raw["duplicate_rate"] == raw_dup
    assert merged["duplicate_rate"] == issues_dup
    # Same cases found and missed: merging hides nothing (R3, R15).
    assert merged["missed"] == raw["missed"]
    assert merged["false_alarms"] == raw["false_alarms"]
    assert merged["overall"] == raw["overall"]
    assert not bench.compare(raw, merged)["recall_dropped"]


def test_default_layer_is_issues_when_present():
    r = bench.score_results(GOLDEN / "python", FIXTURES / "python" / "expected.json")
    assert r["layer"] == "issues"


def test_old_results_without_issues_need_raw_layer():
    with pytest.raises(bench.BenchError, match="--layer raw"):
        bench.score({"findings": []}, EXPECTED, layer="issues")


# --- per-language / per-category metrics and history ----------------------

def test_metrics_by_language_and_category(tmp_path):
    result = bench.run_corpus(FIXTURES, tmp_path, replay_golden, log=lambda m: None)
    langs = result["overall"]["by_language"]
    assert set(langs) >= {"python", "javascript", "typescript"}
    assert "dependencies" not in langs          # not assessed in golden output
    total = sum(m["tp"] + m["fn"] for m in langs.values())
    assert total == result["overall"]["tp"] + result["overall"]["fn"]
    cats = result["overall"]["by_category"]
    assert cats["sql-injection"]["tp"] == 3     # py fstring, py concat, js concat
    assert cats["prototype-pollution"]["fn"] == 1
    md = bench.to_markdown(result)
    assert "## By language" in md and "## By category" in md


def test_history_saves_and_detects_regressions(tmp_path):
    hdir = tmp_path / "history"
    good = bench.run_corpus(FIXTURES, tmp_path / "a", replay_golden, log=lambda m: None)
    bench.save_history(bench.history_entry(good, "base", "abc"), hdir)
    # Same dataset, cache and layer: compared. A holdout entry is not.
    bench.save_history(bench.history_entry(good, "other", "abc", dataset="holdout"), hdir)
    hist = bench.load_history(hdir, dataset="dev", cache="cold", layer=good["layer"])
    assert [e["name"] for e in hist] == ["base"]
    assert not bench.regression_against_history(good, hist)["recall_dropped"]

    worse = json.loads(json.dumps(good))
    worse["overall"]["recall"] = 0.5
    worse["apps"]["python"]["missed"].append("py-eval")
    cmp = bench.regression_against_history(worse, hist)
    assert cmp["recall_dropped"] and cmp["newly_missed"] == ["py-eval"]


def test_cold_and_cached_runs_are_kept_apart(tmp_path):
    good = bench.run_corpus(FIXTURES, tmp_path / "a", replay_golden, log=lambda m: None)
    bench.save_history(bench.history_entry(good, "warm", "abc", cache="cached"),
                       tmp_path / "h")
    assert bench.load_history(tmp_path / "h", cache="cold") == []


def test_cli_run_records_history_and_fails_on_regression(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.audit, "audit", lambda app, settings, out, **kw:
                        replay_complete(app, out))
    hdir = tmp_path / "hist"
    args = ["bench", "run", "--corpus", str(FIXTURES), "-o", str(tmp_path / "out"),
            "--history-dir", str(hdir)]
    assert cli.main(args + ["--name", "one"]) == 0
    assert "first comparable run" in capsys.readouterr().out
    assert cli.main(args + ["--name", "two"]) == 0
    files = sorted(f.name for f in hdir.glob("*.json"))
    assert len(files) == 4                    # raw and issues for each run
    assert sum("-raw-" in f for f in files) == 2
    # Make the saved history look better than today: a regression.
    for f in hdir.glob("*.json"):
        e = json.loads(f.read_text())
        e["overall"]["recall"] = 1.0
        f.write_text(json.dumps(e))
    assert cli.main(args + ["--name", "three"]) == 1
    assert cli.main(["bench", "history", "--history-dir", str(hdir)]) == 0


def test_history_never_overwrites(tmp_path):
    result = bench.run_corpus(FIXTURES, tmp_path / "a", replay_golden, log=lambda m: None)
    entry = bench.history_entry(result, "same", "abc")
    a = bench.save_history(entry, tmp_path / "h")
    b = bench.save_history(entry, tmp_path / "h")
    assert a != b and a.exists() and b.exists()


def test_run_scores_both_layers_from_one_scan(tmp_path, monkeypatch, capsys):
    scans = []
    monkeypatch.setattr(cli.audit, "audit", lambda app, settings, out, **kw:
                        (scans.append(app.name), replay_golden(app, out)))
    assert cli.main(["bench", "run", "--corpus", str(FIXTURES), "-o", str(tmp_path),
                     "--name", "x", "--no-history"]) == 0
    assert sorted(scans) == ["javascript", "python"]          # scanned once each
    out = capsys.readouterr().out
    assert (tmp_path / "x" / "results.json").exists()
    assert (tmp_path / "x" / "results-raw.json").exists()
    assert "raw vs issues on the same scan" in out
    assert "**Unchanged**: the same cases were found" in out   # dedup isn't detection


def test_scanner_coverage_lists_every_scanner(tmp_path):
    r = bench.score_results(GOLDEN / "python", FIXTURES / "python" / "expected.json")
    cov = {c["name"]: c["status"] for c in r["scanners"]}
    assert cov == {"semgrep": "ok", "bandit": "ok", "osv-scanner": "failed",
                   "flawfinder": "not applicable"}
    assert r["complete"] is False
    md = bench.to_markdown(r)
    assert "**Incomplete run.**" in md and "osv-scanner failed" in md
    assert "## Detection accuracy" in md and "## Report noise" in md


def test_old_results_say_coverage_not_recorded():
    cov = bench.scanner_coverage({"statuses": [{"name": "semgrep", "status": "ok"}]})
    assert {c["name"]: c["status"] for c in cov}["bandit"] == "not recorded"


def test_compare_separates_accuracy_from_noise():
    exp = FIXTURES / "python" / "expected.json"
    raw = bench.score_results(GOLDEN / "python", exp, layer="raw")
    merged = bench.score_results(GOLDEN / "python", exp, layer="issues")
    cmp = bench.compare(raw, merged)
    assert cmp["accuracy_changed"] is False and cmp["noise_changed"] is True
    assert cmp["metrics"]["findings"]["after"] < cmp["metrics"]["findings"]["before"]


def test_preserved_pre_and_post_m1_records():
    """R: separate pre-M1 and post-M1 benchmarks are kept and comparable."""
    hist = bench.load_history(REPO / "bench" / "history", source="recorded")
    by_name = {e["name"]: e for e in hist}
    pre, post = by_name["pre-m1"], by_name["post-m1"]
    assert (pre["layer"], post["layer"]) == ("raw", "issues")
    for k in ("tp", "fp", "fn", "tn", "precision", "recall"):
        assert pre["overall"][k] == post["overall"][k], k     # detection identical
    assert post["overall"]["duplicate_rate"] < pre["overall"]["duplicate_rate"]
    assert pre["missed"] == post["missed"]
    assert pre["complete"] is False and post["complete"] is False   # osv didn't run


def test_live_runs_never_compare_against_recorded(tmp_path, monkeypatch, capsys):
    """An incomplete live run is compared with nothing (not the recorded or
    the complete live entries) and exits 3 so CI notices."""
    hdir = tmp_path / "hist"
    shutil.copytree(REPO / "bench" / "history", hdir)
    monkeypatch.setattr(cli.audit, "audit", lambda app, settings, out, **kw:
                        replay_golden(app, out))
    assert cli.main(["bench", "run", "--corpus", str(FIXTURES), "-o", str(tmp_path / "o"),
                     "--history-dir", str(hdir), "--name", "first-live"]) == cli.EXIT_INCOMPLETE
    out = capsys.readouterr().out
    assert "first comparable run" in out and "INCOMPLETE run" in out
