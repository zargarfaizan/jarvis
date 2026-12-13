"""M3: memory, caching, verdicts, resume, modes, progress, external benchmark."""

import io
import json
import shutil
import time
from pathlib import Path

import pytest

from jarvis import assess, audit, cli, external, memory, pipeline, progress, sandbox, scanners
from jarvis.config import Settings

REPO = Path(__file__).resolve().parent.parent
GOLDEN = REPO / "bench" / "golden" / "python"


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A copy of the Python fixture app and a fake container runtime that
    replays the real recorded scanner output."""
    src = tmp_path / "app"
    shutil.copytree(REPO / "bench" / "fixtures" / "python", src)
    (src / "expected.json").unlink()
    settings = Settings()
    settings.workdir = tmp_path / "work"
    state = {"runs": [], "interrupt": None,
             "versions": {"semgrep": "1", "quick_rules": 10}}
    monkeypatch.setattr(sandbox, "detect_runtime", lambda pref: "docker")
    monkeypatch.setattr(sandbox, "image_exists", lambda rt, img: True)
    monkeypatch.setattr(sandbox, "image_info",
                        lambda rt, s: sandbox.ImageInfo("sha256:img", dict(state["versions"])))
    monkeypatch.setattr(sandbox, "kill_run", lambda rt, rid: [])

    def fake_run(runtime, sb, src_dir, scans_dir, argv, online=False, metrics_name=None,
                 **kw):
        name = argv[0]
        state["runs"].append({"name": name, "argv": argv})
        if state["interrupt"] == name:
            raise KeyboardInterrupt
        out = {"semgrep": "semgrep.json", "bandit": "bandit.json",
               "osv-scanner": "osv.json"}[name]
        if (GOLDEN / out).exists():
            shutil.copy(GOLDEN / out, scans_dir / out)
        else:
            (scans_dir / out).write_text('{"results": []}')
        return sandbox.RunResult(1 if name == "bandit" else 0, "", "")

    monkeypatch.setattr(sandbox, "run", fake_run)
    return src, settings, state


def do_audit(src, settings, out, **kw):
    return audit.audit(src, settings, out, log=lambda m: None, **kw)[0]


def names(state):
    return [r["name"] for r in state["runs"]]


# --- cache ----------------------------------------------------------------

def test_unchanged_code_reuses_results_without_containers(env, tmp_path):
    src, settings, state = env
    first = do_audit(src, settings, tmp_path / "o1")
    assert sorted(names(state)) == ["bandit", "osv-scanner", "semgrep"]
    state["runs"].clear()
    second = do_audit(src, settings, tmp_path / "o2")
    assert names(state) == []                                  # 0 containers
    assert second.reused_from == first.assessment_id
    assert [i.fingerprint for i in second.issues] == [i.fingerprint for i in first.issues]
    assert second.metrics["cache"] == "hit"
    saved = json.loads((tmp_path / "o2" / "scans" / "summary.json").read_text())
    assert saved["reused_from"] == first.assessment_id         # reported, not hidden


@pytest.mark.parametrize("change", ["edit", "image", "mode", "no-cache"])
def test_cache_is_invalidated_by_any_relevant_change(env, tmp_path, change):
    src, settings, state = env
    do_audit(src, settings, tmp_path / "o1")
    state["runs"].clear()
    kw = {}
    if change == "edit":
        (src / "app" / "db.py").write_text((src / "app" / "db.py").read_text() + "\n# x\n")
    elif change == "image":
        state["versions"] = {"semgrep": "2", "quick_rules": 10}
    elif change == "mode":
        kw["mode"] = "quick"
    else:
        kw["use_cache"] = False
    do_audit(src, settings, tmp_path / "o2", **kw)
    assert names(state)                                         # scanned again


def test_cached_results_expire_with_the_vulnerability_database(env, tmp_path, monkeypatch):
    src, settings, state = env
    do_audit(src, settings, tmp_path / "o1")
    state["runs"].clear()
    real = time.time
    monkeypatch.setattr(memory.time, "time", lambda: real() + 25 * 3600)
    do_audit(src, settings, tmp_path / "o2")
    assert names(state)                                         # too old: rescanned


# --- human verdicts and possibly fixed -----------------------------------

def test_verdicts_carry_forward_by_fingerprint(env, tmp_path):
    src, settings, state = env
    first = do_audit(src, settings, tmp_path / "o1")
    sqli = next(i for i in first.issues if i.category == "sql-injection"
                and i.start_line == 36)                         # the allowlisted one
    assess.triage(settings, sqli.id, "confirmed_false_positive", "column is allowlisted")
    # an edit elsewhere forces a rescan; the issue's own code is unchanged
    other = src / "app" / "crypto.py"
    other.write_text(other.read_text() + "\n# touched\n")
    second = do_audit(src, settings, tmp_path / "o2")
    same = next(i for i in second.issues if i.fingerprint == sqli.fingerprint)
    assert same.outcome.value == "confirmed_false_positive" and same.basis == "human"
    assert same.human_note == "column is allowlisted"
    assert second.metrics["verdicts_applied"] == 1
    assert len(second.issues) == len(first.issues)              # still listed, not hidden


def test_disappeared_issues_are_listed_as_possibly_fixed(env, tmp_path):
    src, settings, state = env
    first = do_audit(src, settings, tmp_path / "o1")
    cmds = src / "app" / "commands.py"
    cmds.write_text(cmds.read_text().replace('f"ping -c 1 {host}", shell=True',
                                             '["ping", "-c", "1", host]'))
    second = do_audit(src, settings, tmp_path / "o2")
    # The fake runtime still reports line 8, but the code there changed, so
    # the old issue's fingerprint is gone: it's listed as possibly fixed.
    fixed = second.possibly_fixed
    assert fixed and all(f["path"] == "app/commands.py" for f in fixed)
    assert any(f["start_line"] == 8 for f in fixed)
    old = {i.fingerprint for i in first.issues}
    assert {f["fingerprint"] for f in fixed} <= old
    # Only a person can mark something remediated.
    assert all(i.outcome.value != "remediated" for i in second.issues)


def test_triage_rejects_unknown_ids_and_statuses(env, tmp_path):
    src, settings, _ = env
    do_audit(src, settings, tmp_path / "o1")
    from jarvis.errors import JarvisError
    with pytest.raises(JarvisError, match="no issue"):
        assess.triage(settings, "Jnope", "accepted_risk")
    with pytest.raises(JarvisError, match="unknown status"):
        assess.triage(settings, "Jnope", "ignore")


def test_targets_are_isolated(env, tmp_path):
    src, settings, state = env
    first = do_audit(src, settings, tmp_path / "o1")
    assess.triage(settings, first.issues[0].id, "accepted_risk")
    other = tmp_path / "other"
    shutil.copytree(src, other)
    second = do_audit(other, settings, tmp_path / "o2")
    assert all(i.outcome.value == "needs_review" for i in second.issues)
    assert second.reused_from is None                           # different target


# --- interruption and resume ---------------------------------------------

def test_resume_reruns_only_what_did_not_finish(env, tmp_path):
    src, settings, state = env
    state["interrupt"] = "bandit"
    with pytest.raises(pipeline.Interrupted):
        do_audit(src, settings, tmp_path / "o1")
    mem = memory.Memory(settings.memory_path())
    row = mem.history()[0]
    assert row["state"] == "interrupted"
    state["interrupt"], state["runs"] = None, []
    report = do_audit(src, settings, tmp_path / "o1", resume_id=row["id"], use_cache=False)
    assert "semgrep" not in names(state)                        # 0 repeated steps
    assert sorted(names(state)) == ["bandit", "osv-scanner"]
    assert report.state == "complete" and mem.get(row["id"])["state"] == "complete"
    sem = next(s for s in report.statuses if s.name == "semgrep")
    assert "reused" in sem.detail


def test_cli_resume_and_history(env, tmp_path, capsys, monkeypatch):
    src, settings, state = env
    monkeypatch.setattr(cli.config, "load", lambda p: settings)
    state["interrupt"] = "bandit"
    assert cli.main(["audit", str(src), "-o", str(tmp_path / "o"), "--fail-on", "none"]) == 2
    aid = memory.Memory(settings.memory_path()).history()[0]["id"]
    state["interrupt"] = None
    assert cli.main(["resume", aid]) == 0
    assert cli.main(["history"]) == 0
    out = capsys.readouterr().out
    assert aid in out and "complete" in out
    assert cli.main(["resume", aid]) == 2                       # nothing left to resume


# --- modes and progress ---------------------------------------------------

def test_modes_pick_scanners_and_quick_rules(env, tmp_path):
    src, settings, state = env
    report = do_audit(src, settings, tmp_path / "o1", mode="quick")
    assert sorted(names(state)) == ["osv-scanner", "semgrep"]   # no bandit in quick
    assert report.not_in_mode == ["bandit"]
    sem = next(r for r in state["runs"] if r["name"] == "semgrep")
    assert any(a.startswith("/rules-quick/") for a in sem["argv"])
    with pytest.raises(ValueError):
        scanners.select({}, set(), "deep")


def test_quick_mode_falls_back_when_image_lacks_quick_rules(env, tmp_path):
    src, settings, state = env
    state["versions"] = {"semgrep": "1"}
    do_audit(src, settings, tmp_path / "o1", mode="quick")
    sem = next(r for r in state["runs"] if r["name"] == "semgrep")
    assert not any("/rules-quick" in a for a in sem["argv"])


def test_progress_plain_and_interactive():
    lines = []
    p = progress.Progress(stream=io.StringIO(), interactive=False, log=lines.append)
    with p.step("semgrep") as tick:
        tick["suffix"] = " (3 findings)"
    assert lines[0] == "      semgrep …" and lines[1].startswith("      semgrep: done in")
    stream = io.StringIO()
    p = progress.Progress(stream=stream, interactive=True, log=lines.append)
    with p.step("slow"):
        time.sleep(1.2)
    assert "\r      slow … 1s" in stream.getvalue()


def test_metrics_recorded_per_assessment(env, tmp_path):
    src, settings, _ = env
    report = do_audit(src, settings, tmp_path / "o1")
    m = memory.Memory(settings.memory_path()).history()[0]["metrics"]
    assert m["issues"] == len(report.issues) and m["observations"] == len(report.findings)
    assert m["cache"] == "miss" and m["wall_seconds"] >= 0
    assert set(m["scanners"]) == {"semgrep", "bandit", "osv-scanner"}
    assert sum(m["by_severity"].values()) == len(report.issues)


# --- clone reuse -----------------------------------------------------------

def test_clone_reused_only_when_remote_unchanged(tmp_path, monkeypatch):
    from jarvis import workspace
    dest = tmp_path / "clone"
    (dest / ".git").mkdir(parents=True)
    calls = []
    monkeypatch.setattr(workspace, "clone", lambda repo, d: calls.append(repo))
    monkeypatch.setattr(workspace, "head_commit", lambda d: "abc")
    monkeypatch.setattr(workspace, "remote_head", lambda repo: "abc")
    assert workspace.clone_or_reuse("o/r", dest) is True and calls == []
    monkeypatch.setattr(workspace, "remote_head", lambda repo: "def")
    assert workspace.clone_or_reuse("o/r", dest) is False and calls == ["o/r"]


# --- bench isolation and external benchmark -------------------------------

def test_bench_never_uses_your_memory_or_caches(tmp_path):
    s = Settings()
    bs = cli.bench_settings(s, tmp_path / "run")
    assert bs.memory_path() != s.memory_path()
    assert bs.osv_db_path() != s.osv_db_path()
    assert str(bs.memory_path()).startswith(str(tmp_path))


def test_holdout_split_is_fixed_and_about_one_in_five():
    names_ = [f"BenchmarkTest{i:05d}" for i in range(1, 1231)]
    picks = [external.in_holdout(n) for n in names_]
    assert picks == [external.in_holdout(n) for n in names_]      # deterministic
    assert 0.15 < sum(picks) / len(picks) < 0.25


def test_convert_benchmark_csv(tmp_path):
    src = tmp_path / "bp"
    (src / "testcode").mkdir(parents=True)
    rows = ["# test name, category, real vulnerability, cwe, Benchmark version: 0.1"]
    for i in range(1, 41):
        name = f"BenchmarkTest{i:05d}"
        (src / "testcode" / f"{name}.py").write_text("a\nb\nc\n")
        rows.append(f"{name},sqli,{'true' if i % 2 else 'false'},89")
    rows.append("BenchmarkTest99999,sqli,true,89")              # file missing: skipped
    (src / "expectedresults-0.1.csv").write_text("\n".join(rows) + "\n")
    sets = external.convert("benchmarkpython", src)
    all_cases = sets["dev"]["cases"] + sets["holdout"]["cases"]
    assert len(all_cases) == 40
    assert not {c["id"] for c in sets["dev"]["cases"]} & {c["id"] for c in sets["holdout"]["cases"]}
    c = all_cases[0]
    assert c["lines"] == [[1, 3]] and c["cwe"] == "CWE-89" and c["path"].startswith("testcode/")
    assert sets["dev"]["license"] == "GPL-3.0"


def test_fetch_checks_out_the_pinned_commit(tmp_path, monkeypatch):
    from jarvis import safegit
    b = external.BENCHMARKS["benchmarkpython"]
    heads = iter(["other", b.commit])
    calls = []
    monkeypatch.setattr(safegit, "clone", lambda url, dest: (Path(dest).mkdir(parents=True),
                        type("P", (), {"returncode": 0, "stderr": ""})())[1])
    monkeypatch.setattr(safegit, "head_commit", lambda d: next(heads))
    monkeypatch.setattr(safegit, "run", lambda args, **kw: calls.append(args) or
                        type("P", (), {"returncode": 0, "stderr": ""})())
    external.fetch("benchmarkpython", tmp_path)
    assert calls[0][:2] == ["fetch", "--depth"] and calls[1][-1] == b.commit
