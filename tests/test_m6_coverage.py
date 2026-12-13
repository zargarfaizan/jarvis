"""M6: secret scanning, parallel scanners, CI base detection, memory metrics."""

import json
import re
import subprocess
import threading
import time
from pathlib import Path

import pytest

from jarvis import audit, findings, pipeline, report as rpt, sandbox, scanners
from tests.test_m3_memory import do_audit

REPO = Path(__file__).resolve().parent.parent

GITLEAKS_OUTPUT = [{
    "RuleID": "generic-api-key", "Description": "Detected a Generic API Key",
    "File": "/src/app/settings.py", "StartLine": 4, "EndLine": 4,
    "Secret": "q8Vf3LmZ2xT9wKp4Rb7NcY6hJd1GsE5u",
    "Match": 'PAYMENTS_API_KEY = "q8Vf3LmZ2xT9wKp4Rb7NcY6hJd1GsE5u"',
    "Entropy": 4.6, "Fingerprint": "app/settings.py:generic-api-key:4",
}]


# --- gitleaks ------------------------------------------------------------------

def test_gitleaks_output_never_keeps_the_secret(tmp_path):
    f = tmp_path / "gitleaks.json"
    f.write_text(json.dumps(GITLEAKS_OUTPUT))
    (found,) = scanners.parse_gitleaks(f)
    assert (found.tool, found.path, found.line) == ("gitleaks", "app/settings.py", 4)
    assert "q8Vf3LmZ" not in repr(found)
    issue = findings.normalize([found], tmp_path, "t", None, {})[0]
    assert issue.category == "hardcoded-secret" and issue.cwe == ["CWE-798"]
    assert "q8Vf3LmZ" not in issue.model_dump_json()


def test_gitleaks_tolerates_empty_or_broken_output(tmp_path):
    f = tmp_path / "gitleaks.json"
    for text in ("", "[]", "{not json", '{"unexpected": 1}'):
        f.write_text(text)
        assert scanners.parse_gitleaks(f) == []


def test_gitleaks_uses_jarvis_config_not_the_repositorys():
    argv = scanners._gitleaks_argv([])
    assert argv[argv.index("--config") + 1] == "/etc/jarvis/gitleaks.toml"
    assert argv[argv.index("--gitleaks-ignore-path") + 1] == "/etc/jarvis/gitleaks-ignore"
    assert "--redact" in argv and "--follow-symlinks" not in argv
    s = next(s for s in scanners.SCANNERS if s.name == "gitleaks")
    assert not s.online and s.image_key == "gitleaks"


def test_gitleaks_config_skips_the_same_folders_as_jarvis():
    text = (REPO / "scanner" / "gitleaks.toml").read_text()
    pattern = re.search(r"paths = \['''(.*)'''\]", text).group(1)
    rx = re.compile(pattern)
    for d in scanners.SKIP_DIRS:
        assert rx.search(f"a/{d}/x.py") and rx.search(f"{d}/x.py"), d
    assert not rx.search("app/settings.py")
    assert 'path = "/etc/jarvis/gitleaks-default.toml"' in text


def test_dockerfile_pins_gitleaks_by_checksum():
    text = (REPO / "Dockerfile.scanner").read_text()
    assert "ARG GITLEAKS_VERSION=8.30.1" in text
    assert re.search(r"GITLEAKS_SHA256_AMD64=[0-9a-f]{64}", text)
    assert re.search(r"GITLEAKS_CONFIG_SHA256=[0-9a-f]{64}", text)
    assert text.count("sha256sum -c") >= 2
    assert '"gitleaks": v("gitleaks", "version")' in text


def test_suppression_files_are_reported(env, tmp_path):
    src, settings, state = env
    (src / ".gitleaksignore").write_text("app/settings.py:generic-api-key:4\n")
    (src / ".semgrepignore").write_text("app/\n")
    r, f = audit.audit(src, settings, tmp_path / "o", log=lambda m: None)
    assert r.suppression_files == [".gitleaksignore (gitleaks)", ".semgrepignore (semgrep)"]
    audit.write_report(tmp_path / "o" / "report.md", r, f, "high", None)
    rep = rpt.load(tmp_path / "o" / "report.json")
    assert any(".gitleaksignore" in x and "can hide findings" in x for x in rep.limitations)


# --- parallel scanners -------------------------------------------------------------

def _slow_runtime(state, delay=0.3):
    lock, live = threading.Lock(), {"now": 0, "max": 0}

    def fake_run(runtime, sb, src_dir, scans_dir, argv, **kw):
        with lock:
            live["now"] += 1
            live["max"] = max(live["max"], live["now"])
        time.sleep(delay)
        with lock:
            live["now"] -= 1
        name = argv[0]
        state["runs"].append({"name": name, "argv": argv})
        out = {"semgrep": "semgrep.json", "bandit": "bandit.json",
               "osv-scanner": "osv.json", "gitleaks": "gitleaks.json"}[name]
        (scans_dir / out).write_text("[]" if name == "gitleaks" else '{"results": []}')
        return sandbox.RunResult(0, "", "")
    return fake_run, live


@pytest.mark.parametrize("parallel,expect", [(1, 1), (2, 2), (3, 3)])
def test_parallel_runs_respect_the_limit(env, tmp_path, monkeypatch, parallel, expect):
    src, settings, state = env
    settings.sandbox.parallel = parallel
    fake, live = _slow_runtime(state)
    monkeypatch.setattr(sandbox, "run", fake)
    started = time.monotonic()
    report = do_audit(src, settings, tmp_path / "o", use_cache=False)
    took = time.monotonic() - started
    assert live["max"] == expect
    # fixed report order whatever finished first
    assert [s.name for s in report.statuses] == ["semgrep", "bandit", "gitleaks",
                                                 "osv-scanner"]
    assert report.state == "complete"
    if parallel > 1:
        assert took < 4 * 0.3                           # faster than one at a time


def test_parallel_interrupt_kills_and_keeps_finished_work(env, tmp_path, monkeypatch):
    src, settings, state = env
    settings.sandbox.parallel = 2
    killed = []
    monkeypatch.setattr(sandbox, "kill_run", lambda rt, rid: killed.append(rid) or ["c"])
    fake, live = _slow_runtime(state, delay=0.05)

    def run(runtime, sb, src_dir, scans_dir, argv, **kw):
        if argv[0] == "gitleaks":
            raise KeyboardInterrupt
        return fake(runtime, sb, src_dir, scans_dir, argv, **kw)
    monkeypatch.setattr(sandbox, "run", run)
    with pytest.raises(pipeline.Interrupted):
        do_audit(src, settings, tmp_path / "o")
    assert killed
    saved = json.loads((tmp_path / "o" / "scans" / "summary.json").read_text())
    ok = {s["name"] for s in saved["statuses"] if s["status"] == "ok"}
    assert ok and ok <= {"semgrep", "bandit"}         # what finished first is kept


def test_stop_file_stops_a_parallel_run(env, tmp_path, monkeypatch):
    src, settings, state = env
    settings.sandbox.parallel = 2
    fake, live = _slow_runtime(state, delay=0.6)
    monkeypatch.setattr(sandbox, "kill_run", lambda rt, rid: [])

    def run(*a, **kw):
        settings.workdir.mkdir(parents=True, exist_ok=True)
        (settings.workdir / "STOP").write_text("")
        return fake(*a, **kw)
    monkeypatch.setattr(sandbox, "run", run)
    with pytest.raises(pipeline.Interrupted, match="STOP"):
        do_audit(src, settings, tmp_path / "o")


# --- CI base detection ------------------------------------------------------------

def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@t")
    git(r, "config", "user.name", "t")
    (r / "a.py").write_text("x = 1\n")
    git(r, "add", ".")
    git(r, "commit", "-qm", "one")
    return r


def test_changed_since_auto(repo):
    logs = []
    assert audit.resolve_base(repo, "origin/dev", env={}) == "origin/dev"   # as given
    assert audit.resolve_base(repo, None, env={}) is None
    assert audit.resolve_base(repo, "auto", env={}, log=logs.append) is None
    assert "whole tree" in logs[-1]
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    assert audit.resolve_base(repo, "auto", env={}, log=logs.append) == "origin/main"
    git(repo, "update-ref", "refs/remotes/origin/release", "HEAD")
    assert audit.resolve_base(repo, "auto", env={"GITHUB_BASE_REF": "release"},
                              log=logs.append) == "origin/release"
    assert "GITHUB_BASE_REF" in logs[-1]
    with pytest.raises(audit.AuditError, match="fetch-depth: 0"):
        audit.resolve_base(repo, "auto", env={"GITHUB_BASE_REF": "missing"})


def test_hostile_base_ref_name_is_not_an_option(repo):
    """A branch name from CI variables is passed to git as a ref, never as an
    option."""
    with pytest.raises(audit.AuditError):
        audit.resolve_base(repo, "auto", env={"GITHUB_BASE_REF": "--output=/tmp/x"})
    assert not Path("/tmp/x").exists()


# --- memory metrics -----------------------------------------------------------------

def test_process_memory_is_reported_separately(tmp_path):
    from jarvis import bench
    scans = tmp_path
    (scans / "osv-scanner.metrics.json").write_text(json.dumps(
        {"peak_memory_bytes": 3_000_000_000, "peak_anon_memory_bytes": 200_000_000,
         "cpu_seconds": 1}))
    res = bench.resources({"statuses": [{"name": "osv-scanner", "status": "ok",
                                                 "duration_s": 2}]}, scans)
    assert res["peak_memory_bytes"] == 3_000_000_000
    assert res["peak_anon_memory_bytes"] == 200_000_000
