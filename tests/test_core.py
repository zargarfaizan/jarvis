import json
from collections import Counter
from pathlib import Path

import pytest

from jarvis import config, discover, scanners
from jarvis.config import SandboxSettings
from jarvis.github import parse_repo
from jarvis.pipeline import ScanReport, ScannerStatus, write_notes
from jarvis.sandbox import build_command
from jarvis.scope import ScopeResult


@pytest.mark.parametrize("raw,want", [
    ("owner/repo", "owner/repo"),
    ("https://github.com/owner/repo", "owner/repo"),
    ("https://github.com/owner/repo.git", "owner/repo"),
    ("github.com/owner/repo/tree/main", "owner/repo"),
])
def test_parse_repo(raw, want):
    assert parse_repo(raw) == want


@pytest.mark.parametrize("bad", ["owner", "a/b/c d", "../etc", "own er/repo", "a/.."])
def test_parse_repo_rejects(bad):
    with pytest.raises(ValueError):
        parse_repo(bad)


def test_config_defaults_are_strict(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    s = config.load()
    assert s.scope.require_security_policy and not s.scope.allow_archived


def test_config_loads_and_rejects_unknown(tmp_path):
    p = tmp_path / "jarvis.toml"
    p.write_text('workdir = "w"\n[scope]\ndenylist = ["A/B"]\n'
                 '[sandbox]\nruntime = "podman"\n')
    s = config.load(p)
    assert s.workdir == Path("w") and s.scope.denylist == ["a/b"]
    assert s.sandbox.runtime == "podman"
    p.write_text('[sandbox]\nruntime = "host"\n')
    with pytest.raises(ValueError):
        config.load(p)
    p.write_text('[scope]\nyolo = true\n')
    with pytest.raises(ValueError):
        config.load(p)


def test_sandbox_command_is_locked_down(tmp_path):
    cmd = build_command("docker", SandboxSettings(), tmp_path, tmp_path,
                        ["semgrep"], online=False)
    joined = " ".join(cmd)
    for flag in ["--network none", "--read-only", "--cap-drop ALL",
                 "no-new-privileges", "--pids-limit"]:
        assert flag in joined
    assert f"{tmp_path.resolve()}:/src:ro" in cmd
    online = build_command("docker", SandboxSettings(), tmp_path, tmp_path,
                           ["osv-scanner"], online=True)
    assert "none" not in online[online.index("--network") + 1]
    assert f"{tmp_path.resolve()}:/src:ro" in online


def test_detect_skips_vendored(tmp_path):
    (tmp_path / "app.py").write_text("x=1")
    (tmp_path / "lib.c").write_text("")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "a.js").write_text("")
    (tmp_path / "requirements.txt").write_text("flask==1.0")
    langs, locks = scanners.detect(tmp_path)
    assert langs == Counter({"python": 1, "c": 1})
    assert locks == {"requirements.txt"}
    names = [s.name for s in scanners.select(langs, locks)]
    assert names == ["semgrep", "bandit", "flawfinder", "gitleaks", "osv-scanner"]
    assert scanners.select(Counter(), set()) == []


def test_semgrep_argv_uses_local_rules_only():
    argv = scanners._semgrep_argv(["python", "cpp", "c"])
    configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
    assert configs == ["/rules/c", "/rules/python"]
    assert "--metrics" in argv


def test_parsers(tmp_path):
    (tmp_path / "s.json").write_text(json.dumps({"results": [{
        "check_id": "r1", "path": "/src/a.py", "start": {"line": 3},
        "extra": {"severity": "ERROR", "message": "bad"}}]}))
    f = scanners.parse_semgrep(tmp_path / "s.json")[0]
    assert (f.path, f.line, f.severity) == ("a.py", 3, "ERROR")

    (tmp_path / "b.json").write_text(json.dumps({"results": [{
        "test_id": "B602", "test_name": "shell", "filename": "/src/x.py",
        "line_number": 9, "issue_severity": "HIGH", "issue_text": "t"}]}))
    assert scanners.parse_bandit(tmp_path / "b.json")[0].path == "x.py"

    (tmp_path / "o.json").write_text(json.dumps({"results": [{
        "source": {"path": "/src/requirements.txt"},
        "packages": [{"package": {"name": "flask", "ecosystem": "PyPI",
                                  "version": "1.0"},
                      "vulnerabilities": [{"id": "GHSA-x",
                                           "aliases": ["CVE-2023-1"],
                                           "summary": "s"}]}]}]}))
    o = scanners.parse_osv(tmp_path / "o.json")[0]
    assert "CVE-2023-1" in o.rule and o.path == "requirements.txt"

    (tmp_path / "f.sarif").write_text(json.dumps({"runs": [{"results": [{
        "ruleId": "FF1", "level": "error", "message": {"text": "m"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "file:///src/a.c"},
            "region": {"startLine": 4}}}]}]}]}))
    s = scanners.parse_sarif("flawfinder")(tmp_path / "f.sarif")[0]
    assert (s.path, s.severity) == ("a.c", "HIGH")

    assert scanners.parse_semgrep(tmp_path / "missing.json") == []


def test_notes(tmp_path):
    report = ScanReport("a/b", "abc", {"python": 2}, ["requirements.txt"],
                        [ScannerStatus("semgrep", "ok", 1)],
                        [scanners.Finding("semgrep", "r", "ERROR", "a.py", 1, "m")])
    result = ScopeResult("a/b", True, policy_url="https://x", channel="GHSA")
    write_notes(tmp_path / "notes.md", report, result)
    text = (tmp_path / "notes.md").read_text()
    assert "Report through | GHSA" in text and "`a.py:1`" in text
    assert "Triage" in text


def test_discover_aggregates(tmp_path):
    advs = [
        {"source_code_location": "https://github.com/a/b", "severity": "high",
         "published_at": "2026-05-01T00:00:00Z", "cve_id": "CVE-1",
         "vulnerabilities": [{"package": {"ecosystem": "pip"}}]},
        {"source_code_location": "https://github.com/A/B", "severity": "low",
         "published_at": "2026-06-01T00:00:00Z", "ghsa_id": "GHSA-2"},
        {"source_code_location": "https://gitlab.com/x/y"},
    ]

    class GH:
        def paginate(self, *a, **k):
            return iter(advs)

    repos = discover.collect(GH(), 365)
    assert list(repos) == ["a/b"]
    r = repos["a/b"]
    assert r["count"] == 2 and r["last"] == "2026-06-01"
    n = discover.write_csv(repos, tmp_path / "t.csv", min_count=2)
    assert n == 1 and "CVE-1;GHSA-2" in (tmp_path / "t.csv").read_text()
