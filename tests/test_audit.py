import json
import subprocess

import pytest

from jarvis import audit, cli, scanners
from jarvis.pipeline import ScanReport, ScannerStatus


def F(sev, path="a.py", line=1, tool="semgrep", rule="r"):
    return scanners.Finding(tool, rule, sev, path, line, "msg")


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   capture_output=True)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.email", "t@t")
    git(tmp_path, "config", "user.name", "t")
    (tmp_path / "old.py").write_text("x = 1\n")
    (tmp_path / "touched.py").write_text("y = 1\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    git(tmp_path, "checkout", "-qb", "feature")
    (tmp_path / "touched.py").write_text("y = 2\n")
    (tmp_path / "new.py").write_text("z = 1\n")
    (tmp_path / "requirements.txt").write_text("flask==1.0\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "change")
    return tmp_path


def test_changed_files_uses_merge_base(repo):
    assert audit.changed_files(repo, "main") == {
        "touched.py", "new.py", "requirements.txt"}


def test_changed_files_bad_ref_explains_fetch_depth(repo):
    with pytest.raises(audit.AuditError, match="fetch-depth"):
        audit.changed_files(repo, "origin/nope")


def test_only_changed_keeps_lockfile_findings():
    findings = [F("ERROR", "old.py"), F("ERROR", "new.py"),
                F("DEPENDENCY", "requirements.txt", None, "osv-scanner")]
    kept = audit.only_changed(findings, {"new.py", "requirements.txt"})
    assert [f.path for f in kept] == ["new.py", "requirements.txt"]


@pytest.mark.parametrize("fail_on,want", [
    ("critical", ["CRITICAL"]),
    ("high", ["CRITICAL", "ERROR", "HIGH"]),
    ("medium", ["CRITICAL", "ERROR", "HIGH", "WARNING", "DEPENDENCY"]),
    ("low", ["CRITICAL", "ERROR", "HIGH", "WARNING", "DEPENDENCY", "INFO"]),
    ("none", []),
])
def test_gate_levels(fail_on, want):
    findings = [F(s) for s in
                ["CRITICAL", "ERROR", "HIGH", "WARNING", "DEPENDENCY", "INFO"]]
    assert [f.severity for f in audit.blocking(findings, fail_on)] == want


def test_report_and_sarif(tmp_path):
    report = ScanReport("app", "abc", {"python": 2}, [],
                        [ScannerStatus("semgrep", "ok", 2)])
    findings = [F("ERROR", "a.py", 3), F("INFO", "b.py", None, "bandit")]
    audit.write_report(tmp_path / "r.md", report, findings, "high", "origin/main")
    text = (tmp_path / "r.md").read_text()
    assert text.startswith("# Jarvis audit: FAIL")
    assert "BLOCKING **ERROR**" in text and "changed since `origin/main`" in text

    audit.write_sarif(tmp_path / "o.sarif", findings)
    sarif = json.loads((tmp_path / "o.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    levels = {run["tool"]["driver"]["name"]: run["results"][0]["level"]
              for run in sarif["runs"]}
    assert levels == {"jarvis/bandit": "note", "jarvis/semgrep": "error"}
    # Findings without a line number still produce a valid location.
    bandit = next(r for r in sarif["runs"] if r["tool"]["driver"]["name"] == "jarvis/bandit")
    assert "region" not in bandit["results"][0]["locations"][0]["physicalLocation"]

    audit.write_report(tmp_path / "p.md", report, [], "high", None)
    assert (tmp_path / "p.md").read_text().startswith("# Jarvis audit: PASS")


def test_cli_exit_codes(tmp_path, monkeypatch):
    report = ScanReport("app", "abc", {}, [], [ScannerStatus("semgrep", "ok")])

    def fake(findings, statuses=None):
        if statuses:
            report.statuses = statuses
        monkeypatch.setattr(audit, "audit",
                            lambda *a, **k: (report, findings))

    monkeypatch.chdir(tmp_path)
    fake([F("ERROR")])
    assert cli.main(["audit", "."]) == audit.EXIT_GATE_FAILED
    assert cli.main(["audit", ".", "--fail-on", "critical"]) == 0
    fake([])
    assert cli.main(["audit", ".", "--sarif", "out.sarif"]) == 0
    assert (tmp_path / "out.sarif").exists()
    assert (tmp_path / ".jarvis" / "report.md").exists()
    fake([], [ScannerStatus("semgrep", "timed out")])
    assert cli.main(["audit", "."]) == 0
    assert cli.main(["audit", ".", "--strict"]) == 2


def test_audit_skips_its_own_output(tmp_path):
    (tmp_path / ".jarvis" / "scans").mkdir(parents=True)
    (tmp_path / ".jarvis" / "scans" / "x.py").write_text("")
    langs, _ = scanners.detect(tmp_path)
    assert not langs
