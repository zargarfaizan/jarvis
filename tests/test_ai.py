import pytest

from jarvis import ai
from jarvis.config import AISettings
from jarvis.scanners import Finding

SRC = "import subprocess\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n"

GOOD_PATCH = """--- a/app.py
+++ b/app.py
@@ -3,2 +3,2 @@
 def run(cmd):
-    return subprocess.run(cmd, shell=True)
+    return subprocess.run(cmd, shell=False)
"""


def reply(patch=GOOD_PATCH, verdict="real"):
    return (f"<verdict>{verdict}</verdict>\n"
            f"<explanation>Shell injection. Turn the shell off.</explanation>\n"
            f"<patch>\n{patch}</patch>")


@pytest.fixture
def root(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text(SRC)
    monkeypatch.setenv(ai.API_KEY_ENV, "test-key")
    return tmp_path


def F(rule="B602 shell", path="app.py", line=4, tool="bandit", msg="shell=True"):
    return Finding(tool, rule, "HIGH", path, line, msg,
                   extra={"test_id": rule.split()[0]})


def test_never_sends_secrets_dependencies_or_outside_files(root):
    (root.parent / "outside.py").write_text("x\n")
    findings = [
        F("B105 hardcoded_password_string", msg="Possible hardcoded password"),
        F("generic.secrets.aws-key", tool="semgrep", msg="AWS key"),
        F("GHSA-1", path="package-lock.json", line=None, tool="osv-scanner"),
        F(path="../outside.py", line=1),
        F(),
    ]
    send, skipped = ai.eligible(root, findings, limit=10)
    assert send == [findings[4]]
    reasons = {f.rule: r for f, r in skipped}
    assert "secret" in reasons["B105 hardcoded_password_string"]
    assert "secret" in reasons["generic.secrets.aws-key"]
    assert reasons["B602 shell"] == "file not found"
    assert "GHSA-1" not in reasons  # dependencies are silently left to built-in advice


def test_respects_limit_and_skips_existing_autofix(root):
    fixed = F(); fixed.fix = "Semgrep autofix available in autofix.patch"
    send, skipped = ai.eligible(root, [fixed, F(), F(line=3)], limit=1)
    assert len(send) == 1 and "limit" in skipped[0][1]


def test_prompt_is_a_numbered_excerpt(root):
    p = ai.build_prompt(root, F(), context=1)
    assert "3 | def run(cmd):" in p and "4 |     return" in p
    assert "1 | import" not in p  # outside the context window


def test_suggest_checks_patches_and_rejects_other_files(root):
    calls = []

    def fake(settings, key, prompt):
        calls.append(prompt)
        return [reply(), reply(GOOD_PATCH.replace("app.py", "other.py")),
                reply(GOOD_PATCH.replace("shell=True", "shell=Maybe"))][len(calls) - 1]

    findings = [F(), F(line=3), F(line=2)]
    out, _ = ai.suggest(root, findings, AISettings(), call=fake, log=lambda m: None)
    assert [a.applies for a in out] == [True, False, False]
    assert out[0].verdict == "real" and "Shell injection" in out[0].explanation
    assert "different file" in out[1].error and out[1].patch == ""
    assert out[2].patch and not out[2].applies  # wrong context: manual edit
    assert (root / "app.py").read_text() == SRC  # nothing applied


def test_stops_on_bad_key(root):
    n = []

    def fake(*a):
        n.append(1)
        raise ai.AIError("API returned 401: invalid key")

    out, _ = ai.suggest(root, [F(), F(line=3)], AISettings(), call=fake,
                        log=lambda m: None)
    assert len(n) == 1 and "401" in out[0].error


def test_needs_api_key(root, monkeypatch):
    monkeypatch.delenv(ai.API_KEY_ENV)
    with pytest.raises(ai.AIError, match="ANTHROPIC_API_KEY"):
        ai.suggest(root, [F()], AISettings())


def test_cli_end_to_end_report(root, monkeypatch, tmp_path):
    """Scanner results -> built-in and AI suggestions -> report and patches."""
    import json
    from jarvis import audit, cli, scanners
    from jarvis.pipeline import ScanReport, ScannerStatus

    (root / "package-lock.json").write_text("{}")
    osv = {"results": [{"source": {"path": "/src/package-lock.json"},
                        "packages": [{"package": {"name": "multer", "version": "2.2.0",
                                                  "ecosystem": "npm"},
                                      "vulnerabilities": [{"id": "GHSA-x", "summary": "DoS",
                                                           "affected": [{"package": {"name": "multer"},
                                                                         "ranges": [{"events": [{"fixed": "2.5.0"}]}]}]}]}]}]}
    (tmp_path / "osv.json").write_text(json.dumps(osv))
    findings = scanners.rank(scanners.parse_osv(tmp_path / "osv.json") + [F()])
    report = ScanReport("app", "abc", {"python": 1}, ["package-lock.json"],
                        [ScannerStatus("bandit", "ok", 1)])
    monkeypatch.setattr(audit, "audit", lambda *a, **k: (report, findings))
    monkeypatch.setattr(ai, "call_api", lambda *a: reply())
    monkeypatch.chdir(root)

    assert cli.main(["audit", ".", "--ai-fix"]) == audit.EXIT_GATE_FAILED
    text = (root / ".jarvis" / "report.md").read_text()
    assert "| multer | `package-lock.json` | 2.2.0 | 2.5.0+ | 1 of 1 |" in text
    assert "AI fix (real, patch in `ai-fix.patch`)" in text
    assert "Fix: Pass a list of arguments with shell=False" in text
    assert "shell=False" in (root / ".jarvis" / "ai-fix.patch").read_text()
    assert (root / "app.py").read_text() == SRC


def test_cli_ai_fix_fails_fast_without_key(root, monkeypatch):
    from jarvis import audit, cli
    monkeypatch.delenv(ai.API_KEY_ENV)
    called = []
    monkeypatch.setattr(audit, "audit", lambda *a, **k: called.append(1))
    monkeypatch.chdir(root)
    assert cli.main(["audit", ".", "--ai-fix"]) == 2
    assert not called  # refused before scanning
