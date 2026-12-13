"""Normalization, merging, fingerprints, R12 completeness and redaction."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from jarvis import cwe, findings, fixes, redact, scanners
from jarvis.findings import Issue, Outcome
from jarvis.scanners import Finding

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "bench" / "fixtures"
GOLDEN = REPO / "bench" / "golden"


def F(tool="semgrep", rule="r", sev="ERROR", path="a.py", line=1, msg="m", **extra):
    return Finding(tool, rule, sev, path, line, msg, extra=extra)


def golden_issues(app):
    raw = []
    for s in scanners.SCANNERS:
        if (GOLDEN / app / s.output).exists():
            raw += s.parse(GOLDEN / app / s.output)
    raw = scanners.rank(raw)
    fixes.suggest(FIXTURES / app, raw)
    return raw, findings.normalize(raw, FIXTURES / app, f"bench/{app}")


# --- CWE reference -------------------------------------------------------

@pytest.mark.parametrize("value,want", [
    (89, "CWE-89"), ("89", "CWE-89"), ("CWE-89", "CWE-89"),
    ("CWE-89: Improper Neutralization of Special Elements", "CWE-89"),
    ("cwe-022", "CWE-22"), (None, None), ("none", None),
])
def test_cwe_normalize(value, want):
    assert cwe.normalize(value) == want


def test_every_family_cwe_is_unique_and_documented():
    seen = {}
    for fam in cwe.FAMILIES:
        assert fam.references and fam.impact and fam.remediation and fam.regression_test
        for c in fam.cwes:
            assert c not in seen, f"{c} in {seen.get(c)} and {fam.key}"
            seen[c] = fam.key
    assert not (set(seen) & cwe.GENERIC)


# --- merging rules -------------------------------------------------------

def test_same_line_same_family_merges_across_scanners():
    a = F("semgrep", "sql", line=15, cwe=["CWE-89: SQLi"])
    b = F("bandit", "B608", "MEDIUM", line=15, cwe=89)
    assert findings.same_issue(a, b)


def test_generic_cwe_merges_only_on_the_exact_line():
    specific = F("semgrep", "yaml", line=12, cwe=["CWE-502"])
    generic_same = F("bandit", "B506", line=12, cwe=20)
    generic_near = F("bandit", "B506", line=13, end_line=13, cwe=20)
    assert findings.same_issue(specific, generic_same)
    assert not findings.same_issue(specific, generic_near)


def test_different_families_on_one_line_stay_separate():
    debug = F("semgrep", "debug", line=45, cwe=["CWE-489"])
    bind = F("semgrep", "host", line=45, cwe=["CWE-668"])
    ssrf = F("semgrep", "ssrf", line=33, cwe=["CWE-918"])
    timeout = F("bandit", "B113", line=33, cwe=400)
    assert not findings.same_issue(debug, bind)
    assert not findings.same_issue(ssrf, timeout)


def test_observations_without_cwe_never_merge_with_others():
    a = F("flawfinder", "strcpy", line=7)
    b = F("semgrep", "x", line=7, cwe=["CWE-120"])
    assert not findings.same_issue(a, b)


def test_overlapping_spans_merge_but_adjacent_lines_do_not():
    a = F("semgrep", "x", line=32, end_line=33, cwe=["CWE-918"])
    b = F("semgrep", "y", line=33, cwe=["CWE-918"])
    c = F("semgrep", "z", line=34, cwe=["CWE-918"])
    assert findings.same_issue(a, b) and not findings.same_issue(b, c)


def test_different_files_never_merge():
    assert not findings.same_issue(F(path="a.py", cwe=["CWE-89"]),
                                   F(path="b.py", cwe=["CWE-89"]))


# --- nothing is dropped (R3) ---------------------------------------------

@pytest.mark.parametrize("app", ["python", "javascript"])
def test_every_observation_is_kept_as_evidence(app):
    raw, issues = golden_issues(app)
    assert sum(len(i.evidence) for i in issues) == len(raw)
    # low-confidence observations are present, not filtered
    assert any(e.confidence == "low" for i in issues for e in i.evidence)


@pytest.mark.parametrize("app", ["python", "javascript"])
def test_no_same_family_duplicates_remain(app):
    """M1 acceptance: same-CWE-family hits on overlapping lines are one issue."""
    _, issues = golden_issues(app)
    code = [i for i in issues if i.kind == "code"]
    for x in range(len(code)):
        for y in range(x + 1, len(code)):
            a, b = code[x], code[y]
            if a.path != b.path or a.category != b.category or a.category == "other":
                continue
            assert a.end_line < b.start_line or b.end_line < a.start_line, (a.id, b.id)


@pytest.mark.parametrize("app", ["python", "javascript"])
def test_every_issue_has_all_r12_fields(app):
    _, issues = golden_issues(app)
    assert issues
    for i in issues:
        assert i.evidence and i.references and i.severity and i.confidence
        assert len(i.impact) > 10 and len(i.remediation) > 10
        assert i.regression_test and i.outcome == Outcome.needs_review
        assert i.basis == "scanner"


def test_issue_rejects_missing_evidence_or_references():
    base = dict(id="J1", fingerprint="f", kind="code", repo="r", path="a.py",
                title="t", category="c", severity="high", confidence="low",
                scanners=["semgrep"], impact="x" * 20, remediation="y" * 20,
                regression_test="z" * 20, remediation_source="generic")
    ev = [findings.Evidence(scanner="s", rule="r", message="m", severity="high",
                            confidence="low")]
    Issue(**base, evidence=ev, references=["https://x"])
    with pytest.raises(ValidationError):
        Issue(**base, evidence=[], references=["https://x"])
    with pytest.raises(ValidationError):
        Issue(**base, evidence=ev, references=[])
    with pytest.raises(ValidationError):
        Issue(**{**base, "remediation": ""}, evidence=ev, references=["https://x"])


# --- severity, confidence, ranking ---------------------------------------

def test_merged_issue_takes_highest_severity_and_confidence():
    issues = findings.normalize([
        F("semgrep", "a", "WARNING", line=5, cwe=["CWE-78"], confidence="LOW"),
        F("bandit", "B602", "HIGH", line=5, cwe=78, confidence="HIGH"),
    ], None, "r")
    assert len(issues) == 1
    i = issues[0]
    assert (i.severity, i.confidence) == ("high", "high")
    assert i.scanners == ["semgrep", "bandit"]


def test_ranking_uses_severity_then_confidence():
    issues = findings.normalize([
        F(rule="a", sev="ERROR", line=1, cwe=["CWE-89"], confidence="LOW"),
        F(rule="b", sev="ERROR", line=9, cwe=["CWE-78"], confidence="HIGH"),
        F(rule="c", sev="WARNING", line=20, cwe=["CWE-79"], confidence="HIGH"),
    ], None, "r")
    assert [i.category for i in issues] == ["command-injection", "sql-injection", "xss"]


def test_dependency_issue_groups_advisories_and_uses_advisory_severity():
    deps = [Finding("osv-scanner", "GHSA-1", "DEPENDENCY", "package-lock.json", None,
                    "npm lodash 4.17.15: proto",
                    extra={"ecosystem": "npm", "name": "lodash", "version": "4.17.15",
                           "fixed": ["4.17.19"], "advisory": "GHSA-1",
                           "advisory_severity": "HIGH"}),
            Finding("osv-scanner", "GHSA-2", "DEPENDENCY", "package-lock.json", None,
                    "npm lodash 4.17.15: cmd",
                    extra={"ecosystem": "npm", "name": "lodash", "version": "4.17.15",
                           "fixed": ["4.17.21"], "advisory": "GHSA-2",
                           "advisory_severity": "CRITICAL"})]
    fixes.suggest(Path("."), deps)
    [i] = findings.normalize(deps, None, "r")
    assert i.kind == "dependency" and i.package == "lodash"
    assert i.severity == "critical" and i.advisories == ["GHSA-1", "GHSA-2"]
    assert "4.17.21" in i.remediation and i.remediation_source == "fix-suggestion"
    assert "https://osv.dev/vulnerability/GHSA-1" in i.references


# --- fingerprints --------------------------------------------------------

def test_fingerprint_survives_edits_elsewhere(tmp_path):
    code = "def q(x):\n    cur.execute(f\"SELECT {x}\")\n"
    (tmp_path / "a.py").write_text(code)
    f1 = findings.normalize([F(line=2, cwe=["CWE-89"])], tmp_path, "r")[0]
    (tmp_path / "a.py").write_text("import os\n\n\n" + code)
    f2 = findings.normalize([F(line=5, cwe=["CWE-89"])], tmp_path, "r")[0]
    assert f1.fingerprint == f2.fingerprint and f1.id == f2.id


def test_fingerprint_changes_when_the_code_changes(tmp_path):
    (tmp_path / "a.py").write_text("cur.execute(f\"SELECT {x}\")\n")
    f1 = findings.normalize([F(line=1, cwe=["CWE-89"])], tmp_path, "r")[0]
    (tmp_path / "a.py").write_text("cur.execute(f\"SELECT {y} FROM t\")\n")
    f2 = findings.normalize([F(line=1, cwe=["CWE-89"])], tmp_path, "r")[0]
    assert f1.fingerprint != f2.fingerprint


def test_excerpt_never_reads_outside_root(tmp_path):
    (tmp_path / "secret.py").write_text("x = 1\n")
    root = tmp_path / "app"
    root.mkdir()
    i = findings.normalize([F(path="../secret.py", line=1, cwe=["CWE-89"])], root, "r")[0]
    assert i.code_excerpt is None


# --- redaction -----------------------------------------------------------

# Built at runtime so this file doesn't itself contain token-shaped strings.
SECRETS = {
    "aws": "AKIA" + "IOSFODNN7" + "EXAMPLE",
    "github": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "slack": "xox" + "b-" + "123456789012-abcdefABCDEF",
    "google": "AIza" + "SyA1234567890abcdefghijklmnopqrstuv",
    "stripe": "sk_" + "live_" + "abcdefghijklmnop1234",
    "anthropic": "sk-" + "ant-" + "api03-abcdefghijklmnopqrstuvwxyz",
    "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".abcdefghijklmnop",
}


@pytest.mark.parametrize("name", sorted(SECRETS))
def test_provider_secrets_are_masked(name):
    text = f"config value: {SECRETS[name]} end"
    out = redact.redact(text)
    assert SECRETS[name] not in out and "redacted" in out


def test_private_key_block_is_masked():
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    assert "MIIEowIBAAKCAQEA" not in redact.redact(key)


@pytest.mark.parametrize("line", [
    'DB_PASSWORD = "fixture-not-a-real-password-7f3a"',
    "api_key: 'k3y-v4lue-123456'",
    '{"client_secret": "abcdef123456"}',
    "Possible hardcoded password: 'hunter2hunter2'",
])
def test_assigned_secrets_are_masked(line):
    out = redact.redact(line)
    assert "redacted" in out
    name = line.split("=")[0].split(":")[0].strip(' {"')
    assert out.startswith(line[:line.index(name) + len(name)])  # name kept


@pytest.mark.parametrize("line", [
    'commit = "8eb1ac1eaf0926a8b0434a68552f74edcda40db4"',
    'password_field = request.form["password"]',
    'token = os.environ["API_TOKEN"]',
    'api_key = "${API_KEY}"',
    "SELECT id FROM users WHERE name = ?",
])
def test_non_secrets_are_left_alone(line):
    assert redact.redact(line) == line


def test_redaction_is_idempotent():
    once = redact.redact('password = "hunter2hunter2"')
    assert redact.redact(once) == once


def test_no_fixture_secret_in_normalized_output():
    _, issues = golden_issues("python")
    dumped = json.dumps([i.model_dump(mode="json") for i in issues])
    assert "fixture-not-a-real-password-7f3a" not in dumped
    _, issues = golden_issues("javascript")
    dumped = json.dumps([i.model_dump(mode="json") for i in issues])
    assert "fixture-signing-key-not-real-91c2" not in dumped


def test_reports_and_prompts_are_redacted(tmp_path):
    """0 test secrets in report.md, notes.md, SARIF or an AI prompt."""
    from jarvis import ai, audit, pipeline
    from jarvis.pipeline import ScanReport, ScannerStatus
    from jarvis.scope import ScopeResult

    secret = "hunter2-" + "s3cr3t-value"
    (tmp_path / "a.py").write_text(f'PASSWORD = "{secret}"\n')
    f = Finding("bandit", "B105 hardcoded_password_string", "LOW", "a.py", 1,
                f"Possible hardcoded password: '{secret}'", extra={"cwe": 259})
    report = ScanReport("r", "c", {"python": 1}, [], [ScannerStatus("bandit", "ok", 1)],
                        [f])
    audit.write_report(tmp_path / "report.md", report, [f], "high", None)
    audit.write_sarif(tmp_path / "out.sarif", [f])
    pipeline.write_notes(tmp_path / "notes.md", report,
                         ScopeResult(repo="r", allowed=True))
    report.issues = findings.normalize([f], tmp_path, "r")
    pipeline.write_summary(tmp_path / "summary.json", report)
    prompt = ai.build_prompt(tmp_path, f, context=2)
    for name in ("report.md", "out.sarif", "notes.md", "summary.json"):
        assert secret not in (tmp_path / name).read_text(), name
    assert secret not in prompt
