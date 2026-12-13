"""M5: report.json as the single source; Markdown, per-issue pages, CSV."""

import csv
import io
import json

from jarvis import assess, audit, fixes, report as rpt
from jarvis.findings import Outcome
from tests.test_m3_memory import do_audit


def full_report(env, tmp_path, name="o", **kw):
    src, settings, state = env
    out = tmp_path / name
    r, findings = audit.audit(src, settings, out, log=lambda m: None, **kw)
    audit.write_report(out / "report.md", r, findings, kw.pop("fail_on", "high")
                       if "fail_on" in kw else "high", kw.get("changed_since"),
                       suggestions=fixes.suggest(src, findings))
    return r, findings, out


def test_every_issue_is_in_every_output(env, tmp_path):
    r, findings, out = full_report(env, tmp_path)
    rep = rpt.load(out / "report.json")
    assert rep.schema_version == rpt.SCHEMA_VERSION and rep.issues
    md = (out / "report.md").read_text()
    rows = list(csv.DictReader(io.StringIO((out / "findings.csv").read_text())))
    pages = {p.stem for p in (out / "findings").glob("*.md")}
    ids = {i.id for i in rep.issues}
    assert ids == {row["id"] for row in rows} == pages
    assert all(f"({i})" in md for i in ids)
    sarif = audit.to_sarif(findings, rep.issues)
    tagged = {res["properties"]["jarvisIssue"] for run in sarif["runs"]
              for res in run["results"] if "properties" in res}
    assert tagged == {i.id for i in rep.issues if i.kind == "code"} | \
        {i.id for i in rep.issues if i.kind == "dependency"}


def test_every_issue_has_evidence_basis_fix_and_test(env, tmp_path):
    r, findings, out = full_report(env, tmp_path)
    for i in rpt.load(out / "report.json").issues:
        assert i.evidence and i.basis in ("scanner", "ai", "human")
        assert len(i.remediation) >= 10 and len(i.regression_test) >= 10
        assert rpt.evidence_strength(i)
    page = next((out / "findings").glob("*.md")).read_text()
    for heading in ("**Where:**", "**Why it matters.**", "**How to fix**",
                    "**Regression test.**", "**What the scanners saw.**"):
        assert heading in page


def test_sections_separate_verified_from_unverified(env, tmp_path):
    src, settings, state = env
    first = do_audit(src, settings, tmp_path / "o0")
    a, b = first.issues[0], first.issues[1]
    assess.triage(settings, a.id, "confirmed_false_positive", "allowlisted")
    assess.triage(settings, b.id, "confirmed_vulnerability", "reproduced")
    r, findings, out = full_report(env, tmp_path, use_cache=False)
    md = (out / "report.md").read_text()
    fp = md.index("## False positives confirmed by a person")
    conf = md.index("## Confirmed by a person")
    unv = md.index("## Unverified scanner observations")
    assert conf < unv < fp
    assert md.index(f"({b.id})", conf) < unv            # in the confirmed section
    assert md.index(f"({a.id})", fp) > fp               # still listed, as a false positive
    assert "allowlisted" in md and "reproduced" in md
    rep = rpt.load(out / "report.json")
    assert {i.id: i.outcome for i in rep.issues}[a.id] == Outcome.confirmed_false_positive


def test_gate_verdict_matches_exit_code_rules(env, tmp_path):
    r, findings, out = full_report(env, tmp_path)
    rep = rpt.load(out / "report.json")
    blocked = audit.blocking(findings, "high")
    assert (rep.verdict == "FAIL") == bool(blocked)
    assert rep.blocking
    md = (out / "report.md").read_text()
    assert md.startswith("# Jarvis audit: FAIL")
    for raw in blocked:                                  # each blocking observation
        assert any(raw.path == i.path and raw.tool in i.scanners
                   for i in rep.issues if i.id in rep.blocking)
    src, settings, state = env
    r2, f2 = audit.audit(src, settings, tmp_path / "p", log=lambda m: None)
    audit.write_report(tmp_path / "p" / "report.md", r2, f2, "none", None)
    assert (tmp_path / "p" / "report.md").read_text().startswith("# Jarvis audit: REPORT ONLY")


def test_changed_files_filter_and_limitations(env, tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "changed_files", lambda root, since: {"app/db.py"})
    r, findings, out = full_report(env, tmp_path, changed_since="origin/main")
    rep = rpt.load(out / "report.json")
    assert {i.path for i in rep.issues if i.kind == "code"} == {"app/db.py"}
    assert rep.issues_outside_change > 0
    assert any("changed since `origin/main`" in x for x in rep.limitations)
    assert "not listed (see `--changed-since`)" in (out / "report.md").read_text()


def test_csv_is_safe_to_open_in_a_spreadsheet():
    assert rpt._cell("=HYPERLINK(\"http://x\")").startswith("'=")
    assert rpt._cell("+1") == "'+1"
    assert rpt._cell("normal text") == "normal text"


def test_report_json_is_redacted(env, tmp_path):
    src, settings, state = env
    (src / "app" / "leak.py").write_text('import os\nos.system("x " + "AKIAABCDEFGHIJKLMNOP")\n')
    r, findings, out = full_report(env, tmp_path)
    for f in [out / "report.json", out / "report.md", out / "findings.csv",
              *(out / "findings").glob("*.md")]:
        assert "not-a-real-password" not in f.read_text(), f


def test_scan_writes_the_same_report_set(env, tmp_path, monkeypatch):
    """`jarvis scan` writes report.json/md/csv next to notes.md, with links."""
    from jarvis import pipeline, scope, workspace
    src, settings, state = env
    monkeypatch.setattr(scope, "check", lambda repo, s, gh: scope.ScopeResult(
        repo=repo, allowed=True, reasons=[], policy_url="https://x/SECURITY.md",
        channel="email"))
    monkeypatch.setattr(scope, "save", lambda result, tdir: None)

    def fake_clone(repo, dest):
        import shutil
        shutil.copytree(src, dest, dirs_exist_ok=True)
        return False
    monkeypatch.setattr(workspace, "clone_or_reuse", fake_clone)
    report = pipeline.scan("owner/app", settings, gh=None, log=lambda m: None)
    tdir = workspace.target_dir(settings.workdir, "owner/app")
    for name in ("report.json", "report.md", "findings.csv", "notes.md"):
        assert (tdir / name).exists(), name
    rep = rpt.load(tdir / "report.json")
    assert rep.kind == "scan" and len(rep.issues) == len(report.issues)
    assert "report.md" in (tdir / "notes.md").read_text()


def test_markdown_lists_overflow_instead_of_dropping(env, tmp_path):
    r, findings, out = full_report(env, tmp_path)
    rep = rpt.load(out / "report.json")
    text = rpt.to_markdown(rep, top=3)
    assert f"{len(rep.issues) - 3} more issue(s) in `report.json`" in text
    data = json.loads((out / "report.json").read_text())
    assert len(data["issues"]) == len(rep.issues)
