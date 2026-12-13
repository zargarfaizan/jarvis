import json
import subprocess

import pytest

from jarvis import fixes, scanners


def osv_vuln(vid, name, fixed_list, eco="npm"):
    return {"id": vid, "summary": "bad", "aliases": [],
            "affected": [{"package": {"name": name, "ecosystem": eco},
                          "ranges": [{"type": "SEMVER", "events":
                                      [{"introduced": "0"}, {"fixed": fx}]}]}
                         for fx in fixed_list]}


def osv_file(tmp_path, packages):
    data = {"results": [{"source": {"path": "/src/package-lock.json"},
                         "packages": [{"package": {"name": n, "version": v,
                                                   "ecosystem": "npm"},
                                       "vulnerabilities": vulns}
                                      for n, v, vulns in packages]}]}
    (tmp_path / "osv.json").write_text(json.dumps(data))
    return scanners.parse_osv(tmp_path / "osv.json")


@pytest.mark.parametrize("a,b", [
    ("1.2.10", "1.2.9"), ("2.0.12", "2.0.10"), ("1.0.0", "1.0.0rc1"),
    ("2.0", "1.9.9"), ("v1.4.0", "1.3.99"), ("1.0.0.1", "1.0.0"),
])
def test_version_order(a, b):
    assert fixes.vkey(a) > fixes.vkey(b)


def test_upgrade_covers_every_issue_and_picks_the_right_branch(tmp_path):
    # tar on 7.x: one issue fixed on the 7 line, one only on 8 (and an
    # older 6.x fix that must be ignored because it's below the version).
    findings = osv_file(tmp_path, [
        ("tar", "7.5.22", [osv_vuln("GHSA-1", "tar", ["6.2.1", "7.5.30"]),
                           osv_vuln("GHSA-2", "tar", ["8.0.1"])]),
        ("http-proxy-middleware", "2.0.10",
         [osv_vuln("GHSA-3", "http-proxy-middleware", ["2.0.12", "3.0.5"])]),
        ("left-pad", "1.0.0", [osv_vuln("GHSA-4", "left-pad", [])]),
        # Another package's range in the same record must not count.
        ("mongoose", "8.24.2", [{"id": "GHSA-5", "affected": [
            {"package": {"name": "mongodb", "ecosystem": "npm"},
             "ranges": [{"events": [{"fixed": "99.0.0"}]}]},
            {"package": {"name": "mongoose", "ecosystem": "npm"},
             "ranges": [{"events": [{"fixed": "8.24.10"}]}]}]}]),
    ])
    ups = {u.name: u for u in fixes.upgrades(findings)}
    assert ups["tar"].target == "8.0.1" and ups["tar"].major_bump
    assert ups["tar"].fixed == 2
    assert ups["http-proxy-middleware"].target == "2.0.12"
    assert not ups["http-proxy-middleware"].major_bump
    assert ups["mongoose"].target == "8.24.10"
    assert ups["left-pad"].target is None and ups["left-pad"].unfixed == ["GHSA-4"]

    fixes.annotate(findings, list(ups.values()), [])
    tar = next(f for f in findings if f.extra["name"] == "tar")
    assert tar.fix.startswith("Upgrade tar 7.5.22 -> 8.0.1 or later")
    assert "Major version change" in tar.fix
    assert "No fixed version" in next(
        f for f in findings if f.extra["name"] == "left-pad").fix


def semgrep_result(path, src, needle, replacement, check="py.rule"):
    start = src.index(needle)
    line = src[:start].count("\n") + 1
    return {"check_id": check, "path": f"/src/{path}",
            "start": {"line": line, "offset": len(src[:start].encode())},
            "end": {"line": line,
                    "offset": len(src[:start + len(needle)].encode())},
            "extra": {"severity": "ERROR", "message": "m",
                      "fix": replacement}}


def test_semgrep_autofix_becomes_an_applicable_patch(tmp_path):
    src = ("import yaml\n"
           "a = yaml.load(x)\n"
           "b = yaml.load(y)\n")
    app = tmp_path / "app"
    app.mkdir()
    (app / "cfg.py").write_text(src)
    res = [semgrep_result("cfg.py", src, "yaml.load(x)", "yaml.safe_load(x)"),
           semgrep_result("cfg.py", src, "yaml.load(y)", "yaml.safe_load(y)")]
    (tmp_path / "s.json").write_text(json.dumps({"results": res}))
    findings = scanners.parse_semgrep(tmp_path / "s.json")

    sugg = fixes.suggest(app, findings)
    assert len(sugg.patches) == 1 and len(sugg.patches[0].findings) == 2
    assert all(f.fix.startswith("Semgrep autofix") for f in findings)

    fixes.write_patch(tmp_path / "autofix.patch", sugg.patches)
    subprocess.run(["git", "apply", str(tmp_path / "autofix.patch")],
                   cwd=app, check=True, capture_output=True)
    assert (app / "cfg.py").read_text() == ("import yaml\n"
                                            "a = yaml.safe_load(x)\n"
                                            "b = yaml.safe_load(y)\n")


def test_autofix_skipped_when_lines_moved_since_scan(tmp_path):
    src = "import yaml\n\na = yaml.load(x)\n"
    # Someone added code above the finding after the scan ran.
    (tmp_path / "cfg.py").write_text("import os\nimport sys\n" + src)
    res = [semgrep_result("cfg.py", src, "yaml.load(x)", "yaml.safe_load(x)")]
    (tmp_path / "s.json").write_text(json.dumps({"results": res}))
    assert fixes.autofix_patches(tmp_path, scanners.parse_semgrep(
        tmp_path / "s.json")) == []


def test_autofix_never_reads_outside_root(tmp_path):
    (tmp_path / "secret.py").write_text("x\n")
    root = tmp_path / "app"
    root.mkdir()
    f = scanners.Finding("semgrep", "r", "ERROR", "../secret.py", 1, "m",
                         extra={"autofix": "y", "start_offset": 0,
                                "end_offset": 1})
    assert fixes.autofix_patches(root, [f]) == []


def test_bandit_advice(tmp_path):
    (tmp_path / "b.json").write_text(json.dumps({"results": [
        {"test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
         "issue_severity": "HIGH", "filename": "/src/a.py", "line_number": 3,
         "issue_text": "shell=True"},
        {"test_id": "B999", "test_name": "unknown", "issue_severity": "LOW",
         "filename": "/src/a.py", "line_number": 4, "issue_text": "x"}]}))
    findings = scanners.parse_bandit(tmp_path / "b.json")
    fixes.annotate(findings, [], [])
    assert "shell=False" in findings[0].fix
    assert findings[1].fix == ""
