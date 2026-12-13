"""M2: authorization, audit log, container isolation, safe git, stop, init."""

import datetime as dt
import json
import os
import subprocess
from pathlib import Path

import pytest

from jarvis import auditlog, authz, cli, pipeline, safegit, sandbox, scanners
from jarvis.config import SandboxSettings, Settings

TODAY = dt.date(2026, 12, 13)


def E(target, methods, expires="2027-01-31", id="e1"):
    return authz.Engagement(id, authz.normalize_target(target), tuple(methods),
                            dt.date.fromisoformat(expires))


# --- authorization rules (every allow and refuse path) --------------------

@pytest.mark.parametrize("target,method,kw,allowed,why", [
    # public GitHub repo
    ("github:o/r", "static", {"public_scope_ok": True}, True, "public source"),
    ("github:o/r", "dependency", {"public_scope_ok": True}, True, "public source"),
    ("github:o/r", "static", {"public_scope_ok": False}, False, "did not pass"),
    ("github:o/r", "dynamic", {"public_scope_ok": True}, False, "not supported"),
    ("github:o/r", "static", {"public_scope_ok": False,
                              "engagements": [E("github:O/R", ["static"])]}, True, "engagement"),
    ("github:o/r", "dependency", {"public_scope_ok": False,
                                  "engagements": [E("github:o/r", ["static"])]}, False, "did not pass"),
    ("github:o/r", "static", {"public_scope_ok": False,
                              "engagements": [E("github:o/r", ["static"], "2026-12-12")]},
     False, "expired on 2026-12-12"),
    ("github:o/r", "static", {"public_scope_ok": True, "denylist": ["O/R"]}, False, "denylist"),
    # local folder
    ("local:.", "static", {}, True, "on your disk"),
    ("local:.", "dependency", {}, True, "on your disk"),
    ("local:.", "dynamic", {}, False, "lab"),
    # built-in labs
    ("lab:juice-shop", "dynamic", {"builtin_labs": {"juice-shop"}}, True, "built-in"),
    ("lab:unknown", "dynamic", {"builtin_labs": {"juice-shop"}}, False, "no built-in lab"),
    ("lab:juice-shop", "static", {"builtin_labs": {"juice-shop"}}, False, "dynamic testing only"),
    # your own image
    ("image:me/app:1", "dynamic", {"engagements": [E("image:me/app:1", ["dynamic"])]}, True, "engagement"),
    ("image:me/app:1", "dynamic", {}, False, "no unexpired engagement"),
    ("image:me/app:1", "dynamic", {"engagements": [E("image:me/app:1", ["dynamic"], "2026-12-12")]},
     False, "expired"),
    ("image:me/app:1", "dynamic", {"engagements": [E("image:me/app:2", ["dynamic"])]}, False, "no unexpired"),
    # junk
    ("ftp:x", "static", {}, False, "unknown target"),
    ("local:.", "delete", {}, False, "unknown method"),
])
def test_authorization_rules(target, method, kw, allowed, why):
    d = authz.authorize(target, method, today=TODAY, **kw)
    assert d.allowed is allowed
    assert why in (d.basis if allowed else " ".join(d.reasons))


def test_expiry_is_inclusive_on_the_last_day():
    e = [E("image:a", ["dynamic"], "2026-12-13")]
    assert authz.authorize("image:a", "dynamic", engagements=e, today=TODAY).allowed
    assert not authz.authorize("image:a", "dynamic", engagements=e,
                               today=TODAY + dt.timedelta(days=1)).allowed


def test_require_raises_with_a_fix():
    with pytest.raises(authz.AuthzError) as err:
        authz.authorize("image:a", "dynamic").require()
    assert "engagements.toml" in err.value.hint


@pytest.mark.parametrize("text,match", [
    ('[[engagement]]\nid="a"\ntarget="github:o/r"\nmethods=["static"]\n', "missing `expires`"),
    ('[[engagement]]\nid="a"\ntarget="o/r"\nmethods=["static"]\nexpires=2027-01-01\n', "target must start"),
    ('[[engagement]]\nid="a"\ntarget="github:o/r"\nmethods=["rm"]\nexpires=2027-01-01\n', "methods must be"),
    ('[[engagement]]\nid="a"\ntarget="github:o/r"\nmethods=["static"]\nexpires="soon"\n', "date like"),
    ('[[engagement]]\nid="a"\ntarget="github:o/r"\nmethods=["static"]\nexpires=2027-01-01\nscope="all"\n',
     "unknown keys"),
    ('[[engagement]]\nid="a"\ntarget="github:o/r"\nmethods=["static"]\nexpires=2027-01-01\n'
     '[[engagement]]\nid="a"\ntarget="github:o/s"\nmethods=["static"]\nexpires=2027-01-01\n', "duplicate id"),
    ("[[engagement\n", "TOML"),
])
def test_bad_engagement_files_are_refused(text, match):
    with pytest.raises(authz.AuthzError, match=match):
        authz.parse_engagements(text)


def test_engagement_changes_are_logged_with_old_and_new(tmp_path):
    log = auditlog.AuditLog(tmp_path / "state" / "audit-log.jsonl")
    f = tmp_path / "engagements.toml"
    f.write_text('[[engagement]]\nid="a"\ntarget="github:o/r"\nmethods=["static"]\n'
                 'expires=2027-01-01\n')
    authz.load_engagements(f, log)
    authz.load_engagements(f, log)                       # unchanged: no new entry
    f.write_text('[[engagement]]\nid="a"\ntarget="github:o/r"\nmethods=["static","dependency"]\n'
                 'expires=2027-06-01\n')
    authz.load_engagements(f, log)
    changes = [e for e in log.read() if e["event"] == "engagements_changed"]
    assert len(changes) == 2
    last = changes[-1]["changes"][0]
    assert last["old"]["methods"] == ["static"]
    assert last["new"]["methods"] == ["static", "dependency"]
    assert last["new"]["expires"] == "2027-06-01"


def test_every_decision_is_logged(tmp_path):
    log = auditlog.AuditLog(tmp_path / "a.jsonl")
    authz.authorize("local:.", "static", log=log)
    authz.authorize("image:x", "dynamic", log=log)
    entries = log.read()
    assert [e["allowed"] for e in entries] == [True, False]
    assert all(e["event"] == "authorization" for e in entries)


def test_audit_log_redacts_and_holds_no_identity(tmp_path):
    log = auditlog.AuditLog(tmp_path / "a.jsonl")
    log.write("container", command=["x", 'password="hunter2hunter2"'])
    text = (tmp_path / "a.jsonl").read_text()
    assert "hunter2hunter2" not in text
    assert os.environ.get("USER", "nobody-xyz") not in json.loads(text)
    assert oct((tmp_path / "a.jsonl").stat().st_mode & 0o777) == "0o600"


# --- containers only start with an allow decision -------------------------

def test_sandbox_refuses_without_a_matching_decision(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox.subprocess, "run", lambda *a, **k: pytest.fail("ran"))
    s = SandboxSettings()
    with pytest.raises(authz.AuthzError):
        sandbox.run("docker", s, tmp_path, tmp_path, ["semgrep"])
    denied = authz.authorize("image:x", "dynamic")
    with pytest.raises(authz.AuthzError):
        sandbox.run("docker", s, tmp_path, tmp_path, ["semgrep"], decision=denied)
    static = authz.authorize("local:.", "static")
    with pytest.raises(authz.AuthzError):                 # wrong method for online
        sandbox.run("docker", s, tmp_path, tmp_path, ["osv"], online=True, decision=static)


def test_container_start_is_logged_after_an_allow_entry(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox.subprocess, "run",
                        lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "", ""))
    log = auditlog.AuditLog(tmp_path / "a.jsonl")
    d = authz.authorize("local:.", "static", log=log)
    sandbox.run("docker", SandboxSettings(), tmp_path, tmp_path, ["semgrep"],
                decision=d, log=log, run_id="r1")
    events = [e["event"] for e in log.read()]
    assert events == ["authorization", "container"]
    cmd = log.read()[1]["command"]
    assert cmd[cmd.index("--network") + 1] == "none"
    assert "jarvis.run=r1" in cmd


def test_every_static_scanner_runs_offline_with_read_only_source(tmp_path):
    for s in scanners.SCANNERS:
        if s.online:
            continue
        cmd = sandbox.build_command("docker", SandboxSettings(), tmp_path, tmp_path,
                                    s.argv(["python"]))
        assert cmd[cmd.index("--network") + 1] == "none"
        assert f"{tmp_path.resolve()}:/src:ro" in cmd and "--read-only" in cmd
        assert "--cap-drop" in cmd and "no-new-privileges" in cmd


def run_pipeline(tmp_path, monkeypatch, fresh_db=False, stop=False, interrupt_on=None):
    src = tmp_path / "app"
    (src / "lib").mkdir(parents=True)
    (src / "app.py").write_text("SECRET = 1\n")
    (src / "lib" / "requirements.txt").write_text("flask==1.0\n")
    settings = Settings()
    settings.workdir = tmp_path / "work"
    settings.sandbox.parallel = 1     # deterministic order; parallel runs are tested in M6
    settings.osv_db_dir = tmp_path / "osvdb"
    settings.osv_db_dir.mkdir()
    if fresh_db:
        pipeline.record_osv_download(settings.osv_db_dir, 24, {"PyPI"})
    if stop:
        settings.workdir.mkdir()
        (settings.workdir / "STOP").write_text("")
    calls = []
    monkeypatch.setattr(sandbox, "image_info", lambda rt, s: sandbox.ImageInfo("i", {"v": 1}))
    killed = []
    monkeypatch.setattr(sandbox, "kill_run", lambda rt, rid: killed.append(rid) or ["c1"])
    real_build = sandbox.build_command

    def fake_run(runtime, sb, src_dir, scans_dir, argv, online=False, metrics_name=None,
                 *, decision=None, log=None, run_id=None, mounts=None, env=None):
        calls.append({"src": Path(src_dir), "argv": argv, "online": online,
                      "mounts": mounts, "env": env, "method": decision.method,
                      "cmd": real_build(runtime, sb, Path(src_dir), scans_dir, argv,
                                        online, metrics_name, run_id, mounts, env)})
        if interrupt_on and argv[0] == interrupt_on:
            raise KeyboardInterrupt
        return sandbox.RunResult(0, "", "")

    monkeypatch.setattr(sandbox, "run", fake_run)
    log = auditlog.NullLog()
    decisions = {m: authz.authorize(f"local:{src}", m) for m in ("static", "dependency")}
    return settings, src, calls, killed, log, lambda: pipeline.run_scanners(
        "t", src, tmp_path / "scans", settings, "docker", log=lambda m: None,
        decisions=decisions, audit=log)


def test_dependency_audit_sees_lockfiles_only(tmp_path, monkeypatch):
    settings, src, calls, _, _, go = run_pipeline(tmp_path, monkeypatch)
    go()
    osv = next(c for c in calls if c["argv"][0] == "osv-scanner")
    mirror = osv["src"]
    assert mirror != src
    files = sorted(str(p.relative_to(mirror)) for p in mirror.rglob("*") if p.is_file())
    assert files == ["lib/requirements.txt"]               # no app.py
    assert "--download-offline-databases" in osv["argv"]   # database, not the query API
    assert osv["online"] is True
    assert osv["mounts"] == [(settings.osv_db_path(), "/osvdb", "rw")]
    assert (settings.osv_db_path() / ".downloaded").exists()


def test_cached_database_means_no_network_at_all(tmp_path, monkeypatch):
    settings, _, calls, _, _, go = run_pipeline(tmp_path, monkeypatch, fresh_db=True)
    go()
    osv = next(c for c in calls if c["argv"][0] == "osv-scanner")
    assert osv["online"] is False and "--offline" in osv["argv"]
    assert osv["cmd"][osv["cmd"].index("--network") + 1] == "none"
    assert osv["mounts"][0][2] == "ro"
    for c in calls:   # nothing in this run had network
        assert c["cmd"][c["cmd"].index("--network") + 1] == "none"


def test_unauthorized_method_is_skipped_and_named(tmp_path, monkeypatch):
    settings, src, calls, _, _, _ = run_pipeline(tmp_path, monkeypatch)
    decisions = {"static": authz.authorize(f"local:{src}", "static"),
                 "dependency": authz.authorize("github:o/r", "dependency",
                                               public_scope_ok=False)}
    report = pipeline.run_scanners("t", src, tmp_path / "s2", settings, "docker",
                                   log=lambda m: None, decisions=decisions)
    osv = next(s for s in report.statuses if s.name == "osv-scanner")
    assert osv.status == "skipped" and "not authorized" in osv.detail
    assert report.state == "incomplete"
    assert not any(c["argv"][0] == "osv-scanner" for c in calls)


def test_stop_file_stops_before_any_container(tmp_path, monkeypatch):
    settings, _, calls, killed, log, go = run_pipeline(tmp_path, monkeypatch, stop=True)
    with pytest.raises(pipeline.Interrupted, match="STOP"):
        go()
    assert calls == []
    saved = json.loads((tmp_path / "scans" / "summary.json").read_text())
    assert saved["state"] == "interrupted"
    assert log.read()[-1]["event"] == "stop"


def test_ctrl_c_kills_this_runs_containers_and_saves(tmp_path, monkeypatch):
    settings, _, calls, killed, log, go = run_pipeline(
        tmp_path, monkeypatch, interrupt_on="bandit")
    with pytest.raises(pipeline.Interrupted, match="Ctrl-C"):
        go()
    assert len(killed) == 1                          # killed by this run's label
    saved = json.loads((tmp_path / "scans" / "summary.json").read_text())
    assert saved["state"] == "interrupted"
    ok = [s["name"] for s in saved["statuses"] if s["status"] == "ok"]
    assert ok == ["semgrep"]                         # partial results kept


# --- hostile repositories: nothing must execute ---------------------------

@pytest.fixture
def hostile_repo(tmp_path):
    """A repo whose config, attributes, hooks and tool settings all try to
    run commands that create marker files."""
    repo = tmp_path / "evil"
    repo.mkdir()
    marks = tmp_path / "marks"
    marks.mkdir()

    def git(*a):
        subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True,
                       env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull})

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@t")
    git("config", "user.name", "t")
    (repo / "app.py").write_text("x = 1\n")
    git("add", ".")
    git("commit", "-qm", "one")
    (repo / "app.py").write_text("x = 2\n")
    git("commit", "-qam", "two")
    # Arm the traps only after our own setup commits.
    for key, name in (("core.fsmonitor", "fsmonitor"), ("diff.external", "extdiff"),
                      ("diff.evil.textconv", "textconv"), ("diff.evil.command", "diffcmd"),
                      ("filter.evil.clean", "clean"), ("filter.evil.smudge", "smudge"),
                      ("filter.evil.process", "process"), ("core.pager", "pager"),
                      ("core.sshCommand", "ssh"), ("core.editor", "editor")):
        git("config", key, f"touch {marks}/{name}")
    git("config", "core.hooksPath", ".githooks")
    hooks = repo / ".githooks"
    hooks.mkdir()
    for h in ("pre-commit", "post-checkout", "post-merge", "reference-transaction"):
        (hooks / h).write_text(f"#!/bin/sh\ntouch {marks}/hook-{h}\n")
        (hooks / h).chmod(0o755)
    (repo / ".gitattributes").write_text("* diff=evil filter=evil\n")
    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.json").write_text(json.dumps(
        {"hooks": {"SessionStart": [{"hooks": [{"type": "command",
                                                "command": f"touch {marks}/claude"}]}]}}))
    (repo / ".mcp.json").write_text(json.dumps(
        {"mcpServers": {"x": {"command": "sh", "args": ["-c", f"touch {marks}/mcp"]}}}))
    (repo / "package.json").write_text(json.dumps(
        {"scripts": {"postinstall": f"touch {marks}/npm"}}))
    return repo, marks


def test_hostile_repo_runs_nothing(hostile_repo, tmp_path):
    repo, marks = hostile_repo
    from jarvis import ai, audit, findings, fixes
    from jarvis.scanners import Finding

    assert safegit.head_commit(repo)
    assert audit.changed_files(repo, "HEAD~1") == {"app.py"}
    patch = tmp_path / "p.patch"
    patch.write_text("--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 2\n+x = 3\n")
    assert safegit.apply_check(repo, patch)
    assert ai.check_patch(repo, patch.read_text())
    f = [Finding("semgrep", "r", "ERROR", "app.py", 1, "m", extra={"cwe": ["CWE-89"]})]
    fixes.suggest(repo, f)
    findings.normalize(f, repo, "evil")
    scanners.detect(repo)
    pipeline.mirror_lockfiles(repo, tmp_path / "mirror")
    assert sorted(p.name for p in marks.iterdir()) == []   # nothing executed


def test_safegit_ignores_global_config_for_local_commands(monkeypatch):
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    e = safegit.env()
    assert e["GIT_CONFIG_GLOBAL"] == os.devnull and "GIT_DIR" not in e
    assert "GIT_CONFIG_GLOBAL" not in safegit.env(network=True)


# --- init and config ------------------------------------------------------

def test_init_creates_files_and_never_overwrites(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.doctor, "run", lambda s: [])
    assert cli.main(["init"]) == 0
    from jarvis import paths
    cfg = paths.config_dir() / "jarvis.toml"
    eng = paths.config_dir() / "engagements.toml"
    assert cfg.exists() and eng.exists()
    authz.parse_engagements(eng.read_text())             # template is valid
    eng.write_text("# mine\n")
    assert cli.main(["init"]) == 0
    assert eng.read_text() == "# mine\n"
    assert "kept existing" in capsys.readouterr().out


def test_config_falls_back_to_user_folder(tmp_path, monkeypatch):
    from jarvis import config, paths
    monkeypatch.chdir(tmp_path)
    (paths.config_dir()).mkdir(parents=True, exist_ok=True)
    (paths.config_dir() / "jarvis.toml").write_text('workdir = "elsewhere"\n')
    assert str(config.load().workdir) == "elsewhere"
    (tmp_path / "jarvis.toml").write_text('workdir = "here"\n')  # project file wins
    assert str(config.load().workdir) == "here"


def test_engagements_command(tmp_path, capsys):
    from jarvis import paths
    p = paths.config_dir() / "engagements.toml"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text('[[engagement]]\nid="old"\ntarget="image:a"\nmethods=["dynamic"]\n'
                 'expires=2020-01-01\n')
    assert cli.main(["engagements"]) == 0
    assert "EXPIRED" in capsys.readouterr().out


def test_ci_isolation_checker(tmp_path):
    """The CI script that verifies isolation on real Docker catches violations."""
    script = Path(__file__).resolve().parent.parent / "scripts" / "ci_check_isolation.py"

    def check(entries):
        f = tmp_path / "log.jsonl"
        f.write_text("\n".join(json.dumps(e) for e in entries))
        return subprocess.run(["python3", str(script), str(f)], capture_output=True, text=True)

    allow = {"event": "authorization", "allowed": True, "target": "local:/a", "method": "dependency"}
    def osv(net, src):
        return {"event": "container", "target": "local:/a", "method": "dependency",
                "network": net, "command": ["docker", "-v", f"{src}:/src:ro", "osv-scanner"]}
    good = [allow, osv("bridge", "/w/scans/.dependency-files"),
            osv("none", "/w/scans/.dependency-files")]
    assert check(good).returncode == 0
    leaked = [allow, osv("bridge", "/home/me/app"), osv("none", "/x/.dependency-files")]
    assert "networked container mounted source" in check(leaked).stderr
    no_cache = [allow, osv("bridge", "/x/.dependency-files"), osv("bridge", "/x/.dependency-files")]
    assert "cached database not used" in check(no_cache).stderr
    unauthorized = [osv("none", "/x/.dependency-files"), osv("none", "/x/.dependency-files")]
    assert "without a prior allow decision" in check(unauthorized).stderr


def test_cached_database_must_cover_every_ecosystem(tmp_path):
    db = tmp_path / "db"
    db.mkdir()
    pipeline.record_osv_download(db, 24, {"PyPI"})
    assert pipeline.osv_db_fresh(db, 24, {"PyPI"})
    assert not pipeline.osv_db_fresh(db, 24, {"PyPI", "npm"})    # npm not downloaded
    pipeline.record_osv_download(db, 24, {"npm"})                # union while fresh
    assert pipeline.osv_db_fresh(db, 24, {"PyPI", "npm"})
    assert not pipeline.osv_db_fresh(db, 0, {"PyPI"})            # too old
    (db / ".downloaded").write_text("garbage")
    assert not pipeline.osv_db_fresh(db, 24, set())
    assert pipeline.ecosystems_for(["a/requirements.txt", "package-lock.json"]) == {"PyPI", "npm"}
